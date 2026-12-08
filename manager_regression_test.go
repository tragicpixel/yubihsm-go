package yubihsm

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
	"github.com/tragicpixel/yubihsm-go/securechannel"
)

// The historical runner installs these hooks only in temporary source copies.
// Production scheduling and logging remain unchanged. These tests must not run
// in parallel because the hooks deliberately control one cleanup goroutine.
var (
	regressionCloseHookInstalled bool
	regressionBeforeClose        func()
	regressionAfterClose         func()
)

func regressionPauseBeforeClose() {
	if regressionBeforeClose != nil {
		regressionBeforeClose()
	}
}

func regressionNotifyAfterClose() {
	if regressionAfterClose != nil {
		regressionAfterClose()
	}
}

const regressionWait = 5 * time.Second

type regressionConnector struct {
	request func(*commands.CommandMessage) ([]byte, error)
}

func (c regressionConnector) Request(command *commands.CommandMessage) ([]byte, error) {
	return c.request(command)
}

func (regressionConnector) GetStatus() (*connector.StatusResponse, error) {
	return nil, errors.New("status is not used by these regression tests")
}

// Hold the first swap inside authentication while the second tries to enter.
// The assertion checks actual device requests, not the implementation of the
// swapping flag, so the same test applies to bool and atomic.Bool revisions.
func TestSwapRejectsConcurrentAttempt(t *testing.T) {
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	failedAuthentication := errors.New("mock authentication failed")
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType != commands.CommandTypeCreateSession {
			return nil, fmt.Errorf("unexpected command: %v", command.CommandType)
		}
		entered <- struct{}{}
		<-release
		return nil, failedAuthentication
	}}
	manager := &SessionManager{connector: c, authKeyID: 1, password: "password"}
	var workers sync.WaitGroup
	startSwap := func() <-chan error {
		result := make(chan error, 1)
		workers.Add(1)
		go func() {
			defer workers.Done()
			result <- manager.swapSession()
		}()
		return result
	}
	defer func() {
		close(release)
		done := make(chan struct{})
		go func() { workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(regressionWait):
			t.Error("swap workers did not exit after releasing the mock")
		}
	}()

	first := startSwap()
	select {
	case <-entered:
	case err := <-first:
		t.Fatalf("first swap did not reach authentication: %v", err)
	case <-time.After(regressionWait):
		t.Fatal("first swap did not make progress")
	}

	second := startSwap()
	select {
	case <-entered:
		t.Fatal("REGRESSION_CONCURRENT_SWAP: a second swap reached authentication while the first was blocked")
	case err := <-second:
		if err == nil || !strings.Contains(err.Error(), "already swapping") {
			t.Fatalf("second swap returned an unexpected error: %v", err)
		}
	case <-time.After(regressionWait):
		t.Fatal("second swap neither rejected the attempt nor reached the mock")
	}
}

// Authentication intentionally fails twice: the first call must enter the
// device, and its failure must release the guard for the second call.
func TestSwapStartsAndReleasesAfterFailure(t *testing.T) {
	requests := 0
	failedAuthentication := errors.New("mock authentication failed")
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType != commands.CommandTypeCreateSession {
			return nil, fmt.Errorf("unexpected command: %v", command.CommandType)
		}
		requests++
		return nil, failedAuthentication
	}}
	manager := &SessionManager{connector: c, authKeyID: 1, password: "password"}
	for attempt := 1; attempt <= 2; attempt++ {
		err := manager.swapSession()
		if requests != attempt || !errors.Is(err, failedAuthentication) {
			t.Fatalf("REGRESSION_SWAP_START: attempt %d made %d authentication requests; error: %v", attempt, requests, err)
		}
	}
}

func TestSwapClosesOriginalSession(t *testing.T) {
	if !regressionCloseHookInstalled {
		t.Skip("deterministic cleanup scheduling requires: go run ./internal/regression -current")
	}
	device := mockhsm.New("password")
	original, err := securechannel.NewSecureChannel(device, 1, "password")
	if err != nil {
		t.Fatal(err)
	}
	if err := original.Authenticate(); err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	manager := &SessionManager{connector: device, authKeyID: 1, password: "password", session: original}

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	regressionBeforeClose = func() { close(entered); <-release }
	regressionAfterClose = func() { close(done) }
	var releaseOnce sync.Once
	cleanupStarted := false
	defer func() {
		releaseOnce.Do(func() { close(release) })
		if cleanupStarted {
			select {
			case <-done:
			case <-time.After(regressionWait):
				t.Error("old-session cleanup did not finish")
				return // Do not mutate hooks while a worker might still read them.
			}
		}
		regressionBeforeClose = nil
		regressionAfterClose = nil
	}()

	if err := manager.swapSession(); err != nil {
		t.Fatalf("replacement authentication failed: %v", err)
	}
	cleanupStarted = true
	replacement := manager.session // swapSession has returned; publication is complete.
	defer replacement.Close()
	if replacement.ID == original.ID {
		t.Fatal("mock did not allocate a distinct replacement session")
	}
	select {
	case <-entered:
	case <-time.After(regressionWait):
		t.Fatal("cleanup did not reach the scheduling hook")
	}

	// Only now may the cleanup body select and close its receiver. The old
	// closure reads manager.session here; the fix already captured original.
	releaseOnce.Do(func() { close(release) })
	select {
	case <-done:
	case <-time.After(regressionWait):
		t.Fatal("cleanup did not complete after release")
	}
	snapshot := device.Snapshot()
	if len(snapshot.Closed) != 1 || snapshot.Closed[0] != original.ID {
		t.Fatalf("REGRESSION_WRONG_CLOSE: closed sessions %v; wanted original %d, replacement is %d", snapshot.Closed, original.ID, replacement.ID)
	}
	if len(snapshot.Active) != 1 || snapshot.Active[0] != replacement.ID {
		t.Fatalf("REGRESSION_WRONG_CLOSE: active sessions %v; wanted replacement %d", snapshot.Active, replacement.ID)
	}
	message := []byte("replacement session still works")
	command, err := commands.CreateEchoCommand(message)
	if err != nil {
		t.Fatal(err)
	}
	response, err := manager.SendEncryptedCommand(command)
	if err != nil {
		t.Fatalf("replacement session could not send encrypted Echo: %v", err)
	}
	echo, ok := response.(*commands.EchoResponse)
	if !ok || !bytes.Equal(echo.Data, message) {
		t.Fatalf("unexpected encrypted Echo response: %#v", response)
	}
}
