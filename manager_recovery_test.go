package yubihsm

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
	"github.com/tragicpixel/yubihsm-go/securechannel"
)

func TestUnknownOutcomeIsNotReplayedAndNextCommandRecovers(t *testing.T) {
	device := mockhsm.New("password")
	lostResponse := errors.New("response lost after execution")
	var encryptedRequests atomic.Int32
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		response, err := device.Request(command)
		if command.CommandType == commands.CommandTypeSessionMessage && encryptedRequests.Add(1) == 1 && err == nil {
			return nil, lostResponse
		}
		return response, err
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	originalID, _ := manager.GetSessionID()
	command, _ := commands.CreateEchoCommand([]byte("first operation"))
	_, err = manager.SendEncryptedCommand(command)
	var unknown *securechannel.OutcomeUnknownError
	if !errors.Is(err, securechannel.ErrOutcomeUnknown) || !errors.Is(err, lostResponse) || !errors.As(err, &unknown) {
		t.Fatalf("lost outcome/cause: %v", err)
	}
	if state := device.Snapshot(); len(state.Created) != 1 || encryptedRequests.Load() != 1 {
		t.Fatalf("failed call replayed or started recovery before returning: %+v", state)
	}
	next, _ := commands.CreateEchoCommand([]byte("second operation"))
	response, err := manager.SendEncryptedCommand(next)
	if err != nil {
		t.Fatal(err)
	}
	echo, ok := response.(*commands.EchoResponse)
	if !ok || !bytes.Equal(echo.Data, next.Data) {
		t.Fatalf("incorrect recovery response: %#v", response)
	}
	replacementID, _ := manager.GetSessionID()
	if replacementID == originalID || encryptedRequests.Load() != 2 {
		t.Fatalf("recovery reused or replayed the first command: sessions %d/%d, requests %d", originalID, replacementID, encryptedRequests.Load())
	}
}

func TestRecoveryWaitsForExistingReplacement(t *testing.T) {
	device := mockhsm.New("password")
	entered, release := make(chan struct{}), make(chan struct{})
	waiting := make(chan struct{})
	var swapAttempts atomic.Int32
	logger := LoggerFunc(func(_ Level, message string, _ ...Field) {
		if message == "Trying to swap session" && swapAttempts.Add(1) == 3 {
			close(waiting)
		}
	})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	var creates, encryptedRequests atomic.Int32
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeCreateSession && creates.Add(1) == 2 {
			close(entered)
			<-release
		}
		response, err := device.Request(command)
		if command.CommandType == commands.CommandTypeSessionMessage && encryptedRequests.Add(1) == 1 && err == nil {
			return nil, errors.New("lost response")
		}
		return response, err
	}}
	manager, err := NewSessionManagerWithLogger(c, 1, "password", logger)
	if err != nil {
		t.Fatal(err)
	}
	original := manager.session
	swapped := make(chan error, 1)
	go func() { swapped <- manager.replaceSessionContext(context.Background(), original, true) }()
	awaitLifecycle(t, entered)
	command, _ := commands.CreateEchoCommand([]byte("uncertain"))
	if _, err := manager.SendEncryptedCommand(command); !errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatalf("unexpected failure: %v", err)
	}
	next := make(chan error, 1)
	go func() { _, err := manager.SendEncryptedCommand(command); next <- err }()
	awaitLifecycle(t, waiting)
	// The next request must release the command lock before waiting for the
	// existing publisher. Closing the gate exposes a deadlock or duplicate swap.
	releaseOnce.Do(func() { close(release) })
	if err := awaitLifecycle(t, swapped); err != nil {
		t.Fatal(err)
	}
	if err := awaitLifecycle(t, next); err != nil {
		t.Fatal(err)
	}
	if creates.Load() != 2 || encryptedRequests.Load() != 2 {
		t.Fatalf("duplicate recovery or replay: creates=%d encrypted=%d", creates.Load(), encryptedRequests.Load())
	}
	if err := awaitLifecycle(t, closeAsync(manager)); err != nil {
		t.Fatal(err)
	}
}

func TestStaleBackgroundReplacementDoesNotReplaceRecoveredSession(t *testing.T) {
	device := mockhsm.New("password")
	var dropped atomic.Bool
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		response, err := device.Request(command)
		if command.CommandType == commands.CommandTypeSessionMessage && dropped.CompareAndSwap(false, true) && err == nil {
			return nil, errors.New("lost response")
		}
		return response, err
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	observed := manager.session
	command, _ := commands.CreateEchoCommand(nil)
	if _, err := manager.SendEncryptedCommand(command); !errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	if _, err := manager.SendEncryptedCommand(command); err != nil {
		t.Fatal(err)
	}
	recovered, _ := manager.GetSessionID()
	// Simulate a worker scheduled for the old session but not run until after
	// the foreground caller completed recovery.
	if err := manager.replaceSessionContext(context.Background(), observed, true); err != nil {
		t.Fatal(err)
	}
	current, _ := manager.GetSessionID()
	if current != recovered || len(device.Snapshot().Created) != 2 {
		t.Fatal("stale background work replaced the recovery session")
	}
}

func TestRecoveryFailureDoesNotSendQueuedCommandOrRetryAuthentication(t *testing.T) {
	device := mockhsm.New("password")
	authErr := errors.New("authentication unavailable")
	var creates, encryptedRequests atomic.Int32
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeCreateSession && creates.Add(1) == 2 {
			return nil, authErr
		}
		response, err := device.Request(command)
		if command.CommandType == commands.CommandTypeSessionMessage && encryptedRequests.Add(1) == 1 && err == nil {
			return nil, errors.New("lost response")
		}
		return response, err
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	command, _ := commands.CreateEchoCommand(nil)
	if _, err := manager.SendEncryptedCommand(command); !errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	if _, err := manager.SendEncryptedCommand(command); !errors.Is(err, authErr) || errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatalf("recovery error did not distinguish an unsent command: %v", err)
	}
	if creates.Load() != 2 || encryptedRequests.Load() != 1 {
		t.Fatalf("retried authentication or sent command after recovery failed: creates=%d encrypted=%d", creates.Load(), encryptedRequests.Load())
	}
	if _, err := manager.SendEncryptedCommand(command); err != nil {
		t.Fatal(err)
	}
	if creates.Load() != 3 || encryptedRequests.Load() != 2 {
		t.Fatal("later call did not recover once")
	}
}

func TestConcurrentCommandsShareRecovery(t *testing.T) {
	device := mockhsm.New("password")
	var dropped atomic.Bool
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		response, err := device.Request(command)
		if command.CommandType == commands.CommandTypeSessionMessage && dropped.CompareAndSwap(false, true) && err == nil {
			return nil, errors.New("lost response")
		}
		return response, err
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	command, _ := commands.CreateEchoCommand(nil)
	if _, err := manager.SendEncryptedCommand(command); !errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	results := make(chan error, 16)
	for i := 0; i < cap(results); i++ {
		go func(i int) {
			command, _ := commands.CreateEchoCommand([]byte{byte(i)})
			response, err := manager.SendEncryptedCommand(command)
			if err == nil {
				echo, ok := response.(*commands.EchoResponse)
				if !ok || !bytes.Equal(echo.Data, command.Data) {
					err = errors.New("wrong response after recovery")
				}
			}
			results <- err
		}(i)
	}
	for i := 0; i < cap(results); i++ {
		if err := awaitLifecycle(t, results); err != nil {
			t.Fatal(err)
		}
	}
	if len(device.Snapshot().Created) != 2 {
		t.Fatal("concurrent callers created extra recovery sessions")
	}
}

func TestCanceledRecoveryWaitDoesNotSendCommand(t *testing.T) {
	device := mockhsm.New("password")
	entered, release := make(chan struct{}), make(chan struct{})
	waiting := make(chan struct{})
	var swapAttempts atomic.Int32
	logger := LoggerFunc(func(_ Level, message string, _ ...Field) {
		if message == "Trying to swap session" && swapAttempts.Add(1) == 3 {
			close(waiting)
		}
	})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	var creates, encryptedRequests atomic.Int32
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeCreateSession && creates.Add(1) == 2 {
			close(entered)
			<-release
		}
		response, err := device.Request(command)
		if command.CommandType == commands.CommandTypeSessionMessage && encryptedRequests.Add(1) == 1 && err == nil {
			return nil, errors.New("lost response")
		}
		return response, err
	}}
	manager, err := NewSessionManagerWithLogger(c, 1, "password", logger)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := commands.CreateEchoCommand(nil)
	if _, err := manager.SendEncryptedCommand(command); !errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatal(err)
	}
	swapped := make(chan error, 1)
	go func() { swapped <- manager.swapSession() }()
	awaitLifecycle(t, entered)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := manager.SendEncryptedCommandContext(ctx, command); result <- err }()
	awaitLifecycle(t, waiting)
	cancel()
	if err := awaitLifecycle(t, result); !errors.Is(err, context.Canceled) || errors.Is(err, securechannel.ErrOutcomeUnknown) {
		t.Fatalf("canceled waiter: %v", err)
	}
	if encryptedRequests.Load() != 1 {
		t.Fatal("canceled recovery waiter sent command")
	}
	releaseOnce.Do(func() { close(release) })
	if err := awaitLifecycle(t, swapped); err != nil {
		t.Fatal(err)
	}
	if err := awaitLifecycle(t, closeAsync(manager)); err != nil {
		t.Fatal(err)
	}
}
