package yubihsm

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
)

// Existing constructors, methods, and custom connectors remain source compatible.
var (
	_ connector.Connector                                                        = regressionConnector{}
	_ func(*SessionManager)                                                      = (*SessionManager).Destroy
	_ func(*SessionManager, *commands.CommandMessage) (commands.Response, error) = (*SessionManager).SendEncryptedCommand
	_ func(*SessionManager, *commands.CommandMessage) (commands.Response, error) = (*SessionManager).SendCommand
)

type lifecycleConnector struct {
	device  *mockhsm.Device
	request func(context.Context, *commands.CommandMessage) ([]byte, error)
}

func (c lifecycleConnector) Request(command *commands.CommandMessage) ([]byte, error) {
	return c.RequestContext(context.Background(), command)
}

func (c lifecycleConnector) RequestContext(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
	return c.request(ctx, command)
}

func (c lifecycleConnector) GetStatus() (*connector.StatusResponse, error) {
	return c.device.GetStatus()
}

func awaitLifecycle[T any](t *testing.T, result <-chan T) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(regressionWait):
		t.Fatal("lifecycle operation did not finish")
		var zero T
		return zero
	}
}

func closeAsync(manager *SessionManager) <-chan error {
	result := make(chan error, 1)
	go func() { result <- manager.Close() }()
	return result
}

func TestCloseJoinsKeepaliveAndIsConcurrentSafe(t *testing.T) {
	device := mockhsm.New("password")
	manager, err := NewSessionManager(device, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	results := make(chan error, 16)
	for i := 0; i < cap(results); i++ {
		go func() { results <- manager.Close() }()
	}
	for i := 0; i < cap(results); i++ {
		if err := awaitLifecycle(t, results); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := device.Snapshot()
	if len(snapshot.Closed) != 1 || len(snapshot.Active) != 0 {
		t.Fatalf("shutdown did not close exactly one session: %+v", snapshot)
	}
	if _, err := manager.GetSessionID(); err == nil {
		t.Fatal("closed manager exposes a session")
	}
	// Close waits for the keepalive worker even when its timer has never fired.
	select {
	case <-manager.closeDone:
	default:
		t.Fatal("shutdown did not complete")
	}
}

func TestCloseWaitsForKeepaliveWorker(t *testing.T) {
	device := mockhsm.New("password")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	logger := LoggerFunc(func(_ Level, message string, _ ...Field) {
		if message == "Keepalive timer tripped; sending echo command" {
			close(entered)
			<-release
		}
	})
	manager, err := NewSessionManagerWithLogger(device, 1, "password", logger)
	if err != nil {
		t.Fatal(err)
	}
	manager.keepAlive.Reset(0)
	awaitLifecycle(t, entered)
	closed := closeAsync(manager)
	awaitLifecycle(t, manager.lifetime.Done())
	select {
	case err := <-closed:
		t.Fatalf("Close returned while keepalive was still running: %v", err)
	default:
	}
	releaseOnce.Do(func() { close(release) })
	if err := awaitLifecycle(t, closed); err != nil {
		t.Fatal(err)
	}
	if state := device.Snapshot(); state.Requests != 3 || len(state.Active) != 0 {
		t.Fatalf("keepalive sent work after shutdown: %+v", state)
	}
}

func TestCloseGivesCleanupAnIndependentDeadline(t *testing.T) {
	device := mockhsm.New("password")
	cleanupSeen := false
	c := lifecycleConnector{device: device, request: func(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeSessionMessage {
			cleanupSeen = true
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > cleanupTimeout || ctx.Err() != nil {
				t.Errorf("cleanup context is canceled or unbounded: deadline=%v err=%v", deadline, ctx.Err())
			}
		}
		return device.Request(command)
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	if err := awaitLifecycle(t, closeAsync(manager)); err != nil {
		t.Fatal(err)
	}
	if !cleanupSeen {
		t.Fatal("shutdown skipped device cleanup")
	}
}

func TestCloseRejectsReplacementAuthenticatedDuringShutdown(t *testing.T) {
	device := mockhsm.New("password")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	var authentications atomic.Int32
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		response, err := device.Request(command)
		if err == nil && command.CommandType == commands.CommandTypeAuthenticateSession && authentications.Add(1) == 2 {
			close(entered)
			<-release // Legacy connector deliberately cannot observe cancellation.
		}
		return response, err
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	swapResult := make(chan error, 1)
	go func() { swapResult <- manager.swapSession() }()
	awaitLifecycle(t, entered)
	closed := closeAsync(manager)
	awaitLifecycle(t, manager.lifetime.Done())
	select {
	case err := <-closed:
		t.Fatalf("Close returned before the replacement finished: %v", err)
	default:
	}
	releaseOnce.Do(func() { close(release) })
	if err := awaitLifecycle(t, swapResult); !errors.Is(err, context.Canceled) {
		t.Fatalf("replacement error = %v, wanted cancellation", err)
	}
	if err := awaitLifecycle(t, closed); err != nil {
		t.Fatal(err)
	}
	snapshot := device.Snapshot()
	if len(snapshot.Created) != 2 || len(snapshot.Closed) != 2 || len(snapshot.Active) != 0 {
		t.Fatalf("replacement survived shutdown: %+v", snapshot)
	}
}

func TestCloseWaitsForOldSessionCleanup(t *testing.T) {
	device := mockhsm.New("password")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeSessionMessage && *command.SessionID == 1 {
			close(entered)
			<-release
		}
		return device.Request(command)
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.swapSession(); err != nil {
		t.Fatal(err)
	}
	awaitLifecycle(t, entered)
	closed := closeAsync(manager)
	awaitLifecycle(t, manager.lifetime.Done())
	select {
	case err := <-closed:
		t.Fatalf("Close did not join old session cleanup: %v", err)
	default:
	}
	releaseOnce.Do(func() { close(release) })
	if err := awaitLifecycle(t, closed); err != nil {
		t.Fatal(err)
	}
	if snapshot := device.Snapshot(); len(snapshot.Active) != 0 || len(snapshot.Closed) != 2 {
		t.Fatalf("cleanup left a session open: %+v", snapshot)
	}
}

func TestCloseCancelsInFlightRequest(t *testing.T) {
	device := mockhsm.New("password")
	entered := make(chan struct{})
	c := lifecycleConnector{device: device, request: func(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeEcho {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return device.Request(command)
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	command, _ := commands.CreateEchoCommand(nil)
	result := make(chan error, 1)
	go func() { _, err := manager.SendCommand(command); result <- err }()
	awaitLifecycle(t, entered)
	if err := awaitLifecycle(t, closeAsync(manager)); err != nil {
		t.Fatal(err)
	}
	if err := awaitLifecycle(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("in-flight command was not canceled: %v", err)
	}
}

func TestQueuedCommandCanBeCanceled(t *testing.T) {
	device := mockhsm.New("password")
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	c := lifecycleConnector{device: device, request: func(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeEcho {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return device.Request(command)
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	command, _ := commands.CreateEchoCommand(nil)
	active := make(chan error, 1)
	go func() { _, err := manager.SendCommand(command); active <- err }()
	awaitLifecycle(t, entered)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	queued := make(chan error, 1)
	go func() { _, err := manager.SendEncryptedCommandContext(ctx, command); queued <- err }()
	if err := awaitLifecycle(t, queued); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued command did not honor deadline: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := awaitLifecycle(t, active); err != nil {
		t.Fatal(err)
	}
}

func TestCloseDoesNotRestartKeepalive(t *testing.T) {
	device := mockhsm.New("password")
	entered := make(chan struct{})
	var first atomic.Bool
	c := lifecycleConnector{device: device, request: func(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeSessionMessage && first.CompareAndSwap(false, true) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return device.Request(command)
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	manager.keepAlive.Reset(0)
	awaitLifecycle(t, entered)
	// The canceled encrypted request leaves uncertain channel state, so device
	// cleanup may fail. Shutdown must still join the worker without reconnecting.
	_ = awaitLifecycle(t, closeAsync(manager))
	if snapshot := device.Snapshot(); len(snapshot.Created) != 1 {
		t.Fatalf("keepalive created a replacement during shutdown: %+v", snapshot)
	}
	if manager.keepAlive.Stop() {
		t.Fatal("keepalive timer was rearmed after Close")
	}
}

func TestClosedManagerCannotScheduleHealthSwap(t *testing.T) {
	device := mockhsm.New("password")
	manager, err := NewSessionManager(device, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	manager.lock.Lock()
	manager.session.Counter = 9000
	manager.lock.Unlock()
	_ = awaitLifecycle(t, closeAsync(manager)) // Synthetic counter can make cleanup fail.
	before := device.Snapshot()
	command, _ := commands.CreateEchoCommand(nil)
	if _, err := manager.SendEncryptedCommand(command); err == nil {
		t.Fatal("closed manager accepted command")
	}
	if err := manager.swapSession(); err == nil {
		t.Fatal("closed manager accepted session replacement")
	}
	if after := device.Snapshot(); after.Requests != before.Requests {
		t.Fatalf("closed manager contacted the device: before=%+v after=%+v", before, after)
	}
}

func TestConcurrentCloseRetainsCleanupError(t *testing.T) {
	device := mockhsm.New("password")
	cleanupErr := errors.New("injected close failure")
	c := regressionConnector{request: func(command *commands.CommandMessage) ([]byte, error) {
		if command.CommandType == commands.CommandTypeSessionMessage {
			return nil, cleanupErr
		}
		return device.Request(command)
	}}
	manager, err := NewSessionManager(c, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	first, second := closeAsync(manager), closeAsync(manager)
	for _, result := range []<-chan error{first, second} {
		if err := awaitLifecycle(t, result); !errors.Is(err, cleanupErr) {
			t.Fatalf("lost cleanup error: %v", err)
		}
	}
	manager.Destroy()
	if err := manager.Close(); !errors.Is(err, cleanupErr) {
		t.Fatalf("repeated close changed result: %v", err)
	}
}

func TestGetSessionIDDuringReplacement(t *testing.T) {
	device := mockhsm.NewWithLimit("password", 256)
	manager, err := NewSessionManager(device, 1, "password", LogLevel_None)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Destroy()
	stop := make(chan struct{})
	readers := make(chan error, 4)
	for i := 0; i < cap(readers); i++ {
		go func() {
			for {
				select {
				case <-stop:
					readers <- nil
					return
				default:
					if _, err := manager.GetSessionID(); err != nil {
						readers <- err
						return
					}
				}
			}
		}()
	}
	for i := 0; i < 10; i++ {
		if err := manager.swapSession(); err != nil {
			t.Error(err)
			break
		}
	}
	close(stop)
	for i := 0; i < cap(readers); i++ {
		if err := awaitLifecycle(t, readers); err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagerConstructorContextCancelsAuthentication(t *testing.T) {
	device := mockhsm.New("password")
	entered := make(chan struct{})
	c := lifecycleConnector{device: device, request: func(ctx context.Context, command *commands.CommandMessage) ([]byte, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		manager, err := NewSessionManagerContext(ctx, c, 1, "password", LogLevel_None)
		if manager != nil {
			manager.Destroy()
			result <- errors.New("constructor returned canceled manager")
			return
		}
		result <- err
	}()
	awaitLifecycle(t, entered)
	cancel()
	if err := awaitLifecycle(t, result); !errors.Is(err, context.Canceled) {
		t.Fatalf("constructor ignored cancellation: %v", err)
	}
}
