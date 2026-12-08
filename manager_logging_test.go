package yubihsm

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tragicpixel/yubihsm-go/commands"
	"github.com/tragicpixel/yubihsm-go/connector"
	"github.com/tragicpixel/yubihsm-go/internal/mockhsm"
)

// Keep the legacy constructor's exact function type source-compatible.
var _ func(connector.Connector, uint16, string, int) (*SessionManager, error) = NewSessionManager

type managerLogRecord struct {
	level   Level
	message string
	fields  []Field
}

type managerLogCapture struct {
	mu      sync.Mutex
	records []managerLogRecord
	closed  chan struct{}
}

func (c *managerLogCapture) Log(level Level, message string, fields ...Field) {
	c.mu.Lock()
	c.records = append(c.records, managerLogRecord{level, message, append([]Field(nil), fields...)})
	c.mu.Unlock()
	if c.closed != nil && message == "Old session closed" {
		c.closed <- struct{}{}
	}
}

func (c *managerLogCapture) snapshot() []managerLogRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]managerLogRecord(nil), c.records...)
}

func TestManagerLogsThroughInjectedLoggerBeforeAuthentication(t *testing.T) {
	capture := &managerLogCapture{}
	authErr := errors.New("injected authentication failure")
	loggedBeforeRequest := false
	c := regressionConnector{request: func(*commands.CommandMessage) ([]byte, error) {
		for _, record := range capture.snapshot() {
			if record.message == "Authenticating session" {
				loggedBeforeRequest = true
			}
		}
		return nil, authErr
	}}
	manager, err := NewSessionManagerWithLogger(c, 1, "test-secret-password", capture)
	if manager != nil || !errors.Is(err, authErr) {
		t.Fatalf("constructor returned manager=%v error=%v", manager, err)
	}
	if !loggedBeforeRequest {
		t.Fatal("injected logger was not installed before authentication")
	}
	var foundError bool
	for _, record := range capture.snapshot() {
		if strings.Contains(record.message, "test-secret-password") || strings.ContainsAny(record.message, "\r\n") {
			t.Fatalf("unexpected log message: %q", record.message)
		}
		for _, field := range record.fields {
			if field.Key != "error" || field.Value != authErr || record.level != LevelError {
				t.Fatalf("unexpected startup field: %#v at level %v", field, record.level)
			}
			foundError = true
		}
	}
	if !foundError {
		t.Fatal("authentication error did not retain its identity in a structured error field")
	}
}

func captureManagerDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	writer, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() { log.SetOutput(writer); log.SetFlags(flags); log.SetPrefix(prefix) })
	buffer := new(bytes.Buffer)
	log.SetOutput(buffer)
	log.SetFlags(0)
	log.SetPrefix("")
	return buffer
}

func TestManagerNilLoggerIsSilent(t *testing.T) {
	output := captureManagerDefaultLog(t)
	authErr := errors.New("authentication unavailable")
	c := regressionConnector{request: func(*commands.CommandMessage) ([]byte, error) { return nil, authErr }}
	for _, logger := range []Logger{nil, LoggerFunc(nil)} {
		if _, err := NewSessionManagerWithLogger(c, 1, "password", logger); !errors.Is(err, authErr) {
			t.Fatalf("unexpected constructor error: %v", err)
		}
	}
	if output.Len() != 0 {
		t.Fatalf("nil logger wrote to the process default: %s", output)
	}
}

func TestManagerLegacyConstructorUsesDefaultLoggerAndVerbosity(t *testing.T) {
	output := captureManagerDefaultLog(t)
	authErr := errors.New("authentication unavailable")
	c := regressionConnector{request: func(*commands.CommandMessage) ([]byte, error) { return nil, authErr }}
	for _, verbosity := range []int{-1, LogLevel_None, LogLevel_Error, LogLevel_Info, LogLevel_Debug, 99} {
		output.Reset()
		if _, err := NewSessionManager(c, 1, "password", verbosity); !errors.Is(err, authErr) {
			t.Fatalf("verbosity %d: %v", verbosity, err)
		}
		text := output.String()
		if verbosity <= LogLevel_None {
			if text != "" {
				t.Fatalf("verbosity %d should be silent: %s", verbosity, text)
			}
			continue
		}
		if !strings.Contains(text, "ERROR Session authentication failed") {
			t.Fatalf("verbosity %d did not reach log.Default: %s", verbosity, text)
		}
		if strings.Contains(text, "INFO ") != (verbosity >= LogLevel_Info) || strings.Contains(text, "DEBUG ") != (verbosity >= LogLevel_Debug) {
			t.Fatalf("verbosity %d was not preserved: %s", verbosity, text)
		}
	}
}

func TestManagerLoggersAreIndependentAndConcurrent(t *testing.T) {
	first, second := &managerLogCapture{}, &managerLogCapture{}
	managers := []*SessionManager{{logger: first}, {logger: second}}
	var workers sync.WaitGroup
	for index, manager := range managers {
		for n := 0; n < 16; n++ {
			workers.Add(1)
			go func(manager *SessionManager, index int) {
				defer workers.Done()
				manager.log(LevelDebug, "Instance event", Field{"instance", index})
			}(manager, index)
		}
	}
	workers.Wait()
	for index, capture := range []*managerLogCapture{first, second} {
		records := capture.snapshot()
		if len(records) != 16 {
			t.Fatalf("instance %d received %d events", index, len(records))
		}
		for _, record := range records {
			if record.level != LevelDebug || len(record.fields) != 1 || record.fields[0] != (Field{"instance", index}) {
				t.Fatalf("instance %d received wrong event: %#v", index, record)
			}
		}
	}
}

func TestManagerStructuredSessionLifecycleLogs(t *testing.T) {
	device := mockhsm.New("password")
	capture := &managerLogCapture{closed: make(chan struct{}, 1)}
	// Initialize directly to exercise real swaps without starting the unrelated
	// long-lived keepalive routine; its shutdown behavior predates this refactor.
	manager := &SessionManager{connector: device, authKeyID: 1, password: "password", logger: capture}
	if err := manager.swapSession(); err != nil {
		t.Fatal(err)
	}
	originalID := manager.session.ID
	if err := manager.swapSession(); err != nil {
		t.Fatal(err)
	}
	replacement := manager.session
	defer replacement.Close()
	select {
	case <-capture.closed:
	case <-time.After(regressionWait):
		t.Fatal("old session closure was not logged")
	}
	state := device.Snapshot()
	if len(state.Closed) != 1 || state.Closed[0] != originalID {
		t.Fatalf("unexpected closed sessions: %v", state.Closed)
	}
	command, _ := commands.CreateEchoCommand([]byte("check logging"))
	if _, err := manager.SendEncryptedCommand(command); err != nil {
		t.Fatal(err)
	}
	var foundSwap, foundHealth bool
	for _, record := range capture.snapshot() {
		fields := make(map[string]any, len(record.fields))
		for _, field := range record.fields {
			fields[field.Key] = field.Value
		}
		if record.message == "Session swap completed" && fields["previous_session_id"] == originalID {
			foundSwap = record.level == LevelInfo && fields["session_id"] == replacement.ID
		}
		if record.message == "Session health check" {
			foundHealth = record.level == LevelTrace && fields["session_id"] == replacement.ID && fields["message_count"] == uint32(2) && fields["message_limit"] == 10000
		}
	}
	if !foundSwap || !foundHealth {
		t.Fatalf("missing typed lifecycle fields: swap=%v health=%v", foundSwap, foundHealth)
	}
}
