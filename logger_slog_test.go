package yubihsm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type adapterRecordingState struct {
	mu      sync.Mutex
	records []slog.Record
}

type adapterRecordingHandler struct {
	state   *adapterRecordingState
	minimum slog.Level
	attrs   []slog.Attr
}

func (h adapterRecordingHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minimum
}

func (h adapterRecordingHandler) Handle(_ context.Context, record slog.Record) error {
	copyRecord := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	copyRecord.AddAttrs(h.attrs...)
	record.Attrs(func(attr slog.Attr) bool { copyRecord.AddAttrs(attr); return true })
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	h.state.records = append(h.state.records, copyRecord)
	return nil
}

func (h adapterRecordingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return h
}

func (h adapterRecordingHandler) WithGroup(name string) slog.Handler {
	// Group behavior is exercised with the standard JSON handler below. The
	// adapter must use the supplied Logger without deriving another logger.
	panic("unexpected WithGroup on the recording handler: " + name)
}

func TestSlogLoggerLevelMapping(t *testing.T) {
	state := &adapterRecordingState{}
	logger := NewSlogLogger(slog.New(adapterRecordingHandler{state: state, minimum: slog.Level(-8)}))
	cases := []struct {
		level Level
		want  slog.Level
	}{
		{LevelError, slog.LevelError},
		{LevelWarn, slog.LevelWarn},
		{LevelInfo, slog.LevelInfo},
		{LevelDebug, slog.LevelDebug},
		{LevelTrace, slog.Level(-8)},
	}
	for _, test := range cases {
		logger.Log(test.level, "session event")
	}
	for _, level := range []Level{LevelNone, Level(-1), Level(99)} {
		logger.Log(level, "invalid event")
	}
	if len(state.records) != len(cases) {
		t.Fatalf("got %d records, want %d", len(state.records), len(cases))
	}
	for i, record := range state.records {
		if record.Level != cases[i].want || record.Message != "session event" {
			t.Errorf("record %d: level=%v message=%q", i, record.Level, record.Message)
		}
	}
}

func TestSlogLoggerPreservesFields(t *testing.T) {
	state := &adapterRecordingState{}
	logger := NewSlogLogger(slog.New(adapterRecordingHandler{state: state, minimum: slog.LevelInfo}))
	failure := errors.New("authentication failed")
	logger.Log(LevelError, "session failed",
		Field{Key: "session_id", Value: uint8(7)},
		Field{Key: "message_count", Value: 42},
		Field{Key: "elapsed", Value: time.Second},
		Field{Key: "error", Value: failure},
	)
	if len(state.records) != 1 {
		t.Fatalf("got %d records, want one", len(state.records))
	}
	var attrs []slog.Attr
	state.records[0].Attrs(func(attr slog.Attr) bool { attrs = append(attrs, attr); return true })
	if len(attrs) != 4 {
		t.Fatalf("got attributes %v, want four ordered attributes", attrs)
	}
	if attrs[0].Key != "session_id" || attrs[0].Value.Kind() != slog.KindUint64 || attrs[0].Value.Uint64() != 7 {
		t.Errorf("session ID type/value changed: %v", attrs[0])
	}
	if attrs[1].Key != "message_count" || attrs[1].Value.Kind() != slog.KindInt64 || attrs[1].Value.Int64() != 42 {
		t.Errorf("message count type/value changed: %v", attrs[1])
	}
	if attrs[2].Key != "elapsed" || attrs[2].Value.Kind() != slog.KindDuration || attrs[2].Value.Duration() != time.Second {
		t.Errorf("duration type/value changed: %v", attrs[2])
	}
	if attrs[3].Key != "error" || attrs[3].Value.Any() != failure {
		t.Errorf("error identity changed: %v", attrs[3])
	}
}

type adapterCountingLogValue struct{ calls *atomic.Int32 }

func (value adapterCountingLogValue) LogValue() slog.Value {
	value.calls.Add(1)
	return slog.StringValue("evaluated")
}

func TestSlogLoggerHonorsHandlerFiltering(t *testing.T) {
	var output bytes.Buffer
	var calls atomic.Int32
	logger := NewSlogLogger(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelWarn})))
	field := Field{Key: "detail", Value: adapterCountingLogValue{calls: &calls}}
	logger.Log(LevelDebug, "filtered", field)
	logger.Log(LevelTrace, "also filtered", field)
	if output.Len() != 0 || calls.Load() != 0 {
		t.Fatalf("disabled records rendered output or resolved a field: output=%q calls=%d", output.String(), calls.Load())
	}
	logger.Log(LevelWarn, "visible", field)
	if calls.Load() != 1 {
		t.Fatalf("enabled field was resolved %d times, want one", calls.Load())
	}
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	if record["msg"] != "visible" || record["detail"] != "evaluated" {
		t.Fatalf("unexpected enabled record: %v", record)
	}
}

func TestSlogLoggerRetainsConfiguredAttributesAndGroups(t *testing.T) {
	var output bytes.Buffer
	backend := slog.New(slog.NewJSONHandler(&output, nil)).With("component", "yubihsm").WithGroup("session")
	NewSlogLogger(backend).Log(LevelInfo, "connected", Field{Key: "id", Value: uint8(9)})
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	session, ok := record["session"].(map[string]any)
	if !ok || session["id"] != float64(9) || record["component"] != "yubihsm" || record["msg"] != "connected" {
		t.Fatalf("configured logger attributes/groups were lost: %v", record)
	}
}

func TestSlogLoggerConcurrentUse(t *testing.T) {
	state := &adapterRecordingState{}
	logger := NewSlogLogger(slog.New(adapterRecordingHandler{state: state, minimum: slog.LevelInfo}))
	const workers, perWorker = 8, 20
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for sequence := 0; sequence < perWorker; sequence++ {
				logger.Log(LevelInfo, "event", Field{Key: "worker", Value: worker}, Field{Key: "sequence", Value: sequence})
			}
		}(worker)
	}
	wg.Wait()
	if len(state.records) != workers*perWorker {
		t.Fatalf("got %d records, want %d", len(state.records), workers*perWorker)
	}
	seen := make(map[[2]int64]bool)
	for _, record := range state.records {
		var key [2]int64
		record.Attrs(func(attr slog.Attr) bool {
			switch attr.Key {
			case "worker":
				key[0] = attr.Value.Int64()
			case "sequence":
				key[1] = attr.Value.Int64()
			}
			return true
		})
		if key[0] < 0 || key[0] >= workers || key[1] < 0 || key[1] >= perWorker || seen[key] {
			t.Fatalf("invalid or repeated concurrent event: %v", key)
		}
		seen[key] = true
	}
}

func TestSlogLoggerNilBackend(t *testing.T) {
	logger := NewSlogLogger(nil)
	if logger == nil {
		t.Fatal("nil backend should produce a callable no-op logger")
	}
	logger.Log(LevelError, "discarded", Field{Key: "error", Value: errors.New("ignored")})
}
