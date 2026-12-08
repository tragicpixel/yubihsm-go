package yubihsm

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
)

func TestStdLoggerVerbosityThresholds(t *testing.T) {
	for threshold := -1; threshold <= 6; threshold++ {
		t.Run(fmt.Sprintf("threshold_%d", threshold), func(t *testing.T) {
			var output bytes.Buffer
			logger := NewStdLogger(log.New(&output, "", 0), Level(threshold))
			for level := LevelError; level <= LevelTrace; level++ {
				logger.Log(level, fmt.Sprintf("event-%d", level))
			}
			for level := LevelError; level <= LevelTrace; level++ {
				got := strings.Contains(output.String(), fmt.Sprintf("event-%d", level))
				if want := threshold >= int(level); got != want {
					t.Errorf("level %d emitted=%v, want %v; output %q", level, got, want, output.String())
				}
			}
		})
	}
}

func TestStdLoggerPreservesLoggerAndFieldOrder(t *testing.T) {
	var output bytes.Buffer
	standard := log.New(&output, "application: ", log.Lmsgprefix)
	logger := NewStdLogger(standard, LevelTrace)
	logger.Log(LevelWarn, "close failed",
		Field{Key: "session_id", Value: uint8(7)},
		Field{Key: "detail", Value: "line one\nline two"},
		Field{Key: "error", Value: errors.New("connection refused")},
		Field{Key: "retry", Value: true},
	)
	want := "application: WARN close failed session_id=7 detail=\"line one\\nline two\" error=\"connection refused\" retry=true\n"
	if got := output.String(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if standard.Writer() != &output || standard.Prefix() != "application: " || standard.Flags() != log.Lmsgprefix {
		t.Fatal("adapter changed the caller's logger configuration")
	}
}

type countedLogStringer struct{ calls *int }

func (v countedLogStringer) String() string {
	(*v.calls)++
	return "rendered value"
}

func TestStdLoggerFiltersBeforeRendering(t *testing.T) {
	var output bytes.Buffer
	logger := NewStdLogger(log.New(&output, "", 0), LevelWarn)
	calls := 0
	field := Field{Key: "value", Value: countedLogStringer{&calls}}
	for _, level := range []Level{LevelInfo, LevelDebug, LevelTrace, LevelNone, -1, 99} {
		logger.Log(level, "discarded", field)
	}
	if calls != 0 || output.Len() != 0 {
		t.Fatalf("disabled event was rendered: calls=%d output=%q", calls, output.String())
	}
	logger.Log(LevelWarn, "visible", field)
	if calls != 1 || output.String() != "WARN visible value=\"rendered value\"\n" {
		t.Fatalf("enabled event was not rendered correctly: calls=%d output=%q", calls, output.String())
	}
}

func TestStdLoggerNilAndInvalidEvents(t *testing.T) {
	logger := NewStdLogger(nil, LevelTrace)
	if logger == nil {
		t.Fatal("nil input should produce a callable no-op logger")
	}
	logger.Log(LevelError, "discarded")
	var output bytes.Buffer
	logger = NewStdLogger(log.New(&output, "", 0), 99)
	for _, level := range []Level{-1, LevelNone, 6, 99} {
		logger.Log(level, "invalid")
	}
	if output.Len() != 0 {
		t.Fatalf("emitted invalid levels: %q", output.String())
	}
}

func TestStdLoggerConcurrentEventsStayWhole(t *testing.T) {
	var output bytes.Buffer
	logger := NewStdLogger(log.New(&output, "", 0), LevelInfo)
	const count = 64
	var workers sync.WaitGroup
	for i := 0; i < count; i++ {
		workers.Add(1)
		go func(id int) {
			defer workers.Done()
			logger.Log(LevelInfo, "event", Field{Key: "id", Value: id})
		}(i)
	}
	workers.Wait()
	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	if len(lines) != count {
		t.Fatalf("got %d records, want %d", len(lines), count)
	}
	seen := make(map[string]bool, count)
	for _, line := range lines {
		seen[line] = true
	}
	for i := 0; i < count; i++ {
		if !seen[fmt.Sprintf("INFO event id=%d", i)] {
			t.Errorf("missing or interleaved event %d", i)
		}
	}
}
