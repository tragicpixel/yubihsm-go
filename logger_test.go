package yubihsm

import (
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLoggerFuncPreservesEvent(t *testing.T) {
	wantError := errors.New("example error")
	wantFields := []Field{{Key: "session_id", Value: uint8(3)}, {Key: "error", Value: wantError}}
	called := false
	var logger Logger = LoggerFunc(func(level Level, message string, fields ...Field) {
		called = true
		if level != LevelWarn || message != "session close failed" {
			t.Errorf("unexpected event: %v %q", level, message)
		}
		if !reflect.DeepEqual(fields, wantFields) || fields[1].Value != wantError {
			t.Errorf("fields or error identity changed: %#v", fields)
		}
	})
	logger.Log(LevelWarn, "session close failed", wantFields...)
	if !called {
		t.Fatal("logger function was not called")
	}
}

func TestNilLoggerFuncDiscardsEvents(t *testing.T) {
	var f LoggerFunc
	var logger Logger = f
	logger.Log(LevelError, "discarded", Field{Key: "value", Value: 1})
}

func TestLoggerFuncConcurrentCalls(t *testing.T) {
	var calls atomic.Int64
	logger := LoggerFunc(func(Level, string, ...Field) { calls.Add(1) })
	var workers sync.WaitGroup
	for i := 0; i < 16; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 20; j++ {
				logger.Log(LevelInfo, "event")
			}
		}()
	}
	workers.Wait()
	if got := calls.Load(); got != 320 {
		t.Fatalf("got %d events, want 320", got)
	}
}
