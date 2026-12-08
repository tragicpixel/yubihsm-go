package yubihsm

import (
	"context"
	"log/slog"
)

type slogLogger struct{ logger *slog.Logger }

// NewSlogLogger adapts logger, preserving its handler, attributes, groups, and
// filtering. Trace maps to slog.Level(-8); the other levels map to their named
// slog counterparts. Enable level -8 in the handler to include trace events.
//
// Events use context.Background because SessionManager operations do not accept
// contexts. A nil logger returns a callable no-op Logger.
func NewSlogLogger(logger *slog.Logger) Logger {
	if logger == nil {
		return LoggerFunc(nil)
	}
	return &slogLogger{logger: logger}
}

func (l *slogLogger) Log(level Level, message string, fields ...Field) {
	var target slog.Level
	switch level {
	case LevelError:
		target = slog.LevelError
	case LevelWarn:
		target = slog.LevelWarn
	case LevelInfo:
		target = slog.LevelInfo
	case LevelDebug:
		target = slog.LevelDebug
	case LevelTrace:
		target = slog.Level(-8)
	default:
		return
	}
	ctx := context.Background()
	if !l.logger.Enabled(ctx, target) {
		return
	}
	attrs := make([]slog.Attr, len(fields))
	for i, field := range fields {
		attrs[i] = slog.Any(field.Key, field.Value)
	}
	l.logger.LogAttrs(ctx, target, message, attrs...)
}
