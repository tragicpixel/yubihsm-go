package yubihsm

// Level describes diagnostic verbosity. Larger values include more detail;
// these values are not interchangeable with another logging library's levels.
type Level int

const (
	// LevelNone disables logging when used as a verbosity threshold. It is not
	// an event level and the built-in adapters never emit it.
	LevelNone  Level = LogLevel_None
	LevelError Level = LogLevel_Error
	LevelWarn  Level = LogLevel_Warn
	LevelInfo  Level = LogLevel_Info
	LevelDebug Level = LogLevel_Debug
	LevelTrace Level = LogLevel_Trace
)

// Field is one structured log attribute. Values retain their types until an
// adapter renders them; in particular, errors are passed as error values.
type Field struct {
	Key   string
	Value any
}

// Logger receives diagnostic events from a SessionManager. Implementations own
// filtering and formatting and must support concurrent calls. Calls can occur
// while the manager holds its lock, so a logger must not call back into that
// manager. A manager's logger is fixed at construction.
//
// The manager supplies scalar fields and errors, never session/key objects or
// command payloads. Implementations must treat fields as read-only and copy the
// field slice if retaining it after Log returns. Logging is synchronous; adapters
// control any buffering.
type Logger interface {
	Log(level Level, message string, fields ...Field)
}

// LoggerFunc adapts a function to Logger. The function must satisfy Logger's
// concurrency contract. A nil LoggerFunc discards events.
type LoggerFunc func(level Level, message string, fields ...Field)

// Log forwards an event to f, or discards it when f is nil.
func (f LoggerFunc) Log(level Level, message string, fields ...Field) {
	if f != nil {
		f(level, message, fields...)
	}
}
