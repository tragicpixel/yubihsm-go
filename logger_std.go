package yubihsm

import (
	"fmt"
	"log"
	"strconv"
	"strings"
)

type stdLogger struct {
	logger   *log.Logger
	maxLevel Level
}

// NewStdLogger adapts logger using the existing maximum-verbosity convention:
// LevelError includes only errors, LevelWarn includes errors and warnings, and
// LevelTrace includes every event. Nonpositive thresholds discard all events;
// thresholds above LevelTrace include every defined event level.
//
// The supplied logger retains its destination, flags, and prefix. Fields are
// rendered in order as key=value pairs; strings, errors, and Stringer values are
// quoted. A nil logger returns a callable no-op Logger.
func NewStdLogger(logger *log.Logger, maxLevel Level) Logger {
	if logger == nil {
		return LoggerFunc(nil)
	}
	return &stdLogger{logger: logger, maxLevel: maxLevel}
}

func (l *stdLogger) Log(level Level, message string, fields ...Field) {
	if level < LevelError || level > LevelTrace || level > l.maxLevel {
		return
	}
	names := [...]string{"", "ERROR", "WARN", "INFO", "DEBUG", "TRACE"}
	var output strings.Builder
	output.WriteString(names[level])
	output.WriteByte(' ')
	output.WriteString(message)
	for _, field := range fields {
		output.WriteByte(' ')
		if field.Key == "" || strings.ContainsAny(field.Key, " \t\r\n=\"\\") {
			output.WriteString(strconv.Quote(field.Key))
		} else {
			output.WriteString(field.Key)
		}
		output.WriteByte('=')
		switch value := field.Value.(type) {
		case string:
			output.WriteString(strconv.Quote(value))
		case error, fmt.Stringer:
			output.WriteString(strconv.Quote(fmt.Sprint(value)))
		default:
			fmt.Fprint(&output, value)
		}
	}
	l.logger.Print(output.String())
}
