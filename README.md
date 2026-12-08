# yubihsm-go
Yubihsm-go is a minimal implementation of the securechannel and connector protocol of the YubiHSM2.

Requires Go 1.26 or newer.

It also implements a simple SessionManager which keeps connections alive and swaps them if the maximum number of
messages is depleted.

Currently the following commands are implemented:

 * DeviceInfo
 * Reset
 * GenerateAsymmetricKey
 * SignDataEddsa
 * SignDataPkcs1
 * PutAsymmetricKey
 * GetPubKey
 * DeriveEcdh
 * Echo
 * ChangeAuthenticationKey
 * PutAuthenticationKey
 * GetOpaque
 * PutOpaque
 * SignAttestationCertificate
 * Authentication & Session related commands
 * GetPseudoRandom
 * GetLogs
 * SetLogIndex
 * EncryptAesCbc
 * DecryptAesCbc

Implementing new commands is really easy. Please consult `commands/constructors.go` and `commands/response.go` for reference.

Please submit a PR if you have implemented new commands or extended existing constructors.

## Example of usage

```go
c := connector.NewHTTPConnector("localhost:1234")
sm, err := yubihsm.NewSessionManager(c, 1, "password", 2)
if err != nil {
	panic(err)
}

echoMessage := []byte("test")

command, err := commands.CreateEchoCommand(echoMessage)
if err != nil {
	panic(err)
}

resp, err := sm.SendEncryptedCommand(command)
if err != nil {
	panic(err)
}

parsedResp, matched := resp.(*commands.EchoResponse)
if !matched {
	panic("invalid response type")
}

if bytes.Equal(parsedResp.Data, echoMessage) {
	println("successfully echoed data")
} else {
	panic(errors.New("echoed message did not equal requested message"))
}

```

## Logging

`NewSessionManagerWithLogger` accepts this package's small logging interface:

```go
type Logger interface {
	Log(level Level, message string, fields ...Field)
}

type Field struct {
	Key   string
	Value any
}
```

Use a built-in adapter for `log` or `slog`, implement `Logger`, or wrap a function
with `LoggerFunc`. The adapter controls filtering and formatting. Each manager
keeps its own logger, installed before initial authentication; passing `nil`
disables logging. The library does not change the application's global loggers.

### slog

This complete example logs through a caller-configured JSON handler:

```go
package main

import (
	"log/slog"
	"os"

	yubihsm "github.com/tragicpixel/yubihsm-go"
	"github.com/tragicpixel/yubihsm-go/connector"
)

func main() {
	logger := yubihsm.NewSlogLogger(slog.New(slog.NewJSONHandler(
		os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
	)))
	c := connector.NewHTTPConnector("localhost:12345")
	sm, err := yubihsm.NewSessionManagerWithLogger(
		c, 1, os.Getenv("YUBIHSM_PASSWORD"), logger,
	)
	if err != nil {
		panic(err)
	}
	defer sm.Destroy()
	// Use sm to send commands.
}
```

Trace maps to `slog.Level(-8)`; Debug, Info, Warn, and Error map to the matching
slog levels. To include Trace, set the handler's minimum level to
`slog.Level(-8)`. To display its name as `TRACE`, use the handler's `ReplaceAttr`
option for that level, as in the [slog custom-level example](https://pkg.go.dev/log/slog#example-HandlerOptions-CustomLevels).
The adapter uses `context.Background()` because the manager's operations do not
accept request contexts.

### Standard log

In the example above, replace the `log/slog` import with `log` and configure:

```go
std := log.New(os.Stderr, "yubihsm: ", log.LstdFlags)
logger := yubihsm.NewStdLogger(std, yubihsm.LevelDebug)
```

The supplied logger controls destination, timestamps, and prefix. The adapter
adds an uppercase level and ordered `key=value` fields. Levels retain the
existing verbosity ordering: None=0, Error=1, Warn=2, Info=3, Debug=4, Trace=5.
`LevelDebug` includes Error through Debug; zero or negative thresholds disable
output, and thresholds above Trace include all supported event levels.

Existing `NewSessionManager(c, keyID, password, logLevel)` calls and the untyped
`LogLevel_*` constants remain supported. That constructor uses `log.Default()`
through the standard adapter. Log messages now carry structured fields, so their
text formatting differs from the previous interpolated messages.

### zerolog and custom adapters

Keep third-party logging dependencies in the application. For zerolog, pass
`newZerologLogger(&applicationLogger)` as the logger argument to
`NewSessionManagerWithLogger`. This complete program exercises the adapter without
an HSM; add `github.com/rs/zerolog` to the application's module:

<!-- zerolog-example:start -->
```go
package main

import (
	"errors"
	"os"

	"github.com/rs/zerolog"
	yubihsm "github.com/tragicpixel/yubihsm-go"
)

func newZerologLogger(logger *zerolog.Logger) yubihsm.Logger {
	if logger == nil {
		return nil
	}
	return yubihsm.LoggerFunc(func(level yubihsm.Level, message string, fields ...yubihsm.Field) {
		var mapped zerolog.Level
		switch level {
		case yubihsm.LevelTrace:
			mapped = zerolog.TraceLevel
		case yubihsm.LevelDebug:
			mapped = zerolog.DebugLevel
		case yubihsm.LevelInfo:
			mapped = zerolog.InfoLevel
		case yubihsm.LevelWarn:
			mapped = zerolog.WarnLevel
		case yubihsm.LevelError:
			mapped = zerolog.ErrorLevel
		default:
			return
		}
		event := logger.WithLevel(mapped)
		if !event.Enabled() {
			return
		}
		for _, field := range fields {
			if err, ok := field.Value.(error); ok {
				event = event.AnErr(field.Key, err)
			} else {
				event = event.Interface(field.Key, field.Value)
			}
		}
		event.Msg(message)
	})
}

func main() {
	applicationLogger := zerolog.New(zerolog.SyncWriter(os.Stderr)).
		Level(zerolog.TraceLevel).With().Timestamp().Logger()
	logger := newZerologLogger(&applicationLogger)
	logger.Log(yubihsm.LevelWarn, "Example session cleanup failure",
		yubihsm.Field{Key: "session_id", Value: uint8(3)},
		yubihsm.Field{Key: "error", Value: errors.New("example error")},
	)
}
```
<!-- zerolog-example:end -->

The adapter creates a separate event for every call and lets zerolog's level and
sampling configuration decide whether to emit it. Error values use zerolog's
error serializer under their original field keys. See the [zerolog event API](https://pkg.go.dev/github.com/rs/zerolog#Event).

Custom loggers must support concurrent calls from command, keepalive, and cleanup
goroutines. Some calls occur while the manager holds a lock, so callbacks must
not call back into the same manager. Configure the logger before construction;
there is no manager-level logger setter. A nil `LoggerFunc` is a no-op.

Manager events use scalar session IDs and counts, with errors retained as `error`
values for adapters. They do not include passwords, key material, or complete
session/command objects. Error text supplied by a connector remains under that
connector's control.

## Testing without hardware

The repository includes an in-memory protocol mock and deterministic session-swap
regression tests. Test this checkout with:

```sh
go test ./...
go vet ./...
go test -race ./...
go run ./internal/regression -current -race -count 10 -json test-results/current-race.json
```

Imports under `github.com/tragicpixel/yubihsm-go` resolve to this local module,
as declared in `go.mod`.

An optional historical comparison verifies that known broken revisions fail the
intended assertions and fixed revisions pass. See [regression testing](docs/regression-testing.md)
for its command, mock coverage, and scheduling instrumentation.
