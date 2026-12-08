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
defer sm.Destroy()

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

## Cancellation, HTTP configuration, and shutdown

Existing constructors, `Connector` implementations, `SendCommand`,
`SendEncryptedCommand`, and `Destroy` remain supported. New context-aware methods
let callers cancel requests or set deadlines:

```go
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
resp, err := sm.SendEncryptedCommandContext(ctx, command)
```

`SendCommandContext` is also available. `NewSessionManagerContext` and
`NewSessionManagerWithLoggerContext` accept a context as their first argument for
initial authentication; canceling that context after successful construction
does not stop the manager. The secure-channel API likewise provides
`AuthenticateContext`, `SendCommandContext`, `SendEncryptedCommandContext`, and
`CloseContext` alongside the existing methods.

The default HTTP connector has a 30-second overall timeout, including response
body reads. It accepts the original `host:port` form and full HTTP(S) base URLs.
To customize the timeout, TLS configuration, or transport, use:

```go
c := connector.NewHTTPConnectorWithClient("https://hsm.example:12345", &http.Client{
	Timeout: 10 * time.Second,
})
```

This returns an `*HTTPConnectorWithClient`, which implements `Connector` and
embeds `HTTPConnector`; the original connector type and its struct literals are
unchanged. A nil client uses the default client. A supplied client's settings
are used unchanged, so a zero timeout requires a request context to bound I/O.
Configure clients and connector URLs before concurrent use. Binary response
bodies are limited to the wire format's 65,538-byte maximum; status responses
are limited to 64 KiB. Firmware-specific command limits still apply.

Call `sm.Close()` to stop keepalive, cancel active requests, join background
workers, and close the session. It returns the session cleanup error and is safe
to call repeatedly or concurrently. Cleanup requests have a separate five-second
deadline. `Destroy()` calls `Close()` and discards the error for compatibility.
Calls after shutdown cannot create replacement sessions.

HTTP connectors implement the optional `connector.ContextConnector` interface.
Existing custom connectors still work, but must implement `RequestContext` to
make in-flight cancellation effective. A blocked legacy `Request` must return
before shutdown can complete. Queued manager commands honor cancellation while
waiting; direct secure-channel calls check it again after acquiring their lock.
Cancellation of an encrypted request does not establish whether the HSM executed
it, and does not make it safe to retry automatically.

## Uncertain outcomes and recovery

If an encrypted command reaches the connector but its response is missing,
malformed, or fails authentication, the library retires that channel and returns
an `*securechannel.OutcomeUnknownError`. The HSM may have executed the command.
The manager returns that error without replaying the command; before a later
encrypted command, it authenticates a fresh session. Concurrent callers share
an in-progress replacement, and a recovery failure is returned before their
command is sent.

Check `errors.Is(err, securechannel.ErrOutcomeUnknown)` before interpreting the
underlying error. `errors.Is` and `errors.As` still expose the transport,
cancellation, or device error through the wrapper, but an unauthenticated outer
device error does not establish the outcome of the encrypted command. A verified
device rejection inside an authenticated response remains a normal
`*commands.Error` and leaves the session usable. Local validation failures and
cancellation before connector invocation also leave the session usable.

Direct secure-channel users can check `IsUsable()`. A retired or successfully
closed channel rejects subsequent authenticated operations with
`securechannel.ErrSessionInvalidated` without contacting the device. Create and
authenticate a new channel instead. `SessionManager.Close()` may also return
that error when its current channel has been retired: its workers stop, but it
cannot safely send a device-close command on that channel. Any surviving device
session is left to expire through the device's inactivity timeout.

## Cryptographic dependencies

Password derivation uses Go's `crypto/pbkdf2` with Yubico's existing SHA-256,
10,000-iteration, `Yubico`-salt, 32-byte convention. `authkey.NewFromPassword`
keeps its signature; `authkey.DeriveFromPassword` adds an error-returning form.
The session and password-command constructors propagate derivation errors.
In Go's FIPS-only runtime mode, the fixed six-byte salt is rejected; the checked
API returns that error and the legacy no-error API panics. The derivation
parameters are never silently changed to bypass runtime policy.

Cryptograms and response MACs use constant-time comparisons. Tests include
independent PBKDF2, NIST AES-CMAC, session-key, cryptogram, and MAC-chain vectors.
CMAC uses Tink Go v2.9.0 through a small internal adapter, preserving SCP03 key
derivation, full MAC-chain values, and eight-byte wire tags. Dependency details
and test evidence are recorded in [cryptography notes](docs/cryptography.md).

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
The adapter uses `context.Background()` because the logging interface does not
carry a context; operation contexts control request cancellation.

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
regression tests. It also tests shutdown during requests and session replacement,
queued cancellation, HTTP deadlines/body cleanup, and malformed protocol replies.
Test this checkout with:

```sh
go test ./...
go vet ./...
go test -race ./...
go run ./internal/regression -current -race -count 10 -json test-results/current-race.json
```

Parser and padding fuzz targets can be exercised separately:

```sh
go test ./commands -fuzz FuzzParseResponse -fuzztime 10s
go test ./securechannel -fuzz FuzzUnpad -fuzztime 10s
```

Imports under `github.com/tragicpixel/yubihsm-go` resolve to this local module,
as declared in `go.mod`.

An optional historical comparison verifies that known broken revisions fail the
intended assertions and fixed revisions pass. See [regression testing](docs/regression-testing.md)
for its command, mock coverage, and scheduling instrumentation.
