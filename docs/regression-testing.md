# Session lifecycle regression tests

These tests reproduce specific session-swap regressions without a physical
YubiHSM. They exercise the real manager and secure-channel code without changing
production synchronization.

## Run the tests

Use Go 1.27 and Git with this repository's full history available. Current checks
use the dependencies in `go.mod`. Historical comparisons also require
`golang.org/x/crypto` for the archived PBKDF2 imports and the runner's pinned
`github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815` for archived CMAC.
The runner preserves an existing workspace `x/crypto` requirement, or adds
`v0.53.0` to match Tink's dependency baseline when absent. No Rust compiler,
container, or HSM service is needed.

```sh
go test ./...
go vet ./...
go test -race ./...
go run ./internal/regression -current -race -count 10 -json test-results/current-race.json
```

These commands test the current checkout. The module declaration in `go.mod` is
`github.com/tragicpixel/yubihsm-go`, so imports with that prefix resolve to this
repository's local packages. They do not fetch Indoff's or CertusOne's library.

To separately reproduce the historical failures and fixes:

```sh
go run ./internal/regression -count 3 -json test-results/history.json
```

The historical runner returns success only when every comparison matches its
expected outcome. `EXPECTED FAIL` means the named test actually ran and produced
its specific regression assertion. Compilation errors, skipped tests, unrelated
failures, crashes, and timeouts do not qualify as reproductions. JSON reports
include resolved commit hashes, commands, toolchain version, repeat counts, and
test output. Reports are local generated artifacts ignored by Git.

`-count` controls repetitions. Add `-keep` to retain temporary source snapshots
and individual test logs for inspection. `-current` runs just the current
working tree, including uncommitted Go files.

`-race` requires a supported C compiler; on Windows this includes a compatible
MinGW-w64 GCC installation. The current-workspace race check is separate from
historical behavior comparisons: a race-detector finding is an additional
failure, not an acceptable substitute for the expected assertion.

## What the mock implements

`internal/mockhsm.Device` implements `connector.Connector`, with independent
device-side session state. It supports authentication key 1 derived from a test
password, session creation/authentication, command MAC verification, encrypted
Echo, and encrypted CloseSession. `Snapshot` reports created, authenticated,
closed, and active session IDs. A configurable session limit supports exhaustion
tests.

The mock parses wire packets and maintains its own keys, counters, and MAC chain.
`connector/http_test.go` also connects the real `HTTPConnector` to a local
`httptest` server backed by the mock, covering status, authentication, encrypted
Echo, and closure over HTTP.

This is a focused lifecycle test device, not a complete firmware emulator or
independent cryptographic conformance oracle. It shares the current project's
Tink CMAC adapter, implements only the commands listed above, and reports
unsupported operations as Go errors. It does not emulate USB, session expiry,
the complete command set, or all device error/status semantics. The external Rust
MockHSM discussed during planning is not part of this setup.

## Regression scenarios

### Only one swap may authenticate at a time

`TestSwapRejectsConcurrentAttempt` holds swap A at its first device request, then
starts swap B. The second attempt must return an already-swapping error without
reaching the device. A second authentication request produces
`REGRESSION_CONCURRENT_SWAP`. Channels establish the ordering; there are no
sleep-based attempts to win a scheduler race.

### The guard permits startup and releases after failure

`TestSwapStartsAndReleasesAfterFailure` makes authentication fail deliberately,
then tries again. Both attempts must reach the connector and return the injected
error. The inverted compare-and-swap condition in `d868464` instead rejects the
first attempt before authentication, producing `REGRESSION_SWAP_START`.

### Cleanup closes the original session

`TestSwapClosesOriginalSession` authenticates session A and replaces it with B.
It holds the cleanup goroutine before its first session-pointer read until B has
been installed. Cleanup must close A; B must remain active and successfully send
an encrypted Echo. Closing B produces `REGRESSION_WRONG_CLOSE`.

The runner adds before/after cleanup hooks only to temporary copies of
`manager.go`. For an anonymous goroutine, the pause precedes its body. For the
original `go s.session.Close()` statement, the runner captures the method value
in the caller before pausing the invoked goroutine. This preserves the original
receiver-evaluation behavior. The after hook lets the test join cleanup before
asserting state or releasing its fixtures.
The runner recognizes cleanup in `swapSession`, `swapSessionContext`, or
`replaceSessionContext`, including closures that use `CloseContext`. It leaves
context creation, worker registration/completion, and session publication as
written in the source; the hooks only control cleanup scheduling.

The cleanup test explicitly skips during an ordinary `go test` invocation,
because production code has no hook. Run `go run ./internal/regression -current`
to execute it deterministically. The runner rejects skipped comparisons.

## Historical expectations

Verified on December 8, 2026 with Go 1.27.4 on Windows/amd64: all 19 comparisons
below matched their expected outcomes across three repetitions (57 test runs).
The three instrumented current-workspace tests also passed ten repetitions each
with the race detector enabled. Full output is generated by the commands above
in `test-results/history.json` and `test-results/current-race.json`.

| Source revision | Startup/retry | Concurrent swaps | Close original session |
| --- | --- | --- | --- |
| CertusOne ancestor `892fb9b` | Pass | Expected failure | Pass |
| CertusOne default-branch HEAD `dac1fd2` | Pass | Expected failure | Pass |
| Before atomic guard `d6bb8b7` | Pass | Expected failure | Expected failure |
| Inverted atomic guard `d868464` | Expected failure | Not run: startup broken | Not run: startup broken |
| Corrected guard `ccca105` | Pass | Pass | Expected failure |
| Captured old session `485ddfd` | Pass | Pass | Pass |
| Current workspace | Pass | Pass | Pass |

The expected failures distinguish provenance: upstream already allowed overlapping
swaps; the closure that could select the replacement session was introduced in
the fork at `d6bb8b7`; `d868464` introduced a reversed atomic-condition check that
`ccca105` corrected.

On December 8, 2026, a live `git ls-remote --symref` query reported CertusOne's
default branch as `master` at `dac1fd2bba1bb6c48514a94628edb8062bdd6a70`
(commit date January 11, 2023). Its manager still has an unsynchronized
`swapping bool`, and `swapSession` does not reject an overlapping attempt before
authentication. The runner pins this observed upstream HEAD as an additional
baseline; it does not silently follow future upstream changes.

The runner extracts each pinned revision with `git archive`. It uses the same
current tests, mock, and `internal/cmac` adapter for every comparison, and
normalizes old CertusOne and Indoff import paths to the workspace module path
read from `go.mod`. Module files start from the workspace's `go.mod` and `go.sum`.
Historical snapshots alone add
`github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815` and its pinned checksums.
They preserve the workspace's existing `golang.org/x/crypto` requirement or add
`v0.53.0` and its
pinned checksums when missing. This PBKDF2 dependency baseline changed from
`v0.14.0` to stay compatible with Tink's module graph; it is not an exact
reproduction of the previous dependency set. Historical production
authentication and secure-channel code retain their original cryptographic
imports; the copied current mock uses Tink through its adapter and the
dependencies already in the workspace manifest. Current-workspace snapshots use
the workspace module files without that overlay, and the repository's module
files are never changed by the runner.

These compatibility changes and scheduling hooks are recorded in each report.
No historical synchronization decision is replaced with a reimplementation,
and the working tree is not reset or checked out to another revision.

These results demonstrate the listed regressions under controlled schedules.
They do not prove the absence of every race or deadlock, nor identify the cause
of a previously observed production hang without its reproduction or stack trace.
