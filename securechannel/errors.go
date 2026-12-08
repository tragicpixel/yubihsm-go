package securechannel

import "errors"

var (
	// ErrOutcomeUnknown means a command reached the connector, but no trustworthy
	// result was received. The device may have executed it; callers must not
	// blindly retry an operation that changes device state.
	ErrOutcomeUnknown = errors.New("command outcome is unknown")
	// ErrSessionInvalidated means this channel was retired or closed. This error
	// describes a command that was not sent, unlike ErrOutcomeUnknown.
	ErrSessionInvalidated = errors.New("secure channel has been invalidated")
)

// OutcomeUnknownError preserves the underlying transport or protocol error
// while identifying an operation whose result cannot be determined. Check
// errors.Is(err, ErrOutcomeUnknown) before interpreting an unwrapped device
// error: an outer error response is not authenticated.
type OutcomeUnknownError struct {
	Err error
}

func (e *OutcomeUnknownError) Error() string {
	if e.Err == nil {
		return ErrOutcomeUnknown.Error()
	}
	return ErrOutcomeUnknown.Error() + ": " + e.Err.Error()
}

func (e *OutcomeUnknownError) Unwrap() error { return e.Err }

func (e *OutcomeUnknownError) Is(target error) bool { return target == ErrOutcomeUnknown }
