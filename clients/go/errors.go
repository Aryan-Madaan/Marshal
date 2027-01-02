package marshal

import (
	"errors"
	"fmt"
)

// Test an error with errors.Is against these, or use errors.As with the types
// below to read the details. All of them mean the call must not go ahead.
var (
	// ErrDenied means Marshal refused the call.
	ErrDenied = errors.New("marshal refused the call")
	// ErrPending means a person has to approve the call.
	ErrPending = errors.New("waiting for approval")
	// ErrUnavailable means there was no usable answer.
	ErrUnavailable = errors.New("marshal is unavailable")
	// ErrResultWithheld means the tool ran but you don't get its result.
	ErrResultWithheld = errors.New("the tool already ran, but its result was withheld")
)

// DeniedError says why Marshal refused.
type DeniedError struct{ Reason string }

func (e *DeniedError) Error() string { return ErrDenied.Error() + ": " + e.Reason }

// Is reports whether target is ErrDenied.
func (e *DeniedError) Is(target error) bool { return target == ErrDenied }

// PendingError carries the id a person approves. The same call is allowed once
// they have.
type PendingError struct{ ApprovalID, Reason string }

func (e *PendingError) Error() string {
	return fmt.Sprintf("%v %s: %s", ErrPending, e.ApprovalID, e.Reason)
}

// Is reports whether target is ErrPending.
func (e *PendingError) Is(target error) bool { return target == ErrPending }

// UnavailableError means the server could not be reached, took too long,
// answered with something other than HTTP 200, or sent an unreadable reply. It
// unwraps to the cause, so errors.Is(err, context.Canceled) works.
type UnavailableError struct {
	// Status is the HTTP status when it was not 200, otherwise 0.
	Status int
	Err    error
}

func (e *UnavailableError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("%v: HTTP %d", ErrUnavailable, e.Status)
	}
	return fmt.Sprintf("%v: %v", ErrUnavailable, e.Err)
}

// Unwrap returns the cause.
func (e *UnavailableError) Unwrap() error { return e.Err }

// Is reports whether target is ErrUnavailable.
func (e *UnavailableError) Is(target error) bool { return target == ErrUnavailable }

// ResultWithheldError means the tool ran, but its result could not be cleared.
// Do not run the tool again just because of this.
//
// It deliberately does not unwrap to Cause: code that retries on ErrUnavailable
// must not retry a tool that already ran.
type ResultWithheldError struct{ Cause error }

func (e *ResultWithheldError) Error() string {
	return fmt.Sprintf("%v (%v)", ErrResultWithheld, e.Cause)
}

// Is reports whether target is ErrResultWithheld.
func (e *ResultWithheldError) Is(target error) bool { return target == ErrResultWithheld }
