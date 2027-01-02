package marshal

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Guard asks whether the tool may run, runs it only on "allow", reports how it
// went and returns the result as Marshal cleared it.
//
// args must encode to a JSON object. run gets a copy decoded from exactly what
// was approved, so later changes to args can't slip through; fields that JSON
// skips are empty in the copy. The result is likewise rebuilt from the checked
// JSON.
//
// An error from run is returned unchanged, with a zero T. A panic is reported
// and carries on. An ErrResultWithheld error means the tool ran.
func Guard[A, T any](
	ctx context.Context, c *Client, call ToolCall, args A, run func(context.Context, A) (T, error),
) (T, error) {
	var zero T
	w, err := toolWire(call, args)
	if err != nil {
		return zero, err
	}
	// Decoded before asking, so that a type that can't be copied fails early.
	approved, err := decode[A](w.Arguments)
	if err != nil {
		return zero, fmt.Errorf("marshal: arguments do not survive a JSON round trip: %w", err)
	}
	if _, err := c.decide(ctx, "/v1/tools/authorize", w); err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, &UnavailableError{Err: err}
	}

	result, err := reported(ctx, c, w, approved, run)
	if err != nil {
		return zero, err
	}
	checked, err := c.checkResult(ctx, w, result)
	if err != nil {
		return zero, &ResultWithheldError{Cause: err}
	}
	cleared, err := decode[T](checked)
	if err != nil {
		return zero, &ResultWithheldError{Cause: fmt.Errorf("the checked result does not fit %T: %w", zero, err)}
	}
	return cleared, nil
}

// reported runs the tool and reports the outcome, even if run panics.
func reported[A, T any](
	ctx context.Context, c *Client, w wire, args A, run func(context.Context, A) (T, error),
) (result T, err error) {
	started := time.Now()
	returned := false
	defer func() {
		outcome := Outcome{Success: returned && err == nil, Latency: time.Since(started)}
		switch {
		case !returned:
			outcome.ErrorType = "panic"
		case err != nil:
			outcome.ErrorType = errorType(err)
		}
		// The tool ran, whether or not anyone still waits for it.
		c.deliver(context.WithoutCancel(ctx), w, outcome)
	}()
	result, err = run(ctx, args)
	returned = true
	return result, err
}

// deliver sends a report. Its failure must not replace what the tool did.
func (c *Client) deliver(ctx context.Context, w wire, outcome Outcome) {
	w.setOutcome(outcome)
	err := c.report(ctx, "/v1/tools/outcome", w)
	if err != nil && c.onReportError != nil {
		defer func() { _ = recover() }() // a broken callback hides nothing
		c.onReportError(w.Tool, err)
	}
}

var label = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// errorType is the error's type name in the characters the service accepts.
func errorType(err error) string {
	name := strings.TrimLeft(fmt.Sprintf("%T", err), "*")
	if !label.MatchString(name) {
		return "error"
	}
	return name
}
