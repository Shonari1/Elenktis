package core

import "fmt"

// TestFailureError is returned when an Elenktis core.testing assertion fails.
type TestFailureError struct {
	Message string
}

func (e *TestFailureError) Error() string {
	return "assertion failed: " + e.Message
}

// Assert verifies cond is true or returns a TestFailureError.
func Assert(cond bool, msg string) error {
	if !cond {
		if msg == "" {
			msg = "condition evaluated to false"
		}
		return &TestFailureError{Message: msg}
	}
	return nil
}

// AssertEq verifies equal(a, b) is true or returns a descriptive TestFailureError.
func AssertEq[T any](a, b T, eq func(T, T) bool, format func(T) string) error {
	if eq(a, b) {
		return nil
	}
	return &TestFailureError{
		Message: fmt.Sprintf("expected %s == %s", format(a), format(b)),
	}
}
