// Package apperr defines the shared application error model used by the hub,
// ai, and api packages. It depends only on the standard library and protocol
// so it can be imported from every layer without cycles.
package apperr

import (
	"errors"

	"github.com/fugare/fugare/internal/protocol"
)

// Error is an application error carrying one of the fixed protocol error codes
// so HTTP handlers and other callers can map it to the standard JSON error
// envelope.
type Error struct {
	Code    string
	Message string
	Cause   error

	identity    bool
	shortString bool
}

// New creates an Error whose string form is message followed by the cause.
func New(code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Cause: cause}
}

// Wrap creates an Error whose Error() returns message verbatim even when cause
// is set. The cause remains available to errors.Is and errors.As.
func Wrap(code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Cause: cause, shortString: true}
}

// Sentinel creates an Error that matches only itself under errors.Is, while
// still exposing its protocol Code through the Code field. Use it for distinct
// domain sentinels that share a protocol code with other errors.
func Sentinel(code, message string) *Error {
	return &Error{Code: code, Message: message, identity: true}
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		if e.shortString || e.Cause == nil {
			return e.Message
		}
		return e.Message + ": " + e.Cause.Error()
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return ""
}

// Unwrap exposes the underlying cause for errors.Is/errors.As.
func (e *Error) Unwrap() error { return e.Cause }

// IsSentinel reports whether e was created by Sentinel and therefore only
// matches itself instead of any error with the same code.
func (e *Error) IsSentinel() bool { return e != nil && e.identity }

// Is allows errors.Is to compare application errors by their protocol error
// code. Sentinel errors created by Sentinel only match themselves.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok {
		return false
	}
	if e.identity || t.identity {
		return e == t
	}
	return t.Code == e.Code
}

// Shared application error sentinels. errors.Is matches any *Error with the
// same code.
var (
	ErrAgentOffline = &Error{Code: protocol.ErrCodeAgentOffline, Message: "agent is offline"}
	ErrConflict     = &Error{Code: protocol.ErrCodeConflict, Message: "conflict"}
	ErrNotFound     = &Error{Code: protocol.ErrCodeNotFound, Message: "not found"}
)

// Coder is implemented by domain error types that carry a fixed protocol error
// code without producing an *Error value.
type Coder interface {
	Code() string
}

// Code extracts the fixed protocol error code from err, or "" when err is nil.
// Unknown errors map to INTERNAL.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var appErr *Error
	if errors.As(err, &appErr) {
		return appErr.Code
	}
	var coder Coder
	if errors.As(err, &coder) {
		return coder.Code()
	}
	if protocol.IsValidationError(err) {
		return protocol.ErrCodeValidationError
	}
	return protocol.ErrCodeInternal
}
