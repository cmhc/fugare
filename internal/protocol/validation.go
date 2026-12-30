package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ValidationError reports a protocol payload or field validation failure.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func validationErrorf(format string, args ...any) error {
	return &ValidationError{Message: fmt.Sprintf(format, args...)}
}

func IsValidationError(err error) bool {
	var target *ValidationError
	return errors.As(err, &target)
}

// Validate checks the envelope framing fields.
func (e Envelope) Validate() error {
	if e.Type == "" {
		return validationErrorf("envelope type is required")
	}
	if !IsKnownMessageType(e.Type) {
		return validationErrorf("unknown envelope type %q", e.Type)
	}
	if strings.TrimSpace(e.ID) == "" {
		return validationErrorf("envelope id is required")
	}
	if e.TS <= 0 {
		return validationErrorf("envelope ts must be a positive Unix millisecond timestamp")
	}
	payload := bytes.TrimSpace(e.Payload)
	if len(payload) == 0 {
		return validationErrorf("envelope payload is required")
	}
	if payload[0] != '{' || !json.Valid(payload) {
		return validationErrorf("envelope payload must be a valid JSON object")
	}
	return nil
}

// Validate checks the ack payload.
func (a Ack) Validate() error {
	if strings.TrimSpace(a.MessageID) == "" {
		return validationErrorf("ack message_id is required")
	}
	if a.OK {
		if a.ErrorCode != "" {
			return validationErrorf("ack error_code must be empty when ok is true")
		}
		return nil
	}
	if a.ErrorCode == "" {
		return validationErrorf("ack error_code is required when ok is false")
	}
	if !IsValidErrorCode(a.ErrorCode) {
		return validationErrorf("ack error_code %q is not a fixed error code", a.ErrorCode)
	}
	return nil
}
