package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

var errorCodeHTTPStatus = map[string]int{
	protocol.ErrCodeUnauthenticated:        http.StatusUnauthorized,
	protocol.ErrCodeCSRFInvalid:            http.StatusForbidden,
	protocol.ErrCodeCaptchaInvalid:         http.StatusBadRequest,
	protocol.ErrCodeCurrentPasswordInvalid: http.StatusBadRequest,
	protocol.ErrCodeForbidden:              http.StatusForbidden,
	protocol.ErrCodeValidationError:        http.StatusBadRequest,
	protocol.ErrCodeNotFound:               http.StatusNotFound,
	protocol.ErrCodeConflict:               http.StatusConflict,
	protocol.ErrCodeWhitelistProtected:     http.StatusUnprocessableEntity,
	protocol.ErrCodeLLMNotConfigured:       http.StatusServiceUnavailable,
	protocol.ErrCodeLLMError:               http.StatusBadGateway,
	protocol.ErrCodeAgentOffline:           http.StatusConflict,
	protocol.ErrCodeEnrollTokenInvalid:     http.StatusUnauthorized,
	protocol.ErrCodeEnrollTokenExpired:     http.StatusGone,
	protocol.ErrCodeEnrollTokenUsed:        http.StatusConflict,
	protocol.ErrCodeAgentAuthFailed:        http.StatusUnauthorized,
	protocol.ErrCodeDownloadNotBuilt:       http.StatusNotFound,
	protocol.ErrCodeUpdateNotAvailable:     http.StatusConflict,
	protocol.ErrCodeUpdateInProgress:       http.StatusConflict,
	protocol.ErrCodeUpdateFailed:           http.StatusInternalServerError,
	protocol.ErrCodeLogSourcesUnsupported:  http.StatusConflict,
	protocol.ErrCodeMethodNotAllowed:       http.StatusMethodNotAllowed,
	protocol.ErrCodeInternal:               http.StatusInternalServerError,
	protocol.ErrCodeSQLiteBusy:             http.StatusServiceUnavailable,
}

// HTTPStatusForCode returns the HTTP status associated with a fixed protocol
// error code, or 500 when the code is unknown.
func HTTPStatusForCode(code string) int {
	if status, ok := errorCodeHTTPStatus[code]; ok {
		return status
	}
	return http.StatusInternalServerError
}

// WriteError writes the standard error JSON envelope
// {"error":{"code":"...","message":"..."}} using the HTTP status associated
// with code. Unknown codes return 500.
func WriteError(w http.ResponseWriter, code, message string) {
	status := HTTPStatusForCode(code)
	if status < 400 {
		status = http.StatusInternalServerError
	}
	WriteErrorStatus(w, status, code, message)
}

func WriteErrorStatus(w http.ResponseWriter, status int, code, message string) {
	if status < 400 {
		status = http.StatusInternalServerError
	}
	if code == "" {
		code = protocol.ErrCodeInternal
	}
	WriteJSON(w, status, protocol.ErrorResponse{
		Error: protocol.ErrorDetail{Code: code, Message: message},
	})
}

func WriteErrorf(w http.ResponseWriter, code, format string, args ...any) {
	WriteError(w, code, fmt.Sprintf(format, args...))
}

// writeServiceError is the single translation point from typed service,
// domain, and application errors to the HTTP JSON error envelope. Internal
// errors are logged and replaced by a generic message; safe user-facing errors
// keep their message.
func writeServiceError(w http.ResponseWriter, r *http.Request, action string, err error) {
	code := apperr.Code(err)
	if code == "" {
		code = protocol.ErrCodeInternal
	}
	if code == protocol.ErrCodeInternal || code == protocol.ErrCodeSQLiteBusy {
		log.Printf("api: %s %s %s: %v", r.Method, r.URL.Path, action, err)
		WriteError(w, code, "internal server error")
		return
	}
	WriteError(w, code, publicErrorMessage(err, code))
}

func publicErrorMessage(err error, code string) string {
	var appErr *apperr.Error
	if errors.As(err, &appErr) && appErr.Message != "" && !appErr.IsSentinel() {
		return appErr.Message
	}
	switch code {
	case protocol.ErrCodeLLMNotConfigured:
		return "LLM is not configured"
	case protocol.ErrCodeLLMError:
		return protocol.PublicLLMErrorMessage(err)
	}
	if protocol.IsValidationError(err) {
		return err.Error()
	}
	if errors.As(err, &appErr) {
		// Sentinel messages are internal diagnostics (for example
		// "ai: draft not found"). Never forward them; expose a neutral message
		// keyed by the protocol code instead.
		return defaultPublicMessage(code)
	}
	return protocol.TruncateUTF8(err.Error(), 1000)
}

func defaultPublicMessage(code string) string {
	switch code {
	case protocol.ErrCodeValidationError:
		return "validation failed"
	case protocol.ErrCodeNotFound:
		return "resource not found"
	case protocol.ErrCodeConflict:
		return "conflict"
	case protocol.ErrCodeWhitelistProtected:
		return "resource is protected by whitelist"
	case protocol.ErrCodeAgentOffline:
		return "agent is offline"
	case protocol.ErrCodeForbidden:
		return "forbidden"
	case protocol.ErrCodeUnauthenticated:
		return "authentication required"
	case protocol.ErrCodeInternal:
		return "internal server error"
	default:
		return "request failed"
	}
}
