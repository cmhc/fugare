package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func TestErrorCodeHTTPStatus(t *testing.T) {
	// Covers every fixed protocol error code and preserves the HTTP status
	// assertions previously made from the ai and hub tests.
	cases := map[string]int{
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
	for code, want := range cases {
		if !protocol.IsValidErrorCode(code) {
			t.Errorf("protocol.IsValidErrorCode(%q) = false, want true", code)
		}
		if got := HTTPStatusForCode(code); got != want {
			t.Errorf("HTTPStatusForCode(%q) = %d, want %d", code, got, want)
		}
	}
	for _, code := range []string{"", "UNKNOWN", "unauthenticated"} {
		if got := HTTPStatusForCode(code); got != http.StatusInternalServerError {
			t.Errorf("HTTPStatusForCode(%q) = %d, want 500", code, got)
		}
	}
}

func TestWriteErrorEnvelope(t *testing.T) {
	t.Run("WriteError known code", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteError(rec, protocol.ErrCodeWhitelistProtected, "ip is protected")
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("Content-Type = %q", ct)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
		}
		want := `{"error":{"code":"WHITELIST_PROTECTED","message":"ip is protected"}}`
		if got := strings.TrimSpace(rec.Body.String()); got != want {
			t.Fatalf("body = %s, want %s", got, want)
		}
		var env protocol.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode envelope: %v", err)
		}
		if env.Error.Code != protocol.ErrCodeWhitelistProtected || env.Error.Message != "ip is protected" {
			t.Fatalf("envelope = %+v", env.Error)
		}
	})

	t.Run("WriteError unknown code", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteError(rec, "UNKNOWN", "unexpected")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		var env protocol.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode envelope: %v", err)
		}
		if env.Error.Code != "UNKNOWN" || env.Error.Message != "unexpected" {
			t.Fatalf("envelope = %+v, want pass-through code/message", env.Error)
		}
	})

	t.Run("WriteError empty code", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteError(rec, "", "unexpected")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if got := decodeError(t, rec); got.Error.Code != protocol.ErrCodeInternal || got.Error.Message != "unexpected" {
			t.Fatalf("envelope = %+v, want INTERNAL", got.Error)
		}
	})

	t.Run("WriteErrorStatus explicit status", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteErrorStatus(rec, http.StatusConflict, protocol.ErrCodeUpdateInProgress, "busy")
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409", rec.Code)
		}
		want := `{"error":{"code":"UPDATE_IN_PROGRESS","message":"busy"}}`
		if got := strings.TrimSpace(rec.Body.String()); got != want {
			t.Fatalf("body = %s, want %s", got, want)
		}
	})

	t.Run("WriteErrorStatus normalizes status and empty code", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteErrorStatus(rec, http.StatusOK, "", "bad")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if got := decodeError(t, rec); got.Error.Code != protocol.ErrCodeInternal || got.Error.Message != "bad" {
			t.Fatalf("envelope = %+v, want INTERNAL", got.Error)
		}
	})
}
