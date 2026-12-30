package apperr_test

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

type codedSentinel struct {
	message string
	code    string
}

func (e *codedSentinel) Error() string { return e.message }
func (e *codedSentinel) Code() string  { return e.code }

func TestErrorStringAndUnwrap(t *testing.T) {
	if got := (*apperr.Error)(nil).Error(); got != "<nil>" {
		t.Fatalf("nil Error() = %q, want <nil>", got)
	}
	if got := (&apperr.Error{Message: "bad input"}).Error(); got != "bad input" {
		t.Fatalf("message-only Error() = %q, want bad input", got)
	}
	cause := errors.New("boom")
	if got := (&apperr.Error{Cause: cause}).Error(); got != "boom" {
		t.Fatalf("cause-only Error() = %q, want boom", got)
	}
	wrapped := &apperr.Error{Code: protocol.ErrCodeValidationError, Message: "invalid", Cause: cause}
	if got := wrapped.Error(); got != "invalid: boom" {
		t.Fatalf("wrapped Error() = %q, want invalid: boom", got)
	}
	if !errors.Is(wrapped, cause) {
		t.Fatal("errors.Is(wrapped, cause) = false, want true via Unwrap")
	}
	if errors.Unwrap(wrapped) != cause {
		t.Fatal("Unwrap did not return Cause")
	}
}

func TestErrorIsComparesCode(t *testing.T) {
	a := &apperr.Error{Code: protocol.ErrCodeConflict, Message: "first"}
	b := &apperr.Error{Code: protocol.ErrCodeConflict, Message: "second"}
	other := &apperr.Error{Code: protocol.ErrCodeInternal, Message: "first"}

	if !errors.Is(a, b) {
		t.Fatal("errors.Is should match *apperr.Error with the same code")
	}
	if errors.Is(a, other) {
		t.Fatal("errors.Is matched *apperr.Error with a different code")
	}
	if errors.Is(a, errors.New("conflict")) {
		t.Fatal("errors.Is matched a non-apperr target")
	}
	if !errors.Is(apperr.ErrAgentOffline, &apperr.Error{Code: protocol.ErrCodeAgentOffline}) {
		t.Fatal("ErrAgentOffline should match by AGENT_OFFLINE code")
	}
	if apperr.ErrAgentOffline.Code != protocol.ErrCodeAgentOffline {
		t.Fatalf("ErrAgentOffline.Code = %q, want %q", apperr.ErrAgentOffline.Code, protocol.ErrCodeAgentOffline)
	}
}

func TestCodeExtraction(t *testing.T) {
	if got := apperr.Code(nil); got != "" {
		t.Fatalf("Code(nil) = %q, want empty", got)
	}
	if got := apperr.Code(&apperr.Error{Code: protocol.ErrCodeNotFound, Message: "missing"}); got != protocol.ErrCodeNotFound {
		t.Fatalf("Code(*apperr.Error) = %q, want %q", got, protocol.ErrCodeNotFound)
	}
	wrappedAppErr := fmt.Errorf("outer: %w", &apperr.Error{Code: protocol.ErrCodeConflict, Message: "conflict"})
	if got := apperr.Code(wrappedAppErr); got != protocol.ErrCodeConflict {
		t.Fatalf("Code(wrapped *apperr.Error) = %q, want %q", got, protocol.ErrCodeConflict)
	}

	sentinel := &codedSentinel{message: "ai: LLM is not configured", code: protocol.ErrCodeLLMNotConfigured}
	if got := apperr.Code(sentinel); got != protocol.ErrCodeLLMNotConfigured {
		t.Fatalf("Code(Code() string sentinel) = %q, want %q", got, protocol.ErrCodeLLMNotConfigured)
	}
	if got := apperr.Code(fmt.Errorf("wrapped: %w", sentinel)); got != protocol.ErrCodeLLMNotConfigured {
		t.Fatalf("Code(wrapped Code() string sentinel) = %q, want %q", got, protocol.ErrCodeLLMNotConfigured)
	}

	validation := &protocol.ValidationError{Message: "bad field"}
	if got := apperr.Code(validation); got != protocol.ErrCodeValidationError {
		t.Fatalf("Code(*protocol.ValidationError) = %q, want %q", got, protocol.ErrCodeValidationError)
	}
	if got := apperr.Code(fmt.Errorf("wrapped: %w", validation)); got != protocol.ErrCodeValidationError {
		t.Fatalf("Code(wrapped *protocol.ValidationError) = %q, want %q", got, protocol.ErrCodeValidationError)
	}

	if got := apperr.Code(errors.New("plain")); got != protocol.ErrCodeInternal {
		t.Fatalf("Code(unknown) = %q, want %q", got, protocol.ErrCodeInternal)
	}
}

func TestPackageDoesNotImportHigherLayers(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	forbidden := map[string]bool{
		"github.com/fugare/fugare/internal/store": true,
		"github.com/fugare/fugare/internal/hub":   true,
		"github.com/fugare/fugare/internal/ai":    true,
		"github.com/fugare/fugare/internal/api":   true,
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range parsed.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatalf("unquote import %s: %v", spec.Path.Value, err)
			}
			if forbidden[path] {
				t.Errorf("%s imports forbidden package %q", name, path)
			}
		}
	}
}

func TestWrapKeepsShortMessageAndCause(t *testing.T) {
	cause := errors.New("boom")
	err := apperr.Wrap(protocol.ErrCodeNotFound, "server not found", cause)
	if err.Error() != "server not found" {
		t.Fatalf("Wrap Error() = %q, want %q", err.Error(), "server not found")
	}
	if !errors.Is(err, cause) {
		t.Fatal("Wrap did not expose the cause to errors.Is")
	}
	if got := apperr.Code(err); got != protocol.ErrCodeNotFound {
		t.Fatalf("apperr.Code(Wrap) = %q, want %q", got, protocol.ErrCodeNotFound)
	}
	if !errors.Is(err, &apperr.Error{Code: protocol.ErrCodeNotFound}) {
		t.Fatal("Wrap should match a regular *apperr.Error with the same code")
	}
}

func TestSentinelMatchesOnlyItself(t *testing.T) {
	sentinel := apperr.Sentinel(protocol.ErrCodeInternal, "hub: dryrun request timed out")
	generic := &apperr.Error{Code: protocol.ErrCodeInternal, Message: "other"}
	if errors.Is(generic, sentinel) || errors.Is(sentinel, generic) {
		t.Fatal("Sentinel matched a generic *apperr.Error with the same code")
	}
	if !errors.Is(sentinel, sentinel) {
		t.Fatal("Sentinel did not match itself")
	}
	if !errors.Is(fmt.Errorf("wrapped: %w", sentinel), sentinel) {
		t.Fatal("wrapped Sentinel did not match itself")
	}
	if got := apperr.Code(sentinel); got != protocol.ErrCodeInternal {
		t.Fatalf("apperr.Code(Sentinel) = %q, want %q", got, protocol.ErrCodeInternal)
	}
}
