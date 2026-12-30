package api

import (
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

func TestPublicErrorMessageDoesNotLeakInternalText(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
	}{
		{"application conflict sentinel", application.ErrConflict, protocol.ErrCodeConflict},
		{"application not found sentinel", application.ErrNotFound, protocol.ErrCodeNotFound},
		{"application internal sentinel", application.ErrInternal, protocol.ErrCodeInternal},
		{"domain sentinel", apperr.Sentinel(protocol.ErrCodeNotFound, "ai: draft not found"), protocol.ErrCodeNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := publicErrorMessage(tc.err, tc.code)
			if msg == "" {
				t.Fatal("publicErrorMessage returned an empty message")
			}
			if strings.Contains(msg, "application:") || strings.Contains(msg, "ai:") || strings.Contains(msg, "store:") {
				t.Fatalf("publicErrorMessage leaked internal text %q", msg)
			}
		})
	}
}
