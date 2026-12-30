package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

func TestServerLifecycleAuthAndPresence(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	enrollment := NewEnrollmentService(st, &recordingLogger{})
	lifecycle := NewServerLifecycleService(st, &recordingLogger{})

	issued, err := st.CreateEnrollmentToken(ctx, "admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	enrolled, err := enrollment.ConsumeToken(ctx, EnrollRequest{
		Token: issued.Token, Hostname: "host-life", Version: "0.1.0", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeToken: %v", err)
	}

	// Valid token resolves to the enrolled server; unknown or empty tokens
	// return AGENT_AUTH_FAILED.
	auth, err := lifecycle.AuthenticateAgentToken(ctx, enrolled.AgentToken)
	if err != nil {
		t.Fatalf("AuthenticateAgentToken valid: %v", err)
	}
	if auth.ID != enrolled.ServerID || auth.Hostname != "host-life" || auth.Version != "0.1.0" {
		t.Fatalf("authenticated server = %+v", auth)
	}
	for _, token := range []string{"", "   ", "wrong-agent-token"} {
		_, err := lifecycle.AuthenticateAgentToken(ctx, token)
		if !errors.Is(err, ErrAgentAuthFailed) || apperr.Code(err) != protocol.ErrCodeAgentAuthFailed {
			t.Fatalf("AuthenticateAgentToken(%q) error = %v code=%q, want AGENT_AUTH_FAILED", token, err, apperr.Code(err))
		}
		if err.Error() != "invalid agent token" {
			t.Fatalf("AuthenticateAgentToken(%q) message = %q, want %q", token, err.Error(), "invalid agent token")
		}
	}

	// Hello marks the server online with a last_seen timestamp and persists
	// the hello fields.
	hello := protocol.AgentHello{
		Hostname:     "host-hello",
		Version:      "0.2.0",
		OS:           "linux",
		Arch:         "arm64",
		EnforcerMode: protocol.EnforcerMemory,
	}
	if err := lifecycle.UpdateHello(ctx, enrolled.ServerID, hello); err != nil {
		t.Fatalf("UpdateHello: %v", err)
	}
	srv, err := lifecycle.GetServer(ctx, enrolled.ServerID)
	if err != nil {
		t.Fatalf("GetServer after hello: %v", err)
	}
	if !srv.Online || srv.LastSeenAt <= 0 {
		t.Fatalf("server after hello online=%v last_seen_at=%d, want online with timestamp", srv.Online, srv.LastSeenAt)
	}
	if srv.Hostname != "host-hello" || srv.Version != "0.2.0" || srv.Arch != "arm64" || srv.EnforcerMode != protocol.EnforcerMemory {
		t.Fatalf("server after hello = %+v", srv)
	}
	lastSeenAfterHello := srv.LastSeenAt

	// report_state updates reported state and capabilities.
	report := protocol.ReportState{
		Online:               true,
		Version:              "0.3.0",
		Hostname:             "host-report",
		EnforcerMode:         protocol.EnforcerNftables,
		ActiveBans:           []string{"203.0.113.20"},
		PausedRules:          []string{"rule-paused"},
		QueueDepth:           4,
		AgentUpdateSupported: true,
		LogSourcesSupported:  true,
		LogSources: &protocol.LogSourcesStatus{
			Managed:  true,
			Revision: 2,
			Status:   protocol.LogSourcesStatusApplied,
			Sources:  []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"}},
		},
	}
	if err := lifecycle.UpdateReportState(ctx, enrolled.ServerID, report); err != nil {
		t.Fatalf("UpdateReportState: %v", err)
	}
	srv, err = lifecycle.GetServer(ctx, enrolled.ServerID)
	if err != nil {
		t.Fatalf("GetServer after report_state: %v", err)
	}
	if !srv.Online || srv.Version != "0.3.0" || srv.Hostname != "host-report" || srv.EnforcerMode != protocol.EnforcerNftables {
		t.Fatalf("server after report_state = %+v", srv)
	}
	if srv.QueueDepth != 4 || len(srv.ActiveBans) != 1 || srv.ActiveBans[0] != "203.0.113.20" ||
		len(srv.PausedRules) != 1 || srv.PausedRules[0] != "rule-paused" {
		t.Fatalf("reported runtime fields = %+v", srv)
	}
	if !srv.AgentUpdateSupported || !srv.LogSourcesSupported ||
		!srv.LogSourcesReportedManaged || srv.LogSourcesReportedRevision != 2 {
		t.Fatalf("reported capabilities = %+v", srv)
	}

	// Disconnect marks the server offline while preserving last_seen_at.
	if err := lifecycle.MarkOffline(ctx, enrolled.ServerID); err != nil {
		t.Fatalf("MarkOffline: %v", err)
	}
	srv, err = lifecycle.GetServer(ctx, enrolled.ServerID)
	if err != nil {
		t.Fatalf("GetServer after offline: %v", err)
	}
	if srv.Online {
		t.Fatalf("server after MarkOffline online=%v, want offline", srv.Online)
	}
	if srv.LastSeenAt < lastSeenAfterHello || srv.LastSeenAt <= 0 {
		t.Fatalf("last_seen_at after offline = %d, want preserved >= %d", srv.LastSeenAt, lastSeenAfterHello)
	}

	// Reattach restores online and refreshes last_seen_at.
	time.Sleep(5 * time.Millisecond)
	if err := lifecycle.MarkOnline(ctx, enrolled.ServerID); err != nil {
		t.Fatalf("MarkOnline: %v", err)
	}
	srv, err = lifecycle.GetServer(ctx, enrolled.ServerID)
	if err != nil {
		t.Fatalf("GetServer after reconnect: %v", err)
	}
	if !srv.Online || srv.LastSeenAt <= lastSeenAfterHello {
		t.Fatalf("server after MarkOnline online=%v last_seen_at=%d, want online with refreshed timestamp > %d", srv.Online, srv.LastSeenAt, lastSeenAfterHello)
	}

	// Missing and blank server lookups return stable application errors.
	if _, err := lifecycle.GetServer(ctx, "missing-server"); apperr.Code(err) != protocol.ErrCodeNotFound ||
		!errors.Is(err, ErrNotFound) || err.Error() != "server not found" {
		t.Fatalf("GetServer missing error = %v code=%q", err, apperr.Code(err))
	}
	if _, err := lifecycle.GetServer(ctx, "  "); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("GetServer blank error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}

	// Invalid hello/report payloads are rejected before touching storage.
	if err := lifecycle.UpdateHello(ctx, enrolled.ServerID, protocol.AgentHello{}); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("invalid hello error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}
	if err := lifecycle.UpdateReportState(ctx, enrolled.ServerID, protocol.ReportState{}); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("invalid report_state error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}
}
