package application

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

type fakeAgentUpdateTransportCall struct {
	serverID string
	req      protocol.AgentUpdateRequest
}

type fakeAgentUpdateTransport struct {
	calls    []fakeAgentUpdateTransportCall
	result   protocol.AgentUpdateResult
	closed   chan struct{}
	sendErr  error
	onSend   func()
	canceled int
}

func (f *fakeAgentUpdateTransport) SendAgentUpdateRequest(serverID string, req protocol.AgentUpdateRequest) (AgentUpdateRequestHandle, error) {
	f.calls = append(f.calls, fakeAgentUpdateTransportCall{serverID: serverID, req: req})
	if f.onSend != nil {
		f.onSend()
	}
	if f.sendErr != nil {
		return AgentUpdateRequestHandle{}, f.sendErr
	}
	results := make(chan protocol.AgentUpdateResult, 1)
	if f.result.Status != "" {
		results <- f.result
	}
	closed := f.closed
	if closed == nil {
		closed = make(chan struct{})
	}
	return AgentUpdateRequestHandle{
		Results: results,
		Closed:  closed,
		Cancel:  func() { f.canceled++ },
	}, nil
}

func seedAgentUpdateServer(t *testing.T, st *store.Store, hostname string, supported bool) string {
	t.Helper()
	ctx := context.Background()
	issued, err := st.CreateEnrollmentToken(ctx, "seed-admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token:    issued.Token,
		Hostname: hostname,
		Version:  "1.0.0",
		OS:       "linux",
		Arch:     "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	if err := st.UpdateServerState(ctx, res.Server.ID, protocol.ReportState{
		Online:               true,
		Version:              "1.0.0",
		Hostname:             hostname,
		EnforcerMode:         protocol.EnforcerMemory,
		AgentUpdateSupported: supported,
	}); err != nil {
		t.Fatalf("UpdateServerState: %v", err)
	}
	return res.Server.ID
}

func TestAgentUpdateServiceCapability(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	lifecycle := NewServerLifecycleService(st, &recordingLogger{})
	auditSvc := NewAuditService(st, &recordingLogger{})
	transport := &fakeAgentUpdateTransport{
		result: protocol.AgentUpdateResult{
			RequestID: "req-capability",
			Status:    protocol.AgentUpdateStatusUpdated,
			Message:   "updated aaaaaaaaaaaa -> bbbbbbbbbbbb",
		},
	}
	svc := NewAgentUpdateService(lifecycle, transport, auditSvc, &recordingLogger{})

	unsupportedID := seedAgentUpdateServer(t, st, "unsupported-host", false)
	if _, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: unsupportedID, Timeout: time.Second}); !errors.Is(err, ErrAgentUpdateUnsupported) {
		t.Fatalf("unsupported error = %v, want ErrAgentUpdateUnsupported", err)
	} else if apperr.Code(err) != protocol.ErrCodeConflict {
		t.Fatalf("unsupported code = %q, want CONFLICT", apperr.Code(err))
	}
	if len(transport.calls) != 0 {
		t.Fatalf("transport calls after unsupported = %d, want 0", len(transport.calls))
	}

	if _, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: "missing-server", Timeout: time.Second}); apperr.Code(err) != protocol.ErrCodeNotFound {
		t.Fatalf("missing server error = %v code=%q, want NOT_FOUND", err, apperr.Code(err))
	}
	if len(transport.calls) != 0 {
		t.Fatalf("transport calls after missing server = %d, want 0", len(transport.calls))
	}

	if _, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: "   ", Timeout: time.Second}); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("blank server id error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}
	if len(transport.calls) != 0 {
		t.Fatalf("transport calls after validation error = %d, want 0", len(transport.calls))
	}

	supportedID := seedAgentUpdateServer(t, st, "supported-host", true)
	res, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: "  " + supportedID + "  ", Timeout: time.Second, Actor: "admin"})
	if err != nil {
		t.Fatalf("supported RequestAgentUpdate: %v", err)
	}
	if res.RequestID != "req-capability" || res.Status != protocol.AgentUpdateStatusUpdated {
		t.Fatalf("supported result = %+v", res)
	}
	if len(transport.calls) != 1 {
		t.Fatalf("transport calls = %d, want 1", len(transport.calls))
	}
	call := transport.calls[0]
	if call.serverID != supportedID || call.req.RequestID == "" {
		t.Fatalf("transport request = server %q req %+v", call.serverID, call.req)
	}
	if err := call.req.Validate(); err != nil {
		t.Fatalf("transport request validation: %v", err)
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}

	offlineTransport := &fakeAgentUpdateTransport{sendErr: apperr.ErrAgentOffline}
	offlineSvc := NewAgentUpdateService(lifecycle, offlineTransport, auditSvc, &recordingLogger{})
	if _, err := offlineSvc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: supportedID, Timeout: time.Second}); !errors.Is(err, apperr.ErrAgentOffline) || apperr.Code(err) != protocol.ErrCodeAgentOffline {
		t.Fatalf("offline error = %v code=%q, want AGENT_OFFLINE", err, apperr.Code(err))
	}

	nilTransportSvc := NewAgentUpdateService(lifecycle, nil, auditSvc, &recordingLogger{})
	if _, err := nilTransportSvc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: supportedID, Timeout: time.Second}); !errors.Is(err, apperr.ErrAgentOffline) {
		t.Fatalf("nil transport error = %v, want ErrAgentOffline", err)
	}
}

func TestAgentUpdateServiceTimeout(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	serverID := seedAgentUpdateServer(t, st, "timeout-host", true)
	lifecycle := NewServerLifecycleService(st, &recordingLogger{})
	transport := &fakeAgentUpdateTransport{}
	svc := NewAgentUpdateService(lifecycle, transport, NewAuditService(st, &recordingLogger{}), &recordingLogger{})

	start := time.Now()
	_, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: serverID, Timeout: 30 * time.Millisecond, Actor: "admin"})
	if apperr.Code(err) != protocol.ErrCodeUpdateFailed {
		t.Fatalf("timeout error = %v code=%q, want UPDATE_FAILED", err, apperr.Code(err))
	}
	if err.Error() != "agent update timed out waiting for result" {
		t.Fatalf("timeout error message = %q", err.Error())
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("timeout elapsed = %v, want about 30ms", elapsed)
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionAgentUpdate, serverID); len(entries) != 0 {
		t.Fatalf("timeout audit entries = %+v, want none", entries)
	}
}

func TestAgentUpdateServiceCancellationAndClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	st, _ := newApplicationTestStore(t)
	serverID := seedAgentUpdateServer(t, st, "cancel-host", true)
	lifecycle := NewServerLifecycleService(st, &recordingLogger{})
	transport := &fakeAgentUpdateTransport{onSend: cancel}
	svc := NewAgentUpdateService(lifecycle, transport, NewAuditService(st, &recordingLogger{}), &recordingLogger{})

	_, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{ServerID: serverID, Timeout: time.Second})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled error = %v, want context.Canceled", err)
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionAgentUpdate, serverID); len(entries) != 0 {
		t.Fatalf("canceled audit entries = %+v, want none", entries)
	}

	closed := make(chan struct{})
	close(closed)
	transport = &fakeAgentUpdateTransport{closed: closed}
	svc = NewAgentUpdateService(lifecycle, transport, NewAuditService(st, &recordingLogger{}), &recordingLogger{})
	_, err = svc.RequestAgentUpdate(context.Background(), AgentUpdateInput{ServerID: serverID, Timeout: time.Second})
	if !errors.Is(err, apperr.ErrAgentOffline) || apperr.Code(err) != protocol.ErrCodeAgentOffline {
		t.Fatalf("closed connection error = %v code=%q, want AGENT_OFFLINE", err, apperr.Code(err))
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count after close = %d, want 1", transport.canceled)
	}

	transport = &fakeAgentUpdateTransport{
		result: protocol.AgentUpdateResult{
			RequestID: "req-closed",
			Status:    protocol.AgentUpdateStatusUpToDate,
		},
		closed: closed,
	}
	svc = NewAgentUpdateService(lifecycle, transport, NewAuditService(st, &recordingLogger{}), &recordingLogger{})
	res, err := svc.RequestAgentUpdate(context.Background(), AgentUpdateInput{ServerID: serverID, Timeout: time.Second, Actor: "admin"})
	if err != nil {
		t.Fatalf("closed connection with result: %v", err)
	}
	if res.RequestID != "req-closed" || res.Status != protocol.AgentUpdateStatusUpToDate {
		t.Fatalf("closed connection result = %+v", res)
	}
}

func TestAgentUpdateServiceAudit(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	serverID := seedAgentUpdateServer(t, st, "audit-host", true)
	lifecycle := NewServerLifecycleService(st, &recordingLogger{})
	transport := &fakeAgentUpdateTransport{
		result: protocol.AgentUpdateResult{
			RequestID: "req-audit-1",
			Status:    protocol.AgentUpdateStatusUpdated,
			Message:   "updated aaaaaaaaaaaa -> bbbbbbbbbbbb",
		},
	}
	logger := &recordingLogger{}
	svc := NewAgentUpdateService(lifecycle, transport, NewAuditService(st, logger), logger)

	res, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{
		ServerID: serverID,
		Timeout:  time.Second,
		Actor:    "audit-actor",
		RemoteIP: "192.0.2.44",
	})
	if err != nil {
		t.Fatalf("RequestAgentUpdate: %v", err)
	}
	if res.RequestID != "req-audit-1" || res.Status != protocol.AgentUpdateStatusUpdated {
		t.Fatalf("result = %+v", res)
	}
	entries := auditEntriesFor(t, st, audit.AuditActionAgentUpdate, serverID)
	if len(entries) != 1 {
		t.Fatalf("agent_update audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.TargetType != audit.AuditTargetServer || entry.Actor != "audit-actor" ||
		entry.RemoteIP != "192.0.2.44" ||
		entry.Detail != "status=updated message=updated aaaaaaaaaaaa -> bbbbbbbbbbbb" {
		t.Fatalf("agent_update audit entry = %+v", entry)
	}

	transport.result = protocol.AgentUpdateResult{
		RequestID: "req-audit-2",
		Status:    protocol.AgentUpdateStatusUpToDate,
	}
	if _, err := svc.RequestAgentUpdate(ctx, AgentUpdateInput{
		ServerID: serverID,
		Timeout:  time.Second,
		Actor:    "audit-actor",
		RemoteIP: "192.0.2.44",
	}); err != nil {
		t.Fatalf("RequestAgentUpdate second: %v", err)
	}
	entries = auditEntriesFor(t, st, audit.AuditActionAgentUpdate, serverID)
	if len(entries) != 2 {
		t.Fatalf("agent_update audit entries after second = %d, want 2", len(entries))
	}
	if entries[0].Detail != "status=up_to_date" {
		t.Fatalf("status-only audit detail = %q, want status=up_to_date", entries[0].Detail)
	}

	// Audit failure is logged and does not hide the already-received result.
	restore := hideAuditLog(t, dbPath)
	transport.result = protocol.AgentUpdateResult{
		RequestID: "req-audit-3",
		Status:    protocol.AgentUpdateStatusFailed,
		Message:   "update failed",
	}
	res, err = svc.RequestAgentUpdate(ctx, AgentUpdateInput{
		ServerID: serverID,
		Timeout:  time.Second,
		Actor:    "audit-actor",
		RemoteIP: "192.0.2.44",
	})
	restore()
	if err != nil {
		t.Fatalf("RequestAgentUpdate with audit failure: %v", err)
	}
	if res.RequestID != "req-audit-3" || res.Status != protocol.AgentUpdateStatusFailed || res.Message != "update failed" {
		t.Fatalf("audit failure result = %+v", res)
	}
	if !strings.Contains(logger.text(), "audit agent update") {
		t.Fatalf("logger missing audit failure line: %q", logger.text())
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionAgentUpdate, serverID); len(entries) != 2 {
		t.Fatalf("agent_update audit entries after failure = %d, want 2", len(entries))
	}
}
