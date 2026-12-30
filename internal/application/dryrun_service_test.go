package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

type fakeDryrunTransport struct {
	calls    []fakeDryrunTransportCall
	result   protocol.DryrunResult
	closed   chan struct{}
	sendErr  error
	canceled int
}

type fakeDryrunTransportCall struct {
	serverID string
	req      protocol.DryrunRequest
}

func (f *fakeDryrunTransport) SendDryrunRequest(serverID string, req protocol.DryrunRequest) (DryrunRequestHandle, error) {
	f.calls = append(f.calls, fakeDryrunTransportCall{serverID: serverID, req: req})
	if f.sendErr != nil {
		return DryrunRequestHandle{}, f.sendErr
	}
	results := make(chan protocol.DryrunResult, 1)
	if f.result.RequestID != "" {
		results <- f.result
	}
	closed := f.closed
	if closed == nil {
		closed = make(chan struct{})
	}
	return DryrunRequestHandle{
		Results: results,
		Closed:  closed,
		Cancel:  func() { f.canceled++ },
	}, nil
}

func dryrunServiceTestRule(id string) protocol.Rule {
	return protocol.Rule{
		ID:               id,
		Name:             "SSH brute force " + id,
		Enabled:          true,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: "user", Operator: protocol.OperatorEq, Value: "root"}},
		Threshold:        3,
		WindowSeconds:    60,
		BanSeconds:       300,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 10,
	}
}

func TestDryrunServiceOffline(t *testing.T) {
	ctx := context.Background()
	rule := dryrunServiceTestRule("rule-offline")

	transport := &fakeDryrunTransport{sendErr: apperr.ErrAgentOffline}
	svc := NewDryrunService(transport)
	_, err := svc.RequestDryrun(ctx, " srv-1 ", " draft-1 ", rule, time.Second)
	if !errors.Is(err, apperr.ErrAgentOffline) || apperr.Code(err) != protocol.ErrCodeAgentOffline {
		t.Fatalf("RequestDryrun offline error = %v code=%q, want AGENT_OFFLINE", err, apperr.Code(err))
	}
	if len(transport.calls) != 1 {
		t.Fatalf("transport calls = %d, want 1", len(transport.calls))
	}
	call := transport.calls[0]
	if call.serverID != "srv-1" || call.req.DraftID != "draft-1" || call.req.RequestID == "" ||
		call.req.MaxLines != protocol.MaxDryrunLines || call.req.Rule.ID != rule.ID {
		t.Fatalf("transport request = server %q req %+v", call.serverID, call.req)
	}

	if _, err := NewDryrunService(nil).RequestDryrun(ctx, "srv-1", "draft-1", rule, time.Second); !errors.Is(err, apperr.ErrAgentOffline) {
		t.Fatalf("RequestDryrun with nil transport error = %v, want ErrAgentOffline", err)
	}
}

func TestDryrunServiceTimeout(t *testing.T) {
	ctx := context.Background()
	transport := &fakeDryrunTransport{}
	svc := NewDryrunService(transport)
	start := time.Now()
	_, err := svc.RequestDryrun(ctx, "srv-1", "draft-1", dryrunServiceTestRule("rule-timeout"), 30*time.Millisecond)
	if !errors.Is(err, ErrDryrunTimeout) || apperr.Code(err) != protocol.ErrCodeInternal {
		t.Fatalf("RequestDryrun timeout error = %v code=%q, want ErrDryrunTimeout", err, apperr.Code(err))
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("RequestDryrun timeout elapsed = %v, want about 30ms", elapsed)
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}

	generic := &apperr.Error{Code: protocol.ErrCodeInternal, Message: "generic internal"}
	if errors.Is(generic, ErrDryrunTimeout) || errors.Is(ErrDryrunTimeout, generic) {
		t.Fatal("generic INTERNAL *apperr.Error must not match ErrDryrunTimeout")
	}
	if !errors.Is(ErrDryrunTimeout, ErrDryrunTimeout) {
		t.Fatal("ErrDryrunTimeout must match itself")
	}
}

func TestDryrunServiceValidation(t *testing.T) {
	ctx := context.Background()
	transport := &fakeDryrunTransport{}
	svc := NewDryrunService(transport)
	rule := dryrunServiceTestRule("rule-validation")

	cases := []struct {
		name     string
		serverID string
		draftID  string
		rule     protocol.Rule
		wantMsg  string
	}{
		{name: "blank server id", serverID: "   ", draftID: "draft-1", rule: rule, wantMsg: "server_id is required"},
		{name: "blank draft id", serverID: "srv-1", draftID: "   ", rule: rule, wantMsg: "draft_id is required"},
		{name: "invalid rule", serverID: "srv-1", draftID: "draft-1", rule: protocol.Rule{}, wantMsg: "dryrun rule:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.RequestDryrun(ctx, tc.serverID, tc.draftID, tc.rule, time.Second)
			if apperr.Code(err) != protocol.ErrCodeValidationError {
				t.Fatalf("error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
			}
			if tc.name == "invalid rule" {
				if len(err.Error()) < len(tc.wantMsg) || err.Error()[:len(tc.wantMsg)] != tc.wantMsg {
					t.Fatalf("error = %q, want prefix %q", err.Error(), tc.wantMsg)
				}
			} else if err.Error() != tc.wantMsg {
				t.Fatalf("error = %q, want %q", err.Error(), tc.wantMsg)
			}
		})
	}
	if len(transport.calls) != 0 {
		t.Fatalf("transport calls = %d, want 0 for invalid requests", len(transport.calls))
	}
}

func TestDryrunServiceResult(t *testing.T) {
	ctx := context.Background()
	transport := &fakeDryrunTransport{
		result: protocol.DryrunResult{
			RequestID:    "req-1",
			DraftID:      "draft-1",
			ScannedLines: 120,
			MatchCount:   2,
			SampleIPs:    []string{"203.0.113.50"},
		},
	}
	svc := NewDryrunService(transport)
	res, err := svc.RequestDryrun(ctx, "srv-1", "draft-1", dryrunServiceTestRule("rule-result"), time.Second)
	if err != nil {
		t.Fatalf("RequestDryrun: %v", err)
	}
	if res.ScannedLines != 120 || res.MatchCount != 2 || len(res.SampleIPs) != 1 || res.SampleIPs[0] != "203.0.113.50" {
		t.Fatalf("dryrun result = %+v", res)
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}
}

func TestDryrunServiceContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	transport := &fakeDryrunTransport{}
	svc := NewDryrunService(transport)
	_, err := svc.RequestDryrun(ctx, "srv-1", "draft-1", dryrunServiceTestRule("rule-cancel"), time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("RequestDryrun canceled error = %v, want context.Canceled", err)
	}
	if errors.Is(err, ErrDryrunTimeout) {
		t.Fatal("ctx cancellation must not return ErrDryrunTimeout")
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}
}

func TestDryrunServiceConnectionClosed(t *testing.T) {
	ctx := context.Background()
	closed := make(chan struct{})
	close(closed)
	transport := &fakeDryrunTransport{closed: closed}
	svc := NewDryrunService(transport)
	_, err := svc.RequestDryrun(ctx, "srv-1", "draft-1", dryrunServiceTestRule("rule-closed"), time.Second)
	if !errors.Is(err, apperr.ErrAgentOffline) || apperr.Code(err) != protocol.ErrCodeAgentOffline {
		t.Fatalf("RequestDryrun closed connection error = %v code=%q, want AGENT_OFFLINE", err, apperr.Code(err))
	}
	if transport.canceled != 1 {
		t.Fatalf("pending request cancel count = %d, want 1", transport.canceled)
	}

	// A result that already arrived when the connection closes still wins.
	transport = &fakeDryrunTransport{
		result: protocol.DryrunResult{RequestID: "req-2", DraftID: "draft-2", ScannedLines: 7},
		closed: closed,
	}
	svc = NewDryrunService(transport)
	res, err := svc.RequestDryrun(ctx, "srv-1", "draft-2", dryrunServiceTestRule("rule-closed"), time.Second)
	if err != nil {
		t.Fatalf("RequestDryrun closed with result: %v", err)
	}
	if res.RequestID != "req-2" || res.ScannedLines != 7 {
		t.Fatalf("dryrun result = %+v", res)
	}
}
