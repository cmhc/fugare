package application

import (
	"context"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

func TestDecisionEventServiceIngestEventBroadcast(t *testing.T) {
	e := newIngestTestEnv(t)
	coord := NewSyncCoordinator()
	svc := NewDecisionEventService(e.svc, coord)
	transport := &fakeDecisionTransport{synced: []string{"srv-a", "srv-b"}}

	globalEv := ruleMatchEvent("ev-dispatch-global", "srv-a", "dec-dispatch-global", "203.0.113.210", protocol.ScopeGlobal, e.now)
	res, err := svc.IngestEvent(e.ctx, transport, "srv-a", globalEv)
	if err != nil || res.Effect == nil || res.Effect.Kind != EffectBroadcastBan {
		t.Fatalf("global event res=%+v err=%v, want broadcast ban effect", res, err)
	}
	calls := transport.snapshotCalls()
	if len(calls) != 1 {
		t.Fatalf("transport calls after global event = %+v, want 1", calls)
	}
	banCall := calls[0]
	ban, ok := banCall.payload.(protocol.Ban)
	if banCall.kind != "broadcast" || banCall.scope != protocol.ScopeGlobal || banCall.serverID != "" ||
		banCall.messageType != protocol.TypeBan || !ok || ban.DecisionID != globalEv.DecisionID {
		t.Fatalf("global event broadcast call = %+v", banCall)
	}

	localEv := ruleMatchEvent("ev-dispatch-local", "srv-a", "dec-dispatch-local", "203.0.113.211", protocol.ScopeLocal, e.now)
	if res, err := svc.IngestEvent(e.ctx, transport, "srv-a", localEv); err != nil || res.Effect != nil {
		t.Fatalf("local event res=%+v err=%v, want no effect", res, err)
	}
	if got := len(transport.snapshotCalls()); got != 1 {
		t.Fatalf("transport calls after local event = %d, want 1", got)
	}

	rejectEv := protocol.Event{
		ID:         "ev-dispatch-reject",
		ServerID:   "srv-a",
		TS:         e.now,
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         globalEv.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "whitelist:local_whitelist",
		DecisionID: globalEv.DecisionID,
	}
	res, err = svc.IngestEvent(e.ctx, transport, "srv-a", rejectEv)
	if err != nil || res.Effect == nil || res.Effect.Kind != EffectBroadcastUnbanExceptReporter {
		t.Fatalf("rejected event res=%+v err=%v, want broadcast unban except reporter", res, err)
	}
	calls = transport.snapshotCalls()
	if len(calls) != 2 {
		t.Fatalf("transport calls after rejected event = %+v, want 2", calls)
	}
	unbanCall := calls[1]
	unban, ok := unbanCall.payload.(protocol.Unban)
	if unbanCall.kind != "broadcast_except" || unbanCall.scope != protocol.ScopeGlobal ||
		unbanCall.except != "srv-a" || unbanCall.messageType != protocol.TypeUnban || !ok ||
		unban.DecisionID != globalEv.DecisionID || unban.IP != globalEv.IP ||
		unban.Reason != "ban rejected by whitelist: whitelist:local_whitelist" {
		t.Fatalf("rejected event broadcast call = %+v", unbanCall)
	}
}

func TestDecisionEventServiceReportDecisionBroadcast(t *testing.T) {
	e := newIngestTestEnv(t)
	coord := NewSyncCoordinator()
	svc := NewDecisionEventService(e.svc, coord)
	transport := &fakeDecisionTransport{synced: []string{"srv-a", "srv-b"}}

	global, err := e.svc.CreateManualBan(e.ctx, ManualBanInput{
		IP: "203.0.113.220", Scope: protocol.ScopeGlobal, DurationSeconds: 600,
		Reason: "global rejected report", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan global: %v", err)
	}
	res, err := svc.ReportDecision(e.ctx, transport, "srv-a", protocol.DecisionReport{
		DecisionID: global.ID,
		IP:         global.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         e.now,
	})
	if err != nil || res.Effect == nil || res.Effect.Kind != EffectBroadcastUnbanExceptReporter {
		t.Fatalf("rejected report res=%+v err=%v, want broadcast unban except reporter", res, err)
	}
	calls := transport.snapshotCalls()
	if len(calls) != 1 {
		t.Fatalf("transport calls after rejected report = %+v, want 1", calls)
	}
	call := calls[0]
	unban, ok := call.payload.(protocol.Unban)
	if call.kind != "broadcast_except" || call.scope != protocol.ScopeGlobal || call.except != "srv-a" ||
		call.messageType != protocol.TypeUnban || !ok || unban.DecisionID != global.ID ||
		unban.Reason != "ban rejected by whitelist: whitelist:local_whitelist" {
		t.Fatalf("rejected report broadcast call = %+v", call)
	}
	if got := e.decisions(global.IP); len(got) != 1 || got[0].Status != protocol.StatusRemoved {
		t.Fatalf("decision after rejected report = %+v, want removed", got)
	}

	seedDecisionTestServer(t, e.st, "srv-a")
	local, err := e.svc.CreateManualBan(e.ctx, ManualBanInput{
		IP: "203.0.113.221", Scope: protocol.ScopeLocal, ServerID: "srv-a", DurationSeconds: 600,
		Reason: "local rejected report", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan local: %v", err)
	}
	if _, err := svc.ReportDecision(e.ctx, transport, "srv-a", protocol.DecisionReport{
		DecisionID: local.ID,
		IP:         local.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         e.now,
	}); err != nil {
		t.Fatalf("ReportDecision local: %v", err)
	}
	if got := len(transport.snapshotCalls()); got != 1 {
		t.Fatalf("transport calls after local rejected report = %d, want 1", got)
	}
}

func TestDecisionEventServiceHoldsSyncCoordinatorDuringBroadcast(t *testing.T) {
	e := newIngestTestEnv(t)
	coord := NewSyncCoordinator()
	svc := NewDecisionEventService(e.svc, coord)
	entered := make(chan struct{})
	release := make(chan struct{})
	transport := &callbackDecisionTransport{
		onBroadcast: func() {
			close(entered)
			<-release
		},
	}
	ev := ruleMatchEvent("ev-dispatch-lock", "srv-a", "dec-dispatch-lock", "203.0.113.230", protocol.ScopeGlobal, e.now)
	done := make(chan error, 1)
	go func() {
		_, err := svc.IngestEvent(e.ctx, transport, "srv-a", ev)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("IngestEvent did not reach broadcast")
	}
	acquired := make(chan struct{})
	go func() {
		coord.Lock()
		close(acquired)
		coord.Unlock()
	}()
	select {
	case <-acquired:
		close(release)
		t.Fatal("sync coordinator was not held while broadcasting event effects")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("IngestEvent: %v", err)
	}
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("sync coordinator was not released after broadcast")
	}
}

type callbackDecisionTransport struct {
	onBroadcast func()
}

func (t *callbackDecisionTransport) SyncedServers() []string { return []string{"srv-a", "srv-b"} }

func (t *callbackDecisionTransport) BroadcastReliable(string, string, string, any) {
	if t.onBroadcast != nil {
		t.onBroadcast()
	}
}

func (t *callbackDecisionTransport) BroadcastReliableExcept(string, string, string, string, any) {
	if t.onBroadcast != nil {
		t.onBroadcast()
	}
}

func (t *callbackDecisionTransport) SendReliable(string, protocol.Envelope) error { return nil }

var _ DecisionTransport = (*callbackDecisionTransport)(nil)

func TestDecisionEventServiceValidationError(t *testing.T) {
	e := newIngestTestEnv(t)
	svc := NewDecisionEventService(e.svc, NewSyncCoordinator())
	transport := &fakeDecisionTransport{}
	if _, err := svc.IngestEvent(context.Background(), transport, "srv-a", protocol.Event{}); err == nil {
		t.Fatal("IngestEvent(invalid) expected error")
	}
	if len(transport.snapshotCalls()) != 0 {
		t.Fatalf("invalid event broadcast %+v, want none", transport.snapshotCalls())
	}
}
