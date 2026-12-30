package application

import (
	"context"
	"sync"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

type transportCall struct {
	kind        string
	scope       string
	serverID    string
	except      string
	messageType string
	payload     any
	envelope    protocol.Envelope
}

type fakeDecisionTransport struct {
	mu      sync.Mutex
	synced  []string
	calls   []transportCall
	sendErr map[string]error
}

func (f *fakeDecisionTransport) SyncedServers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.synced...)
}

func (f *fakeDecisionTransport) BroadcastReliable(scope, serverID, messageType string, payload any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, transportCall{
		kind:        "broadcast",
		scope:       scope,
		serverID:    serverID,
		messageType: messageType,
		payload:     payload,
	})
}

func (f *fakeDecisionTransport) BroadcastReliableExcept(scope, serverID, exceptServerID, messageType string, payload any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, transportCall{
		kind:        "broadcast_except",
		scope:       scope,
		serverID:    serverID,
		except:      exceptServerID,
		messageType: messageType,
		payload:     payload,
	})
}

func (f *fakeDecisionTransport) SendReliable(serverID string, env protocol.Envelope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, transportCall{
		kind:        "send",
		serverID:    serverID,
		messageType: env.Type,
		envelope:    env,
	})
	if f.sendErr != nil {
		return f.sendErr[serverID]
	}
	return nil
}

func (f *fakeDecisionTransport) setSynced(ids []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.synced = append([]string(nil), ids...)
}

func (f *fakeDecisionTransport) snapshotCalls() []transportCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]transportCall(nil), f.calls...)
}

type recordingSnapshotReader struct {
	inner *ServerSyncService
	mu    sync.Mutex
	calls []string
	nows  []int64
}

func (r *recordingSnapshotReader) PolicySnapshot(ctx context.Context, serverID string, nowMS int64) (protocol.PolicySnapshot, error) {
	r.mu.Lock()
	r.calls = append(r.calls, serverID)
	r.nows = append(r.nows, nowMS)
	r.mu.Unlock()
	return r.inner.PolicySnapshot(ctx, serverID, nowMS)
}

func (r *recordingSnapshotReader) recorded() ([]string, []int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...), append([]int64(nil), r.nows...)
}

func TestDecisionCommandBanBroadcast(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	seedDecisionTestServer(t, st, "srv-a")
	decisions := NewDecisionService(st, func() int64 { return decisionTestNow }, &recordingLogger{})
	transport := &fakeDecisionTransport{synced: []string{"srv-a", "srv-b"}}
	svc := NewDecisionCommandService(decisions, transport, NewSyncCoordinator())

	global, err := svc.Ban(ctx, ManualBanInput{
		IP: "203.0.113.60", Scope: protocol.ScopeGlobal, DurationSeconds: 300,
		Reason: "manual global", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("Ban global: %v", err)
	}
	if global.Scope != protocol.ScopeGlobal || global.ServerID != "" || global.Status != protocol.StatusActive {
		t.Fatalf("global decision = %+v", global)
	}
	calls := transport.snapshotCalls()
	if len(calls) != 1 {
		t.Fatalf("transport calls after global ban = %+v, want 1", calls)
	}
	call := calls[0]
	ban, ok := call.payload.(protocol.Ban)
	if call.kind != "broadcast" || call.messageType != protocol.TypeBan || call.scope != protocol.ScopeGlobal ||
		call.serverID != "" || !ok {
		t.Fatalf("global ban transport call = %+v", call)
	}
	if ban.DecisionID != global.ID || ban.IP != global.IP || ban.Scope != protocol.ScopeGlobal ||
		ban.Reason != global.Reason || ban.DurationSeconds != global.DurationSeconds || ban.ExpiresAt != global.ExpiresAt {
		t.Fatalf("global ban payload = %+v, want decision %+v", ban, global)
	}

	local, err := svc.Ban(ctx, ManualBanInput{
		IP: "203.0.113.61", Scope: protocol.ScopeLocal, ServerID: "srv-a",
		DurationSeconds: 600, Reason: "manual local", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("Ban local: %v", err)
	}
	calls = transport.snapshotCalls()
	if len(calls) != 2 {
		t.Fatalf("transport calls after local ban = %+v, want 2", calls)
	}
	call = calls[1]
	localBan, ok := call.payload.(protocol.Ban)
	if call.kind != "broadcast" || call.messageType != protocol.TypeBan ||
		call.scope != protocol.ScopeLocal || call.serverID != "srv-a" || !ok {
		t.Fatalf("local ban transport call = %+v", call)
	}
	if localBan.DecisionID != local.ID || localBan.IP != local.IP || localBan.Scope != protocol.ScopeLocal {
		t.Fatalf("local ban payload = %+v, want decision %+v", localBan, local)
	}

	// Rejected commands do not broadcast.
	for _, req := range []ManualBanInput{
		{IP: "203.0.113.62", Scope: protocol.ScopeGlobal, DurationSeconds: 10, Reason: "bad duration", Actor: "admin"},
		{IP: "127.0.0.1", Scope: protocol.ScopeGlobal, Reason: "loopback", Actor: "admin"},
		{IP: "203.0.113.63", Scope: protocol.ScopeLocal, ServerID: "missing-server", Reason: "missing", Actor: "admin"},
	} {
		if _, err := svc.Ban(ctx, req); err == nil {
			t.Fatalf("Ban(%+v) succeeded, want error", req)
		}
	}
	if got := len(transport.snapshotCalls()); got != 2 {
		t.Fatalf("transport calls after rejected bans = %d, want 2", got)
	}

	// Local unban broadcasts only to the target server and trims the actor.
	removedLocal, err := svc.Unban(ctx, local.ID, " admin ")
	if err != nil || removedLocal.Status != protocol.StatusRemoved {
		t.Fatalf("Unban local = %+v, %v", removedLocal, err)
	}
	calls = transport.snapshotCalls()
	if len(calls) != 3 {
		t.Fatalf("transport calls after local unban = %+v, want 3", calls)
	}
	call = calls[2]
	localUnban, ok := call.payload.(protocol.Unban)
	if call.kind != "broadcast" || call.messageType != protocol.TypeUnban ||
		call.scope != protocol.ScopeLocal || call.serverID != "srv-a" || !ok {
		t.Fatalf("local unban transport call = %+v", call)
	}
	if localUnban.DecisionID != local.ID || localUnban.IP != local.IP || localUnban.Reason != "unbanned by admin" {
		t.Fatalf("local unban payload = %+v", localUnban)
	}

	// Repeated unban is idempotent and does not broadcast again.
	if again, err := svc.Unban(ctx, local.ID, "admin"); err != nil || again.Status != protocol.StatusRemoved {
		t.Fatalf("repeat Unban local = %+v, %v", again, err)
	}
	if got := len(transport.snapshotCalls()); got != 3 {
		t.Fatalf("transport calls after repeated unban = %d, want 3", got)
	}

	// Global unban reaches the global scope and defaults a blank actor to
	// center in the broadcast reason.
	removedGlobal, err := svc.Unban(ctx, global.ID, "  ")
	if err != nil || removedGlobal.Status != protocol.StatusRemoved {
		t.Fatalf("Unban global = %+v, %v", removedGlobal, err)
	}
	calls = transport.snapshotCalls()
	if len(calls) != 4 {
		t.Fatalf("transport calls after global unban = %+v, want 4", calls)
	}
	call = calls[3]
	globalUnban, ok := call.payload.(protocol.Unban)
	if call.kind != "broadcast" || call.messageType != protocol.TypeUnban ||
		call.scope != protocol.ScopeGlobal || call.serverID != "" || !ok {
		t.Fatalf("global unban transport call = %+v", call)
	}
	if globalUnban.DecisionID != global.ID || globalUnban.IP != global.IP || globalUnban.Reason != "unbanned by center" {
		t.Fatalf("global unban payload = %+v", globalUnban)
	}

	// Missing unban keeps the NOT_FOUND error model and broadcasts nothing.
	if _, err := svc.Unban(ctx, "missing-decision", "admin"); apperr.Code(err) != protocol.ErrCodeNotFound {
		t.Fatalf("Unban missing error = %v code=%q, want NOT_FOUND", err, apperr.Code(err))
	}
	if got := len(transport.snapshotCalls()); got != 4 {
		t.Fatalf("transport calls after failed unban = %d, want 4", got)
	}
}

func TestPolicyPublishSnapshotAndUnbanOrder(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	seedDecisionTestServer(t, st, "srv-a")
	seedDecisionTestServer(t, st, "srv-b")
	now := func() int64 { return decisionTestNow }
	decisions := NewDecisionService(st, now, &recordingLogger{})

	protected, err := decisions.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.70", Scope: protocol.ScopeGlobal, DurationSeconds: 600,
		Reason: "will be whitelisted", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan protected: %v", err)
	}
	keepA, err := decisions.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.71", Scope: protocol.ScopeLocal, ServerID: "srv-a", DurationSeconds: 600,
		Reason: "keep A", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan keep A: %v", err)
	}
	keepB, err := decisions.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.72", Scope: protocol.ScopeLocal, ServerID: "srv-b", DurationSeconds: 600,
		Reason: "keep B", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan keep B: %v", err)
	}
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = []string{"203.0.113.70"}
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}

	serverSync := NewServerSyncService(st, &recordingLogger{})
	reader := &recordingSnapshotReader{inner: serverSync}
	transport := &fakeDecisionTransport{synced: []string{"srv-a", "srv-b"}}
	publisher := NewPolicyPublishService(decisions, reader, transport, NewSyncCoordinator(), now, &recordingLogger{})

	if err := publisher.PublishPolicy(ctx); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}

	// The whitelist revocation unban must be broadcast before any snapshot is
	// built or enqueued.
	calls := transport.snapshotCalls()
	if len(calls) != 3 {
		t.Fatalf("transport calls = %+v, want 1 unban broadcast and 2 snapshot sends", calls)
	}
	first := calls[0]
	unban, ok := first.payload.(protocol.Unban)
	if first.kind != "broadcast" || first.messageType != protocol.TypeUnban ||
		first.scope != protocol.ScopeGlobal || first.serverID != "" || !ok {
		t.Fatalf("first transport call = %+v, want whitelist unban broadcast", first)
	}
	if unban.DecisionID != protected.ID || unban.IP != protected.IP || unban.Reason != "whitelist_protected" {
		t.Fatalf("whitelist unban payload = %+v, want decision %s", unban, protected.ID)
	}

	gotServers, gotNows := reader.recorded()
	if len(gotServers) != 2 || gotServers[0] != "srv-a" || gotServers[1] != "srv-b" {
		t.Fatalf("snapshot build order = %v, want [srv-a srv-b]", gotServers)
	}
	for i, gotNow := range gotNows {
		if gotNow != decisionTestNow {
			t.Fatalf("snapshot %d now = %d, want %d", i, gotNow, decisionTestNow)
		}
	}
	for i, want := range []struct {
		serverID string
		keepID   string
	}{
		{"srv-a", keepA.ID},
		{"srv-b", keepB.ID},
	} {
		call := calls[i+1]
		if call.kind != "send" || call.serverID != want.serverID || call.messageType != protocol.TypePolicySnapshot {
			t.Fatalf("snapshot send %d = %+v, want policy_snapshot for %s", i, call, want.serverID)
		}
		var snap protocol.PolicySnapshot
		if err := call.envelope.DecodePayload(&snap); err != nil {
			t.Fatalf("decode snapshot for %s: %v", want.serverID, err)
		}
		if snap.Revision != 1 {
			t.Fatalf("snapshot revision for %s = %d, want 1", want.serverID, snap.Revision)
		}
		if len(snap.ActiveCenterDecisionIDs) != 1 || snap.ActiveCenterDecisionIDs[0] != want.keepID {
			t.Fatalf("snapshot active ids for %s = %v, want [%s]", want.serverID, snap.ActiveCenterDecisionIDs, want.keepID)
		}
	}
	stored, err := st.GetDecision(ctx, protected.ID)
	if err != nil || stored.Status != protocol.StatusRemoved {
		t.Fatalf("protected decision after publish = %+v err=%v, want removed", stored, err)
	}

	// With no online synced connections, PublishPolicy only bumps the policy
	// revision and enqueues nothing.
	transport.setSynced(nil)
	beforeCalls := len(transport.snapshotCalls())
	if err := publisher.PublishPolicy(ctx); err != nil {
		t.Fatalf("PublishPolicy offline: %v", err)
	}
	if got := len(transport.snapshotCalls()); got != beforeCalls {
		t.Fatalf("transport calls after offline publish = %d, want %d", got, beforeCalls)
	}
	if gotServers, _ := reader.recorded(); len(gotServers) != 2 {
		t.Fatalf("snapshot builds after offline publish = %v, want unchanged", gotServers)
	}
	afterSettings, err := st.GetSettings(ctx)
	if err != nil || afterSettings.PolicyRevision != 2 {
		t.Fatalf("stored policy revision after offline publish = %d err=%v, want 2", afterSettings.PolicyRevision, err)
	}
}
