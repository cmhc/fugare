package state

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent-state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%q): %v", path, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st, path
}

func testDecision(id, source, scope, ip string, createdAt, expiresAt int64) protocol.Decision {
	return protocol.Decision{
		ID:              id,
		Scope:           scope,
		ServerID:        "srv-1",
		IP:              ip,
		Action:          protocol.ActionBan,
		RuleID:          "rule-1",
		Reason:          "test ban",
		DurationSeconds: int((expiresAt - createdAt) / 1000),
		ExpiresAt:       expiresAt,
		Status:          protocol.StatusActive,
		Source:          source,
		CreatedBy:       "test",
		CreatedAt:       createdAt,
	}
}

func testEvent(id string, ts int64) protocol.Event {
	return protocol.Event{
		ID:       id,
		ServerID: "srv-1",
		TS:       ts,
		Kind:     protocol.KindBanApplied,
		RuleID:   "rule-1",
		IP:       "198.51.100.10",
		Scope:    protocol.ScopeLocal,
		Action:   protocol.ActionBan,
		Reason:   "test event",
	}
}

func TestLocalStore(t *testing.T) {
	ctx := context.Background()

	t.Run("OpenCloseReopenAndMeta", func(t *testing.T) {
		st, path := newTestStore(t)
		var mode string
		if err := st.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
			t.Fatalf("query journal_mode: %v", err)
		}
		if !strings.EqualFold(mode, "wal") {
			t.Fatalf("journal_mode = %q, want wal", mode)
		}
		if _, ok, err := st.GetMeta(ctx, "missing"); err != nil || ok {
			t.Fatalf("GetMeta(missing) = ok %v err %v, want false nil", ok, err)
		}
		if err := st.SetMeta(ctx, "server_id", "srv-1"); err != nil {
			t.Fatalf("SetMeta: %v", err)
		}
		if err := st.SetMeta(ctx, "server_id", "srv-2"); err != nil {
			t.Fatalf("SetMeta overwrite: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := st.SetMeta(ctx, "k", "v"); !errors.Is(err, ErrClosed) {
			t.Fatalf("SetMeta after Close = %v, want ErrClosed", err)
		}
		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer reopened.Close()
		got, ok, err := reopened.GetMeta(ctx, "server_id")
		if err != nil || !ok || got != "srv-2" {
			t.Fatalf("GetMeta after reopen = %q ok=%v err=%v, want srv-2 true nil", got, ok, err)
		}
		deleted, err := reopened.DeleteMeta(ctx, "server_id")
		if err != nil || !deleted {
			t.Fatalf("DeleteMeta = %v, %v, want true nil", deleted, err)
		}
		if _, ok, err := reopened.GetMeta(ctx, "server_id"); err != nil || ok {
			t.Fatalf("GetMeta after delete = ok %v err %v, want false nil", ok, err)
		}
	})

	t.Run("DecisionsUpsertExpiryAndQuery", func(t *testing.T) {
		st, path := newTestStore(t)
		const base int64 = 1_700_000_000_000

		localRule := testDecision("d-local", protocol.SourceAgentRule, protocol.ScopeLocal, "203.0.113.1", base, base+60_000)
		localRule.Scope = protocol.ScopeLocal
		centerGlobal := testDecision("d-center", protocol.SourceCenter, protocol.ScopeGlobal, "203.0.113.2", base, base+120_000)
		globalRule := testDecision("d-global-rule", protocol.SourceAgentRule, protocol.ScopeGlobal, "203.0.113.3", base, base+300_000)
		localRule2 := testDecision("d-local-2", protocol.SourceAgentRule, protocol.ScopeLocal, "203.0.113.1", base+1000, base+180_000)
		localRule2.RuleID = "rule-2"

		for _, d := range []protocol.Decision{localRule, centerGlobal, globalRule, localRule2} {
			if err := st.UpsertDecision(ctx, d); err != nil {
				t.Fatalf("UpsertDecision(%s): %v", d.ID, err)
			}
		}

		// Invalid decisions are rejected.
		bad := localRule
		bad.ID = "bad"
		bad.DurationSeconds = 0
		if err := st.UpsertDecision(ctx, bad); err == nil {
			t.Fatal("UpsertDecision with zero duration succeeded, want validation error")
		}

		// Upsert refreshes expiry and source in place.
		refreshed := centerGlobal
		refreshed.Source = protocol.SourceCenter
		refreshed.ExpiresAt = base + 600_000
		refreshed.DurationSeconds = 600
		if err := st.UpsertDecision(ctx, refreshed); err != nil {
			t.Fatalf("UpsertDecision refresh: %v", err)
		}
		got, err := st.GetDecision(ctx, "d-center")
		if err != nil {
			t.Fatalf("GetDecision: %v", err)
		}
		if got.ExpiresAt != refreshed.ExpiresAt || got.Source != protocol.SourceCenter {
			t.Fatalf("GetDecision after refresh = %+v, want expires=%d source=center", got, refreshed.ExpiresAt)
		}
		if _, err := st.GetDecision(ctx, "nope"); !errors.Is(err, ErrDecisionNotFound) {
			t.Fatalf("GetDecision(nope) = %v, want ErrDecisionNotFound", err)
		}

		centerManaged, err := st.ListCenterManagedDecisions(ctx)
		if err != nil {
			t.Fatalf("ListCenterManagedDecisions: %v", err)
		}
		var managedIDs []string
		for _, d := range centerManaged {
			managedIDs = append(managedIDs, d.ID)
		}
		if want := []string{"d-center", "d-global-rule"}; !reflect.DeepEqual(managedIDs, want) {
			t.Fatalf("center managed ids = %v, want %v", managedIDs, want)
		}

		byCenter, err := st.ListDecisionsBySource(ctx, protocol.SourceCenter)
		if err != nil || len(byCenter) != 1 || byCenter[0].ID != "d-center" {
			t.Fatalf("ListDecisionsBySource(center) = %+v, %v", byCenter, err)
		}
		byGlobal, err := st.ListDecisionsByScope(ctx, protocol.ScopeGlobal)
		if err != nil || len(byGlobal) != 2 {
			t.Fatalf("ListDecisionsByScope(global) = %d rows, %v; want 2", len(byGlobal), err)
		}

		// Active queries: at base+150000 d-local is expired while the other
		// three decisions (including the refreshed d-center) remain active.
		now := base + 150_000
		active, err := st.ActiveDecisions(ctx, now)
		if err != nil {
			t.Fatalf("ActiveDecisions: %v", err)
		}
		if len(active) != 3 || active[0].ID != "d-local-2" || active[1].ID != "d-global-rule" || active[2].ID != "d-center" {
			t.Fatalf("ActiveDecisions = %+v, want d-local-2, d-global-rule, d-center", active)
		}
		ips, err := st.ActiveBanIPs(ctx, now)
		if err != nil || !reflect.DeepEqual(ips, []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}) {
			t.Fatalf("ActiveBanIPs = %v, %v", ips, err)
		}
		has, err := st.HasActiveDecisionForIP(ctx, "203.0.113.9", now)
		if err != nil || has {
			t.Fatalf("HasActiveDecisionForIP(unknown ip) = %v, %v; want false nil", has, err)
		}
		has, err = st.HasActiveDecisionForIP(ctx, "203.0.113.2", now)
		if err != nil || !has {
			t.Fatalf("HasActiveDecisionForIP(active ip) = %v, %v; want true nil", has, err)
		}
		has, err = st.HasActiveDecisionForIP(ctx, "203.0.113.2", base+600_001)
		if err != nil || has {
			t.Fatalf("HasActiveDecisionForIP(after expiry) = %v, %v; want false nil", has, err)
		}

		expired, err := st.ExpiredDecisions(ctx, now)
		if err != nil {
			t.Fatalf("ExpiredDecisions: %v", err)
		}
		if len(expired) != 1 || expired[0].ID != "d-local" {
			t.Fatalf("ExpiredDecisions = %+v, want d-local", expired)
		}

		// Persistence across reopen.
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer reopened.Close()
		all, err := reopened.ListDecisions(ctx)
		if err != nil || len(all) != 4 {
			t.Fatalf("ListDecisions after reopen = %d rows, %v; want 4", len(all), err)
		}

		removed, err := reopened.RemoveExpiredDecisions(ctx, now)
		if err != nil {
			t.Fatalf("RemoveExpiredDecisions: %v", err)
		}
		if len(removed) != 1 || removed[0].ID != "d-local" {
			t.Fatalf("RemoveExpiredDecisions = %+v, want d-local", removed)
		}
		if _, err := reopened.GetDecision(ctx, "d-local"); !errors.Is(err, ErrDecisionNotFound) {
			t.Fatalf("GetDecision(removed) = %v, want ErrDecisionNotFound", err)
		}
		deleted, err := reopened.DeleteDecision(ctx, "d-local-2")
		if err != nil || !deleted {
			t.Fatalf("DeleteDecision = %v, %v; want true nil", deleted, err)
		}
		deleted, err = reopened.DeleteDecision(ctx, "d-local-2")
		if err != nil || deleted {
			t.Fatalf("DeleteDecision again = %v, %v; want false nil", deleted, err)
		}
	})
}

func TestEventQueue(t *testing.T) {
	ctx := context.Background()

	t.Run("PeekAckFifoAndPersistence", func(t *testing.T) {
		st, path := newTestStore(t)
		const base int64 = 1_700_000_000_000
		for i, ev := range []protocol.Event{
			testEvent("ev-a", base+30),
			testEvent("ev-b", base+10),
			testEvent("ev-c", base+20),
		} {
			res, err := st.EnqueueEvent(ctx, ev, base+100)
			if err != nil {
				t.Fatalf("EnqueueEvent %d: %v", i, err)
			}
			if res.QueueDepth != i+1 || res.Dropped() != 0 {
				t.Fatalf("EnqueueEvent %d result = %+v", i, res)
			}
		}
		// Duplicate event id is a no-op.
		res, err := st.EnqueueEvent(ctx, testEvent("ev-a", base+30), base+100)
		if err != nil {
			t.Fatalf("EnqueueEvent duplicate: %v", err)
		}
		if res.QueueDepth != 3 || res.Dropped() != 0 {
			t.Fatalf("duplicate enqueue result = %+v, want depth 3 no drops", res)
		}

		first, ok, err := st.PeekEvent(ctx)
		if err != nil || !ok || first.ID != "ev-b" {
			t.Fatalf("PeekEvent = %+v ok=%v err=%v, want ev-b", first, ok, err)
		}
		peeked, err := st.PeekEvents(ctx, 2)
		if err != nil || len(peeked) != 2 || peeked[0].ID != "ev-b" || peeked[1].ID != "ev-c" {
			t.Fatalf("PeekEvents(2) = %+v, %v", peeked, err)
		}
		if all, err := st.PeekEvents(ctx, 0); err != nil || len(all) != 3 {
			t.Fatalf("PeekEvents(0) = %d rows, %v; want 3", len(all), err)
		}

		// Ack deletes the event from the queue.
		acked, err := st.AckEvent(ctx, "ev-b")
		if err != nil || !acked {
			t.Fatalf("AckEvent(ev-b) = %v, %v; want true nil", acked, err)
		}
		acked, err = st.AckEvent(ctx, "ev-b")
		if err != nil || acked {
			t.Fatalf("AckEvent(ev-b) again = %v, %v; want false nil", acked, err)
		}
		peeked, err = st.PeekEvents(ctx, 0)
		if err != nil || len(peeked) != 2 || peeked[0].ID != "ev-c" || peeked[1].ID != "ev-a" {
			t.Fatalf("PeekEvents after ack = %+v, %v", peeked, err)
		}
		if depth, err := st.EventQueueDepth(ctx); err != nil || depth != 2 {
			t.Fatalf("EventQueueDepth = %d, %v; want 2 nil", depth, err)
		}

		// Reopen keeps queued events in order.
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer reopened.Close()
		peeked, err = reopened.PeekEvents(ctx, 0)
		if err != nil || len(peeked) != 2 || peeked[0].ID != "ev-c" || peeked[1].ID != "ev-a" {
			t.Fatalf("PeekEvents after reopen = %+v, %v", peeked, err)
		}
		for _, id := range []string{"ev-c", "ev-a"} {
			if ok, err := reopened.AckEvent(ctx, id); err != nil || !ok {
				t.Fatalf("AckEvent(%s) = %v, %v", id, ok, err)
			}
		}
		if _, ok, err := reopened.PeekEvent(ctx); err != nil || ok {
			t.Fatalf("PeekEvent(empty) ok=%v err=%v, want false nil", ok, err)
		}
	})

	t.Run("Retention24hCleanup", func(t *testing.T) {
		st, _ := newTestStore(t)
		const now int64 = 1_700_000_000_000
		oldEv := testEvent("ev-old", now-EventRetentionMS-1)
		edgeEv := testEvent("ev-edge", now-EventRetentionMS) // exactly 24h old: kept
		freshEv := testEvent("ev-fresh", now)
		res, err := st.EnqueueEvent(ctx, oldEv, now)
		if err != nil {
			t.Fatalf("EnqueueEvent(ev-old): %v", err)
		}
		if res.DroppedExpired != 1 || res.QueueDepth != 0 {
			t.Fatalf("EnqueueEvent(ev-old) result = %+v, want 1 expired dropped depth 0", res)
		}
		for _, ev := range []protocol.Event{edgeEv, freshEv} {
			res, err := st.EnqueueEvent(ctx, ev, now)
			if err != nil {
				t.Fatalf("EnqueueEvent(%s): %v", ev.ID, err)
			}
			if res.Dropped() != 0 {
				t.Fatalf("EnqueueEvent(%s) dropped = %d, want 0", ev.ID, res.Dropped())
			}
		}
		peeked, err := st.PeekEvents(ctx, 0)
		if err != nil {
			t.Fatalf("PeekEvents: %v", err)
		}
		if len(peeked) != 2 || peeked[0].ID != "ev-edge" || peeked[1].ID != "ev-fresh" {
			t.Fatalf("PeekEvents after enqueue cleanup = %+v, want ev-edge, ev-fresh", peeked)
		}
		n, err := st.CleanupEvents(ctx, now+1)
		if err != nil || n != 1 {
			t.Fatalf("CleanupEvents = %d, %v; want 1 nil", n, err)
		}
		peeked, err = st.PeekEvents(ctx, 0)
		if err != nil || len(peeked) != 1 || peeked[0].ID != "ev-fresh" {
			t.Fatalf("PeekEvents after CleanupEvents = %+v, %v", peeked, err)
		}

		// An event that is already older than 24h at enqueue is dropped
		// immediately and reported in DroppedExpired.
		res, err = st.EnqueueEvent(ctx, testEvent("ev-expired", now-EventRetentionMS-10), now+1)
		if err != nil {
			t.Fatalf("EnqueueEvent expired: %v", err)
		}
		if res.DroppedExpired != 1 || res.QueueDepth != 1 || res.Dropped() != 1 {
			t.Fatalf("EnqueueEvent expired result = %+v, want 1 expired dropped depth 1", res)
		}
		peeked, err = st.PeekEvents(ctx, 0)
		if err != nil || len(peeked) != 1 || peeked[0].ID != "ev-fresh" {
			t.Fatalf("PeekEvents after enqueuing expired-ts event = %+v, %v", peeked, err)
		}

		// Invalid event is rejected.
		if _, err := st.EnqueueEvent(ctx, protocol.Event{ID: "bad"}, now); !protocol.IsValidationError(err) {
			t.Fatalf("EnqueueEvent(invalid) error = %v, want validation error", err)
		}
	})

	t.Run("Cap10000DropsOldest", func(t *testing.T) {
		st, _ := newTestStore(t)
		const base int64 = 1_700_000_000_000
		const now = base + MaxQueueEvents + 1000
		for i := 0; i < MaxQueueEvents; i++ {
			ev := testEvent(fmt.Sprintf("ev-%05d", i), base+int64(i))
			res, err := st.EnqueueEvent(ctx, ev, now)
			if err != nil {
				t.Fatalf("EnqueueEvent %d: %v", i, err)
			}
			if res.QueueDepth != i+1 {
				t.Fatalf("EnqueueEvent %d depth = %d, want %d", i, res.QueueDepth, i+1)
			}
			if res.Dropped() != 0 {
				t.Fatalf("EnqueueEvent %d dropped = %d, want 0", i, res.Dropped())
			}
		}
		if depth, err := st.EventQueueDepth(ctx); err != nil || depth != MaxQueueEvents {
			t.Fatalf("EventQueueDepth = %d, %v; want %d", depth, err, MaxQueueEvents)
		}

		// One more event evicts the oldest entry and reports the drop.
		res, err := st.EnqueueEvent(ctx, testEvent(fmt.Sprintf("ev-%05d", MaxQueueEvents), base+int64(MaxQueueEvents)), now)
		if err != nil {
			t.Fatalf("EnqueueEvent over cap: %v", err)
		}
		if res.DroppedOldest != 1 || res.DroppedExpired != 0 || res.Dropped() != 1 || res.QueueDepth != MaxQueueEvents {
			t.Fatalf("over-cap enqueue result = %+v, want 1 oldest dropped depth %d", res, MaxQueueEvents)
		}

		first, ok, err := st.PeekEvent(ctx)
		if err != nil || !ok || first.ID != "ev-00001" {
			t.Fatalf("PeekEvent after eviction = %+v ok=%v err=%v, want ev-00001", first, ok, err)
		}
		all, err := st.PeekEvents(ctx, 0)
		if err != nil {
			t.Fatalf("PeekEvents: %v", err)
		}
		if len(all) != MaxQueueEvents {
			t.Fatalf("PeekEvents returned %d, want %d", len(all), MaxQueueEvents)
		}
		if all[0].ID != "ev-00001" || all[len(all)-1].ID != fmt.Sprintf("ev-%05d", MaxQueueEvents) {
			t.Fatalf("queue bounds = %s..%s", all[0].ID, all[len(all)-1].ID)
		}
		for _, ev := range all {
			if ev.ID == "ev-00000" {
				t.Fatal("oldest event ev-00000 was not evicted")
			}
		}
	})
}

func TestPolicyPersistence(t *testing.T) {
	ctx := context.Background()

	snapshot := protocol.PolicySnapshot{
		Revision:    7,
		GeneratedAt: 1_700_000_000_000,
		Rules: []protocol.Rule{
			{
				ID:      "ssh-bruteforce",
				Name:    "SSH brute force",
				Enabled: true,
				Version: 3,
				Parser:  protocol.ParserSSHD,
				Conditions: []protocol.Condition{
					{Field: "event", Operator: protocol.OperatorEq, Value: "failed_password"},
					{Field: "user", Operator: protocol.OperatorIn, Value: "root,admin"},
				},
				Threshold:        5,
				WindowSeconds:    60,
				BanSeconds:       3600,
				Scope:            protocol.ScopeGlobal,
				MaxBansPerMinute: 20,
			},
		},
		GlobalWhitelist:         []string{"127.0.0.0/8", "10.0.0.1"},
		ActiveCenterDecisionIDs: []string{"dec-1", "dec-2"},
	}

	t.Run("SnapshotRoundTrip", func(t *testing.T) {
		st, path := newTestStore(t)
		if _, err := st.LoadPolicySnapshot(ctx); !errors.Is(err, ErrPolicyNotFound) {
			t.Fatalf("LoadPolicySnapshot before save = %v, want ErrPolicyNotFound", err)
		}
		if err := st.SavePolicySnapshot(ctx, snapshot); err != nil {
			t.Fatalf("SavePolicySnapshot: %v", err)
		}
		// Invalid snapshots are rejected.
		bad := snapshot
		bad.Rules = nil
		bad.GeneratedAt = 0
		if err := st.SavePolicySnapshot(ctx, bad); err == nil {
			t.Fatal("SavePolicySnapshot(invalid) succeeded, want validation error")
		}
		got, err := st.LoadPolicySnapshot(ctx)
		if err != nil {
			t.Fatalf("LoadPolicySnapshot: %v", err)
		}
		if !reflect.DeepEqual(got, snapshot) {
			t.Fatalf("LoadPolicySnapshot = %+v, want %+v", got, snapshot)
		}

		// Updating replaces the single snapshot row.
		updated := snapshot
		updated.Revision = 8
		updated.GlobalWhitelist = []string{"192.0.2.0/24"}
		updated.ActiveCenterDecisionIDs = []string{"dec-3"}
		if err := st.SavePolicySnapshot(ctx, updated); err != nil {
			t.Fatalf("SavePolicySnapshot update: %v", err)
		}

		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer reopened.Close()
		got, err = reopened.LoadPolicySnapshot(ctx)
		if err != nil {
			t.Fatalf("LoadPolicySnapshot after reopen: %v", err)
		}
		if !reflect.DeepEqual(got, updated) {
			t.Fatalf("LoadPolicySnapshot after reopen = %+v, want %+v", got, updated)
		}
	})

	t.Run("PausedRulesPersistAndReconcile", func(t *testing.T) {
		st, path := newTestStore(t)
		const now int64 = 1_700_000_000_000
		if err := st.PauseRule(ctx, "rule-b", 2, now, "circuit_breaker"); err != nil {
			t.Fatalf("PauseRule(rule-b): %v", err)
		}
		if err := st.PauseRule(ctx, "rule-a", 1, now, "circuit_breaker"); err != nil {
			t.Fatalf("PauseRule(rule-a): %v", err)
		}
		if err := st.PauseRule(ctx, "rule-c", 4, now, "circuit_breaker"); err != nil {
			t.Fatalf("PauseRule(rule-c): %v", err)
		}
		if err := st.PauseRule(ctx, "", 1, now, "x"); err == nil {
			t.Fatal("PauseRule with empty id succeeded")
		}
		ids, err := st.PausedRuleIDs(ctx)
		if err != nil || !reflect.DeepEqual(ids, []string{"rule-a", "rule-b", "rule-c"}) {
			t.Fatalf("PausedRuleIDs = %v, %v", ids, err)
		}

		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		reopened, err := Open(path)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer reopened.Close()
		paused, err := reopened.PausedRules(ctx)
		if err != nil || len(paused) != 3 {
			t.Fatalf("PausedRules after reopen = %+v, %v", paused, err)
		}
		if paused[0] != (PausedRule{RuleID: "rule-a", RuleVersion: 1, PausedAt: now, Reason: "circuit_breaker"}) {
			t.Fatalf("PausedRules[0] = %+v", paused[0])
		}

		// Reconcile resumes rules that disappeared or changed version.
		resumed, err := reopened.ReconcilePausedRules(ctx, []protocol.Rule{
			{ID: "rule-a", Version: 1}, // unchanged: still paused
			{ID: "rule-b", Version: 3}, // version changed: resumed
			// rule-c removed: resumed
		})
		if err != nil {
			t.Fatalf("ReconcilePausedRules: %v", err)
		}
		if !reflect.DeepEqual(resumed, []string{"rule-b", "rule-c"}) {
			t.Fatalf("resumed = %v, want [rule-b rule-c]", resumed)
		}
		ids, err = reopened.PausedRuleIDs(ctx)
		if err != nil || !reflect.DeepEqual(ids, []string{"rule-a"}) {
			t.Fatalf("PausedRuleIDs after reconcile = %v, %v", ids, err)
		}

		if ok, err := reopened.ResumeRule(ctx, "rule-a"); err != nil || !ok {
			t.Fatalf("ResumeRule(rule-a) = %v, %v; want true nil", ok, err)
		}
		if ok, err := reopened.ResumeRule(ctx, "rule-a"); err != nil || ok {
			t.Fatalf("ResumeRule(rule-a) again = %v, %v; want false nil", ok, err)
		}
		if err := reopened.PauseRule(ctx, "rule-z", 0, now, "circuit_breaker"); err != nil {
			t.Fatalf("PauseRule(rule-z): %v", err)
		}
		if err := reopened.ClearPausedRules(ctx); err != nil {
			t.Fatalf("ClearPausedRules: %v", err)
		}
		if ids, err := reopened.PausedRuleIDs(ctx); err != nil || len(ids) != 0 {
			t.Fatalf("PausedRuleIDs after clear = %v, %v", ids, err)
		}
	})
}

func TestCredentials(t *testing.T) {
	creds := Credentials{ServerID: "srv-123", AgentToken: strings.Repeat("a", 64)}

	t.Run("AtomicWrite0600AndRead", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "nested", "agent-credentials.json")
		if err := WriteCredentials(path, creds); err != nil {
			t.Fatalf("WriteCredentials: %v", err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials mode = %04o, want 0600", perm)
		}
		got, err := ReadCredentials(path)
		if err != nil {
			t.Fatalf("ReadCredentials: %v", err)
		}
		if got != creds {
			t.Fatalf("ReadCredentials = %+v, want %+v", got, creds)
		}

		// Overwriting an existing looser-permission file replaces it atomically
		// with mode 0600 and leaves no temp files behind.
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		updated := Credentials{ServerID: "srv-456", AgentToken: strings.Repeat("b", 64)}
		if err := WriteCredentials(path, updated); err != nil {
			t.Fatalf("WriteCredentials overwrite: %v", err)
		}
		info, err = os.Stat(path)
		if err != nil {
			t.Fatalf("Stat after overwrite: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials mode after overwrite = %04o, want 0600", perm)
		}
		got, err = ReadCredentials(path)
		if err != nil || got != updated {
			t.Fatalf("ReadCredentials after overwrite = %+v, %v; want %+v", got, err, updated)
		}
		entries, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "agent-credentials.json" {
			t.Fatalf("credentials dir entries = %v, want only the credentials file", entries)
		}
	})

	t.Run("RejectsInsecurePermissions", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "creds.json")
		if err := WriteCredentials(path, creds); err != nil {
			t.Fatalf("WriteCredentials: %v", err)
		}
		for _, perm := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
			if err := os.Chmod(path, perm); err != nil {
				t.Fatalf("Chmod(%04o): %v", perm, err)
			}
			if _, err := ReadCredentials(path); !errors.Is(err, ErrInsecurePermissions) {
				t.Fatalf("ReadCredentials with mode %04o error = %v, want ErrInsecurePermissions", perm, err)
			}
		}
		// A 0400 file is stricter than 0600 but still rejected since the file
		// must be exactly 0600 (writable for rotation).
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatalf("Chmod(0400): %v", err)
		}
		if _, err := ReadCredentials(path); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("ReadCredentials with mode 0400 error = %v, want ErrInsecurePermissions", err)
		}
	})

	t.Run("ValidationAndMissingFile", func(t *testing.T) {
		dir := t.TempDir()
		if err := WriteCredentials(filepath.Join(dir, "bad1.json"), Credentials{AgentToken: "tok"}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("WriteCredentials missing server_id error = %v, want ErrInvalidCredentials", err)
		}
		if err := WriteCredentials(filepath.Join(dir, "bad2.json"), Credentials{ServerID: "srv"}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("WriteCredentials missing agent_token error = %v, want ErrInvalidCredentials", err)
		}
		if err := WriteCredentials("", creds); err == nil {
			t.Fatal("WriteCredentials with empty path succeeded")
		}
		path := filepath.Join(dir, "malformed.json")
		if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
			t.Fatalf("WriteFile malformed: %v", err)
		}
		if _, err := ReadCredentials(path); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("ReadCredentials malformed error = %v, want ErrInvalidCredentials", err)
		}
		if _, err := ReadCredentials(filepath.Join(dir, "missing.json")); err == nil {
			t.Fatal("ReadCredentials missing file succeeded")
		}
	})
}

func TestReportedDecisions(t *testing.T) {
	ctx := context.Background()
	st, path := newTestStore(t)
	const base int64 = 1_700_000_000_000

	d := testDecision("d-reported", protocol.SourceAgentRule, protocol.ScopeLocal, "203.0.113.10", base, base+60_000)
	if err := st.UpsertDecision(ctx, d); err != nil {
		t.Fatalf("UpsertDecision: %v", err)
	}
	if err := st.MarkDecisionReported(ctx, d.ID); err != nil {
		t.Fatalf("MarkDecisionReported: %v", err)
	}
	if err := st.MarkDecisionReported(ctx, d.ID); err != nil {
		t.Fatalf("MarkDecisionReported idempotent: %v", err)
	}
	if err := st.MarkDecisionReported(ctx, "missing-decision"); err != nil {
		t.Fatalf("MarkDecisionReported missing decision: %v", err)
	}
	ids, err := st.ReportedDecisionIDs(ctx)
	if err != nil {
		t.Fatalf("ReportedDecisionIDs: %v", err)
	}
	if !reflect.DeepEqual(ids, []string{d.ID}) {
		t.Fatalf("ReportedDecisionIDs = %v, want [%s]", ids, d.ID)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	ids, err = reopened.ReportedDecisionIDs(ctx)
	if err != nil || !reflect.DeepEqual(ids, []string{d.ID}) {
		t.Fatalf("ReportedDecisionIDs after reopen = %v, err=%v; want [%s]", ids, err, d.ID)
	}
	if deleted, err := reopened.DeleteDecision(ctx, d.ID); err != nil || !deleted {
		t.Fatalf("DeleteDecision = %v, %v; want true nil", deleted, err)
	}
	if ids, err := reopened.ReportedDecisionIDs(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("ReportedDecisionIDs after DeleteDecision = %v, err=%v; want empty", ids, err)
	}

	expiring := testDecision("d-reported-expire", protocol.SourceAgentRule, protocol.ScopeLocal, "203.0.113.11", base, base+10_000)
	if err := reopened.UpsertDecision(ctx, expiring); err != nil {
		t.Fatalf("UpsertDecision expiring: %v", err)
	}
	if err := reopened.MarkDecisionReported(ctx, expiring.ID); err != nil {
		t.Fatalf("MarkDecisionReported expiring: %v", err)
	}
	removed, err := reopened.RemoveExpiredDecisions(ctx, base+20_000)
	if err != nil || len(removed) != 1 || removed[0].ID != expiring.ID {
		t.Fatalf("RemoveExpiredDecisions = %+v, err=%v", removed, err)
	}
	if ids, err := reopened.ReportedDecisionIDs(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("ReportedDecisionIDs after expiry removal = %v, err=%v; want empty", ids, err)
	}
}
