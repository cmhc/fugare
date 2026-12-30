package application

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

type ingestTestEnv struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	svc    *DecisionService
	now    int64
	dbPath string
}

func newIngestTestEnv(t *testing.T) *ingestTestEnv {
	t.Helper()
	st, dbPath := newApplicationTestStore(t)
	env := &ingestTestEnv{
		t:      t,
		ctx:    context.Background(),
		st:     st,
		now:    decisionTestNow,
		dbPath: dbPath,
	}
	env.svc = NewDecisionService(st, func() int64 { return env.now }, &recordingLogger{})
	return env
}

func (e *ingestTestEnv) audits(action string) []store.AuditEntry {
	e.t.Helper()
	return auditEntriesFor(e.t, e.st, action, "")
}

func (e *ingestTestEnv) decisions(ip string) []protocol.Decision {
	e.t.Helper()
	items, err := e.st.ListDecisions(e.ctx, store.DecisionFilter{IP: ip, Limit: 200})
	if err != nil {
		e.t.Fatalf("ListDecisions(%s): %v", ip, err)
	}
	return items
}

func ruleMatchEvent(id, serverID, decisionID, ip, scope string, now int64) protocol.Event {
	return protocol.Event{
		ID:         id,
		ServerID:   serverID,
		TS:         now,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-" + scope,
		IP:         ip,
		Scope:      scope,
		Action:     protocol.ActionBan,
		Reason:     "ssh brute force",
		DecisionID: decisionID,
		BanSeconds: 300,
		ExpiresAt:  now + 300_000,
	}
}

func TestDecisionServiceIngestEvent(t *testing.T) {
	e := newIngestTestEnv(t)
	sid := "srv-term"
	otherSID := "srv-other"

	// A plain event is stored once; duplicating it with the same content is
	// idempotent, and a duplicate id with different content changes nothing.
	plain := protocol.Event{
		ID:         "ev-plain-1",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanApplied,
		IP:         "203.0.113.89",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "local ban applied",
		DecisionID: "local-only-decision",
		BanSeconds: 300,
		ExpiresAt:  e.now + 300_000,
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, plain); err != nil || res.Effect != nil {
		t.Fatalf("plain event res=%+v err=%v, want no effect", res, err)
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, plain); err != nil || res.Effect != nil {
		t.Fatalf("plain duplicate res=%+v err=%v, want no effect", res, err)
	}
	conflictPlain := plain
	conflictPlain.Reason = "different content"
	if res, err := e.svc.IngestEvent(e.ctx, sid, conflictPlain); err != nil || res.Effect != nil {
		t.Fatalf("plain conflict res=%+v err=%v, want no effect", res, err)
	}
	storedPlain, err := e.st.GetEvent(e.ctx, plain.ID)
	if err != nil || storedPlain.Reason != plain.Reason {
		t.Fatalf("stored plain event = %+v, err %v", storedPlain, err)
	}
	if got := len(e.decisions(plain.IP)); got != 0 {
		t.Fatalf("plain event created %d decisions, want 0", got)
	}

	localEv := ruleMatchEvent("ev-term-local-ban", sid, "dec-term-local", "203.0.113.90", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, localEv); err != nil || res.Effect != nil {
		t.Fatalf("seed local decision res=%+v err=%v", res, err)
	}
	globalEv := ruleMatchEvent("ev-term-global-ban", sid, "dec-term-global", "203.0.113.91", protocol.ScopeGlobal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, globalEv); err != nil || res.Effect == nil {
		t.Fatalf("seed global decision res=%+v err=%v", res, err)
	}

	// Global active decisions cannot be removed by an agent event.
	removeGlobal := protocol.Event{
		ID:         "ev-term-remove-global",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanRemoved,
		IP:         globalEv.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionUnban,
		Reason:     "agent removed",
		DecisionID: globalEv.DecisionID,
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, removeGlobal); err != nil || res.Effect != nil {
		t.Fatalf("global remove res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, globalEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("global decision after rejected remove = %+v, err %v", d, err)
	}
	rejected := e.audits(audit.AuditActionDecisionRejected)
	if len(rejected) != 1 || rejected[0].TargetID != globalEv.DecisionID ||
		!strings.Contains(rejected[0].Detail, "rejected=global_active_decision_requires_center_unban") {
		t.Fatalf("global remove rejection audits = %+v", rejected)
	}

	// A local decision also rejects events from another server.
	otherRemove := protocol.Event{
		ID:         "ev-term-remove-other",
		ServerID:   otherSID,
		TS:         e.now,
		Kind:       protocol.KindBanRemoved,
		IP:         localEv.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionUnban,
		Reason:     "other server removed",
		DecisionID: localEv.DecisionID,
	}
	if res, err := e.svc.IngestEvent(e.ctx, otherSID, otherRemove); err != nil || res.Effect != nil {
		t.Fatalf("cross-server remove res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, localEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("local decision after cross-server remove = %+v, err %v", d, err)
	}

	// The owning server removes its local decision; a non-canonical IP form is
	// still matched against the canonical stored decision.
	removeLocal := protocol.Event{
		ID:         "ev-term-remove-local",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanRemoved,
		IP:         localEv.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionUnban,
		Reason:     "agent removed",
		DecisionID: localEv.DecisionID,
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, removeLocal); err != nil || res.Effect != nil {
		t.Fatalf("local remove res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, localEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("local decision after remove = %+v, err %v", d, err)
	}
	removedAudits := e.audits(audit.AuditActionDecisionRemoved)
	foundLocalRemoved := false
	for _, entry := range removedAudits {
		if entry.TargetID == localEv.DecisionID && strings.Contains(entry.Detail, "event_id=ev-term-remove-local") {
			foundLocalRemoved = true
		}
	}
	if !foundLocalRemoved {
		t.Fatalf("missing local decision.removed audit: %+v", removedAudits)
	}

	// A fresh local decision: expiry before expires_at is rejected and audited;
	// once the center clock reaches expires_at the decision transitions.
	expireEv := ruleMatchEvent("ev-term-expire-ban", sid, "dec-term-expire", "203.0.113.92", protocol.ScopeLocal, e.now)
	expireEv.BanSeconds = 60
	expireEv.ExpiresAt = e.now + 60_000
	if res, err := e.svc.IngestEvent(e.ctx, sid, expireEv); err != nil || res.Effect != nil {
		t.Fatalf("seed expiring decision res=%+v err=%v", res, err)
	}
	early := protocol.Event{
		ID:         "ev-term-expire-too-early",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanExpired,
		IP:         expireEv.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionUnban,
		Reason:     "too early",
		DecisionID: expireEv.DecisionID,
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, early); err != nil || res.Effect != nil {
		t.Fatalf("early active expire res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, expireEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("expiring decision after early event = %+v, err %v", d, err)
	}
	foundNotYet := false
	for _, entry := range e.audits(audit.AuditActionDecisionRejected) {
		if entry.TargetID == expireEv.DecisionID && strings.Contains(entry.Detail, "rejected=not_yet_expired") {
			foundNotYet = true
		}
	}
	if !foundNotYet {
		t.Fatalf("missing not_yet_expired rejection audit")
	}
	e.now = expireEv.ExpiresAt
	expired := early
	expired.ID = "ev-term-expire-ok"
	expired.Reason = "expired"
	if res, err := e.svc.IngestEvent(e.ctx, sid, expired); err != nil || res.Effect != nil {
		t.Fatalf("valid expire res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, expireEv.DecisionID); err != nil || d.Status != protocol.StatusExpired {
		t.Fatalf("expiring decision after expiry = %+v, err %v", d, err)
	}
	expiredAudits := e.audits(audit.AuditActionDecisionExpired)
	if len(expiredAudits) != 1 || expiredAudits[0].TargetID != expireEv.DecisionID ||
		expiredAudits[0].Detail != "event_id=ev-term-expire-ok kind="+protocol.KindBanExpired+" reason=expired" {
		t.Fatalf("decision.expired audits = %+v", expiredAudits)
	}

	// Terminal event for a missing decision is stored without creating rows.
	missing := protocol.Event{
		ID:         "ev-term-missing",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanRemoved,
		IP:         "203.0.113.93",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionUnban,
		Reason:     "unknown decision",
		DecisionID: "dec-does-not-exist",
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, missing); err != nil || res.Effect != nil {
		t.Fatalf("missing terminal res=%+v err=%v", res, err)
	}
	if _, err := e.st.GetEvent(e.ctx, missing.ID); err != nil {
		t.Fatalf("missing terminal event not stored: %v", err)
	}

	// Rejected whitelist events transition global decisions and return a
	// broadcast-except-reporter unban effect.
	rejectSID := "srv-reject"
	rejectEv := ruleMatchEvent("ev-reject-ban-global", rejectSID, "dec-reject-global", "2001:db8::5", protocol.ScopeGlobal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, rejectSID, rejectEv); err != nil || res.Effect == nil {
		t.Fatalf("seed global decision res=%+v err=%v", res, err)
	}
	reason := "whitelist:local_whitelist"
	rejectEvent := protocol.Event{
		ID:         "ev-reject-global",
		ServerID:   rejectSID,
		TS:         e.now,
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         "2001:0db8:0:0:0:0:0:5",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     reason,
		DecisionID: rejectEv.DecisionID,
	}
	res, err := e.svc.IngestEvent(e.ctx, rejectSID, rejectEvent)
	if err != nil {
		t.Fatalf("IngestEvent rejected whitelist: %v", err)
	}
	if res.Effect == nil {
		t.Fatal("rejected whitelist effect = nil, want broadcast unban except reporter")
	}
	if res.Effect.Kind != EffectBroadcastUnbanExceptReporter {
		t.Fatalf("effect kind = %q, want %q", res.Effect.Kind, EffectBroadcastUnbanExceptReporter)
	}
	if res.Effect.Decision.ID != rejectEv.DecisionID || res.Effect.Decision.Status != protocol.StatusRemoved ||
		res.Effect.Decision.Scope != protocol.ScopeGlobal || res.Effect.Decision.IP != "2001:db8::5" {
		t.Fatalf("effect decision = %+v, want removed global decision", res.Effect.Decision)
	}
	if res.Effect.Reason != reason {
		t.Fatalf("effect reason = %q, want %q", res.Effect.Reason, reason)
	}
	if res.Effect.ReporterServerID != rejectSID {
		t.Fatalf("effect reporter = %q, want %q", res.Effect.ReporterServerID, rejectSID)
	}
	stored, err := e.st.GetDecision(e.ctx, rejectEv.DecisionID)
	if err != nil || stored.Status != protocol.StatusRemoved {
		t.Fatalf("stored decision after rejection = %+v, err %v", stored, err)
	}
	removedAudits = e.audits(audit.AuditActionDecisionRemoved)
	foundRejectRemoved := false
	for _, entry := range removedAudits {
		if entry.TargetID == rejectEv.DecisionID &&
			entry.Detail == "event_id=ev-reject-global kind="+protocol.KindBanRejectedWhitelist+" reason="+reason {
			foundRejectRemoved = true
		}
	}
	if !foundRejectRemoved {
		t.Fatalf("decision.removed audits = %+v", removedAudits)
	}
	removedBeforeReplay := len(removedAudits)

	// Replaying the event is idempotent: no second transition or broadcast, and
	// the audit entry is not duplicated.
	replay, err := e.svc.IngestEvent(e.ctx, rejectSID, rejectEvent)
	if err != nil {
		t.Fatalf("replay rejected whitelist: %v", err)
	}
	if replay.Effect != nil {
		t.Fatalf("replay effect = %+v, want nil", replay.Effect)
	}
	if got := len(e.audits(audit.AuditActionDecisionRemoved)); got != removedBeforeReplay {
		t.Fatalf("decision.removed audit count after replay = %d, want %d", got, removedBeforeReplay)
	}

	// A rejected local decision transitions but returns no broadcast effect.
	localRejectEv := ruleMatchEvent("ev-reject-ban-local", rejectSID, "dec-reject-local", "203.0.113.95", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, rejectSID, localRejectEv); err != nil || res.Effect != nil {
		t.Fatalf("seed local decision res=%+v err=%v", res, err)
	}
	localReject := protocol.Event{
		ID:         "ev-reject-local",
		ServerID:   rejectSID,
		TS:         e.now,
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         localRejectEv.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     reason,
		DecisionID: localRejectEv.DecisionID,
	}
	res, err = e.svc.IngestEvent(e.ctx, rejectSID, localReject)
	if err != nil || res.Effect != nil {
		t.Fatalf("local rejected whitelist res=%+v err=%v, want nil effect", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, localRejectEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("local decision after rejection = %+v, err %v", d, err)
	}

	// Mismatched rejected events are ignored, audited as decision.rejected, and
	// leave the decision active.
	activeEv := ruleMatchEvent("ev-reject-active", rejectSID, "dec-reject-active", "203.0.113.96", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, rejectSID, activeEv); err != nil || res.Effect != nil {
		t.Fatalf("seed active local decision res=%+v err=%v", res, err)
	}
	mismatches := []struct {
		name   string
		mutate func(*protocol.Event)
		server string
		reason string
	}{
		{"not_visible_to_server", func(ev *protocol.Event) {}, "srv-other", "not_visible_to_server"},
		{"ip_mismatch", func(ev *protocol.Event) { ev.IP = "203.0.113.200" }, rejectSID, "ip_mismatch"},
		{"action_mismatch", func(ev *protocol.Event) { ev.Action = protocol.ActionUnban }, rejectSID, "action_mismatch"},
		{"scope_mismatch", func(ev *protocol.Event) { ev.Scope = protocol.ScopeGlobal }, rejectSID, "scope_mismatch"},
	}
	for i, tc := range mismatches {
		bad := protocol.Event{
			ID:         "ev-reject-bad-" + tc.name,
			ServerID:   tc.server,
			TS:         e.now,
			Kind:       protocol.KindBanRejectedWhitelist,
			IP:         activeEv.IP,
			Scope:      protocol.ScopeLocal,
			Action:     protocol.ActionBan,
			Reason:     reason,
			DecisionID: activeEv.DecisionID,
		}
		tc.mutate(&bad)
		res, err := e.svc.IngestEvent(e.ctx, tc.server, bad)
		if err != nil || res.Effect != nil {
			t.Fatalf("mismatch %s (case %d) res=%+v err=%v, want nil effect", tc.name, i, res, err)
		}
		if d, err := e.st.GetDecision(e.ctx, activeEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
			t.Fatalf("decision after mismatch %s = %+v, err %v", tc.name, d, err)
		}
		found := false
		for _, entry := range e.audits(audit.AuditActionDecisionRejected) {
			if entry.TargetID == activeEv.DecisionID && strings.Contains(entry.Detail, "rejected="+tc.reason) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing decision.rejected audit for %s", tc.name)
		}
	}
}

func TestDecisionServiceIngestLocalRuleMatch(t *testing.T) {
	e := newIngestTestEnv(t)
	sid := "srv-local"
	ev := ruleMatchEvent("ev-local-1", sid, "dec-local-1", "2001:0db8:0:0::1", protocol.ScopeLocal, e.now)

	res, err := e.svc.IngestEvent(e.ctx, sid, ev)
	if err != nil {
		t.Fatalf("IngestEvent: %v", err)
	}
	if res.Effect != nil {
		t.Fatalf("local rule_match effect = %+v, want nil", res.Effect)
	}
	d, err := e.st.GetDecision(e.ctx, ev.DecisionID)
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if d.Scope != protocol.ScopeLocal || d.ServerID != sid || d.IP != "2001:db8::1" ||
		d.Source != protocol.SourceAgentRule || d.Status != protocol.StatusActive ||
		d.CreatedBy != "agent:"+sid || d.CreatedAt != e.now || d.ExpiresAt != ev.ExpiresAt {
		t.Fatalf("local decision = %+v", d)
	}
	audits := e.audits(audit.AuditActionRuleMatchBan)
	if len(audits) != 1 || audits[0].TargetType != audit.AuditTargetDecision ||
		audits[0].TargetID != ev.DecisionID ||
		audits[0].Detail != "event_id=ev-local-1 ip=2001:db8::1 scope=local rule_id=rule-local expires_at=1700000300000" {
		t.Fatalf("local rule_match.ban audits = %+v", audits)
	}

	// Replaying the event completes no new audit or decision row.
	if res, err := e.svc.IngestEvent(e.ctx, sid, ev); err != nil || res.Effect != nil {
		t.Fatalf("duplicate local event res=%+v err=%v", res, err)
	}
	if got := len(e.decisions("2001:db8::1")); got != 1 {
		t.Fatalf("local decision count = %d, want 1", got)
	}
	if got := len(e.audits(audit.AuditActionRuleMatchBan)); got != 1 {
		t.Fatalf("local audit count = %d, want 1", got)
	}

	// A duplicate id with different content changes nothing.
	conflicting := ev
	conflicting.IP = "203.0.113.99"
	conflicting.Reason = "different content"
	if res, err := e.svc.IngestEvent(e.ctx, sid, conflicting); err != nil || res.Effect != nil {
		t.Fatalf("conflicting local event res=%+v err=%v", res, err)
	}
	if got := len(e.decisions(conflicting.IP)); got != 0 {
		t.Fatalf("conflicting IP created %d decisions, want 0", got)
	}

	// A pre-existing active local decision with a new event id gets its audit
	// without creating a second decision or broadcasting.
	existingEv := ruleMatchEvent("ev-local-existing", sid, "dec-local-existing", "203.0.113.100", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, existingEv); err != nil || res.Effect != nil {
		t.Fatalf("seed existing local decision res=%+v err=%v", res, err)
	}
	retryEv := existingEv
	retryEv.ID = "ev-local-existing-retry"
	if res, err := e.svc.IngestEvent(e.ctx, sid, retryEv); err != nil || res.Effect != nil {
		t.Fatalf("existing local retry res=%+v err=%v, want no effect", res, err)
	}
	if got := len(e.decisions(existingEv.IP)); got != 1 {
		t.Fatalf("existing local decision count = %d, want 1", got)
	}
	foundRetryAudit := false
	for _, entry := range e.audits(audit.AuditActionRuleMatchBan) {
		if entry.TargetID == existingEv.DecisionID && strings.Contains(entry.Detail, "event_id=ev-local-existing-retry") {
			foundRetryAudit = true
		}
	}
	if !foundRetryAudit {
		t.Fatalf("missing audit for existing local active decision retry")
	}

	// Protected and expired local events are stored and audited without creating
	// a decision.
	settings, err := e.st.GetSettings(e.ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append(settings.GlobalWhitelist, "198.51.100.0/24")
	if err := e.st.PutSettings(e.ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	protectedLocal := ruleMatchEvent("ev-protected-local", "srv-a", "dec-protected-local", "127.0.0.1", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, "srv-a", protectedLocal); err != nil || res.Effect != nil {
		t.Fatalf("protected local res=%+v err=%v, want no effect", res, err)
	}
	if _, err := e.st.GetDecision(e.ctx, protectedLocal.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("protected local event created decision: %v", err)
	}
	if _, err := e.st.GetEvent(e.ctx, protectedLocal.ID); err != nil {
		t.Fatalf("protected local event not stored: %v", err)
	}
	rejected := e.audits(audit.AuditActionRuleMatchRejected)
	if len(rejected) != 1 || rejected[0].TargetType != audit.AuditTargetEvent ||
		rejected[0].TargetID != protectedLocal.ID ||
		rejected[0].Detail != "decision_id=dec-protected-local ip=127.0.0.1 scope=local reason=whitelist_protected" {
		t.Fatalf("protected local rejected audits = %+v", rejected)
	}

	expiredAt := e.now - 600_000
	expiredLocal := ruleMatchEvent("ev-expired-local", "srv-a", "dec-expired-local", "203.0.113.71", protocol.ScopeLocal, expiredAt)
	expiredLocal.BanSeconds = 60
	expiredLocal.ExpiresAt = expiredAt + 60_000
	if res, err := e.svc.IngestEvent(e.ctx, "srv-a", expiredLocal); err != nil || res.Effect != nil {
		t.Fatalf("expired local res=%+v err=%v, want no effect", res, err)
	}
	if _, err := e.st.GetDecision(e.ctx, expiredLocal.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("expired local event created decision: %v", err)
	}
	if _, err := e.st.GetEvent(e.ctx, expiredLocal.ID); err != nil {
		t.Fatalf("expired local event not stored: %v", err)
	}
	expiredAudits := e.audits(audit.AuditActionRuleMatchExpired)
	if len(expiredAudits) != 1 || expiredAudits[0].TargetType != audit.AuditTargetEvent ||
		!strings.Contains(expiredAudits[0].Detail, "decision_id=dec-expired-local") ||
		!strings.Contains(expiredAudits[0].Detail, "ip=203.0.113.71") ||
		!strings.Contains(expiredAudits[0].Detail, "expires_at=") {
		t.Fatalf("expired local audits = %+v", expiredAudits)
	}

	// A new event reusing a finalized local decision id does not revive it; it
	// only records rule_match.expired on the decision.
	removedEv := ruleMatchEvent("ev-local-removed", sid, "dec-local-removed", "203.0.113.101", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, removedEv); err != nil || res.Effect != nil {
		t.Fatalf("seed to-be-removed local decision res=%+v err=%v", res, err)
	}
	if _, err := e.st.UpdateDecisionStatus(e.ctx, removedEv.DecisionID, protocol.StatusRemoved); err != nil {
		t.Fatalf("remove local decision: %v", err)
	}
	reviveEv := removedEv
	reviveEv.ID = "ev-local-revive"
	reviveEv.BanSeconds = 600
	reviveEv.ExpiresAt = e.now + 600_000
	if res, err := e.svc.IngestEvent(e.ctx, sid, reviveEv); err != nil || res.Effect != nil {
		t.Fatalf("revive local decision res=%+v err=%v, want no effect", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, removedEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved || d.ExpiresAt != removedEv.ExpiresAt {
		t.Fatalf("removed local decision after revive attempt = %+v, err %v", d, err)
	}
	foundFinalizedAudit := false
	for _, entry := range e.audits(audit.AuditActionRuleMatchExpired) {
		if entry.TargetType == audit.AuditTargetDecision && entry.TargetID == removedEv.DecisionID &&
			strings.Contains(entry.Detail, "state=removed") {
			foundFinalizedAudit = true
		}
	}
	if !foundFinalizedAudit {
		t.Fatalf("missing rule_match.expired audit for finalized local decision")
	}
}

func TestDecisionServiceIngestGlobalRuleMatch(t *testing.T) {
	e := newIngestTestEnv(t)
	sid := "srv-a"
	ev := ruleMatchEvent("ev-global-1", sid, "dec-global-1", "203.0.113.10", protocol.ScopeGlobal, e.now)

	res, err := e.svc.IngestEvent(e.ctx, sid, ev)
	if err != nil {
		t.Fatalf("IngestEvent: %v", err)
	}
	if res.Effect == nil || res.Effect.Kind != EffectBroadcastBan {
		t.Fatalf("effect = %+v, want broadcast ban", res.Effect)
	}
	d := res.Effect.Decision
	if d.ID != ev.DecisionID || d.Scope != protocol.ScopeGlobal || d.ServerID != "" ||
		d.IP != ev.IP || d.Action != protocol.ActionBan || d.RuleID != ev.RuleID ||
		d.Reason != ev.Reason || d.DurationSeconds != ev.BanSeconds || d.ExpiresAt != ev.ExpiresAt ||
		d.Status != protocol.StatusActive || d.Source != protocol.SourceCenter ||
		d.CreatedBy != "agent:"+sid || d.CreatedAt != e.now {
		t.Fatalf("effect decision = %+v", d)
	}
	stored, err := e.st.GetDecision(e.ctx, ev.DecisionID)
	if err != nil || stored != d {
		t.Fatalf("stored decision = %+v, err %v, want %+v", stored, err, d)
	}
	if _, err := e.st.GetEvent(e.ctx, ev.ID); err != nil {
		t.Fatalf("stored event missing: %v", err)
	}
	audits := e.audits(audit.AuditActionRuleMatchBan)
	if len(audits) != 1 {
		t.Fatalf("rule_match.ban audits = %+v, want 1", audits)
	}
	if audits[0].Actor != "agent:"+sid || audits[0].TargetType != audit.AuditTargetDecision ||
		audits[0].TargetID != ev.DecisionID ||
		audits[0].Detail != "event_id=ev-global-1 ip=203.0.113.10 scope=global rule_id=rule-global expires_at=1700000300000" {
		t.Fatalf("rule_match.ban audit = %+v", audits[0])
	}

	// The exact same event is idempotent: no broadcast, no duplicate decision or audit.
	dup, err := e.svc.IngestEvent(e.ctx, sid, ev)
	if err != nil {
		t.Fatalf("duplicate IngestEvent: %v", err)
	}
	if dup.Effect != nil {
		t.Fatalf("duplicate event effect = %+v, want nil", dup.Effect)
	}
	if got := len(e.decisions(ev.IP)); got != 1 {
		t.Fatalf("decision count after duplicate = %d, want 1", got)
	}
	if got := len(e.audits(audit.AuditActionRuleMatchBan)); got != 1 {
		t.Fatalf("audit count after duplicate = %d, want 1", got)
	}

	// A different event id reusing an active decision id does not create or
	// broadcast again, but the new event's audit entry is completed.
	ev2 := ev
	ev2.ID = "ev-global-2"
	res2, err := e.svc.IngestEvent(e.ctx, sid, ev2)
	if err != nil {
		t.Fatalf("same decision IngestEvent: %v", err)
	}
	if res2.Effect != nil {
		t.Fatalf("existing active decision effect = %+v, want nil", res2.Effect)
	}
	if got := len(e.decisions(ev.IP)); got != 1 {
		t.Fatalf("decision count after same decision = %d, want 1", got)
	}
	audits = e.audits(audit.AuditActionRuleMatchBan)
	if len(audits) != 2 {
		t.Fatalf("audit count after same decision = %d, want 2", len(audits))
	}
	foundEv2 := false
	for _, entry := range audits {
		if entry.TargetID == ev.DecisionID && strings.Contains(entry.Detail, "event_id=ev-global-2") {
			foundEv2 = true
		}
	}
	if !foundEv2 {
		t.Fatalf("missing audit for existing active decision retry: %+v", audits)
	}
	if _, err := e.st.GetEvent(e.ctx, ev2.ID); err != nil {
		t.Fatalf("second event not stored: %v", err)
	}

	// A duplicate event id with different content is acknowledged without new
	// side effects and does not overwrite the stored event.
	conflicting := ev
	conflicting.IP = "203.0.113.99"
	conflicting.Reason = "different content"
	res3, err := e.svc.IngestEvent(e.ctx, sid, conflicting)
	if err != nil {
		t.Fatalf("conflicting IngestEvent: %v", err)
	}
	if res3.Effect != nil {
		t.Fatalf("conflicting event effect = %+v, want nil", res3.Effect)
	}
	storedEv, err := e.st.GetEvent(e.ctx, ev.ID)
	if err != nil || storedEv.IP != ev.IP || storedEv.Reason != ev.Reason {
		t.Fatalf("stored event after conflict = %+v, err %v", storedEv, err)
	}
	if got := len(e.audits(audit.AuditActionRuleMatchBan)); got != 2 {
		t.Fatalf("audit count after conflict = %d, want 2", got)
	}
	if got := len(e.decisions(conflicting.IP)); got != 0 {
		t.Fatalf("conflicting IP created %d decisions, want 0", got)
	}

	// Retry after a crash between event insert and decision/audit commit
	// completes the missing rows and returns the broadcast effect.
	retryEv := ruleMatchEvent("ev-retry-1", "srv-retry", "dec-retry-1", "203.0.113.80", protocol.ScopeGlobal, e.now)
	if _, err := e.st.InsertEvent(e.ctx, retryEv); err != nil {
		t.Fatalf("pre-insert event: %v", err)
	}
	retryRes, err := e.svc.IngestEvent(e.ctx, "srv-retry", retryEv)
	if err != nil {
		t.Fatalf("retry IngestEvent: %v", err)
	}
	if retryRes.Effect == nil || retryRes.Effect.Kind != EffectBroadcastBan || retryRes.Effect.Decision.ID != retryEv.DecisionID {
		t.Fatalf("retry effect = %+v, want broadcast ban for %s", retryRes.Effect, retryEv.DecisionID)
	}
	if d, err := e.st.GetDecision(e.ctx, retryEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("decision after retry = %+v, err %v", d, err)
	}
	foundRetryBan := false
	for _, entry := range e.audits(audit.AuditActionRuleMatchBan) {
		if entry.TargetID == retryEv.DecisionID && strings.Contains(entry.Detail, "event_id=ev-retry-1") {
			foundRetryBan = true
		}
	}
	if !foundRetryBan {
		t.Fatalf("rule_match.ban audit missing after retry")
	}

	// A pre-existing active decision with a new event id gets its missing audit
	// without creating a second decision or broadcasting.
	existing := protocol.Decision{
		ID:              "dec-retry-existing",
		Scope:           protocol.ScopeGlobal,
		IP:              "203.0.113.81",
		Action:          protocol.ActionBan,
		RuleID:          "rule-global",
		Reason:          "existing active decision",
		DurationSeconds: 600,
		ExpiresAt:       e.now + 600_000,
		Status:          protocol.StatusActive,
		Source:          protocol.SourceCenter,
		CreatedBy:       "admin",
		CreatedAt:       e.now,
	}
	if _, created, err := e.st.CreateDecision(e.ctx, existing); err != nil || !created {
		t.Fatalf("pre-create decision: created=%v err=%v", created, err)
	}
	evExisting := ruleMatchEvent("ev-retry-2", "srv-retry", existing.ID, existing.IP, protocol.ScopeGlobal, e.now)
	evExisting.RuleID = existing.RuleID
	retryRes, err = e.svc.IngestEvent(e.ctx, "srv-retry", evExisting)
	if err != nil {
		t.Fatalf("existing decision IngestEvent: %v", err)
	}
	if retryRes.Effect != nil {
		t.Fatalf("existing decision effect = %+v, want nil", retryRes.Effect)
	}
	if d, err := e.st.GetDecision(e.ctx, existing.ID); err != nil || d.ExpiresAt != existing.ExpiresAt || d.CreatedBy != "admin" {
		t.Fatalf("existing decision mutated = %+v, err %v", d, err)
	}
	foundExistingAudit := false
	for _, entry := range e.audits(audit.AuditActionRuleMatchBan) {
		if entry.TargetID == existing.ID && strings.Contains(entry.Detail, "event_id="+evExisting.ID) {
			foundExistingAudit = true
		}
	}
	if !foundExistingAudit {
		t.Fatalf("missing audit completed for existing active decision")
	}
	if got := len(e.decisions(existing.IP)); got != 1 {
		t.Fatalf("decision count for existing IP = %d, want 1", got)
	}

	// Protected and expired global events are stored and audited without
	// creating a decision or broadcast effect.
	settings, err := e.st.GetSettings(e.ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append(settings.GlobalWhitelist, "198.51.100.0/24")
	if err := e.st.PutSettings(e.ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	protectedGlobal := ruleMatchEvent("ev-protected-global", "srv-a", "dec-protected-global", "198.51.100.7", protocol.ScopeGlobal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, "srv-a", protectedGlobal); err != nil || res.Effect != nil {
		t.Fatalf("protected global res=%+v err=%v, want no effect", res, err)
	}
	if _, err := e.st.GetDecision(e.ctx, protectedGlobal.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("protected global event created decision: %v", err)
	}
	rejected := e.audits(audit.AuditActionRuleMatchRejected)
	if len(rejected) != 1 || rejected[0].TargetType != audit.AuditTargetEvent ||
		rejected[0].TargetID != protectedGlobal.ID ||
		rejected[0].Detail != "decision_id=dec-protected-global ip=198.51.100.7 reason=whitelist_protected" {
		t.Fatalf("protected global rejected audits = %+v", rejected)
	}

	expiredAt := e.now - 600_000
	expiredGlobal := ruleMatchEvent("ev-expired-global", "srv-a", "dec-expired-global", "203.0.113.70", protocol.ScopeGlobal, expiredAt)
	expiredGlobal.BanSeconds = 60
	expiredGlobal.ExpiresAt = expiredAt + 60_000
	if res, err := e.svc.IngestEvent(e.ctx, "srv-a", expiredGlobal); err != nil || res.Effect != nil {
		t.Fatalf("expired global res=%+v err=%v, want no effect", res, err)
	}
	if _, err := e.st.GetDecision(e.ctx, expiredGlobal.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("expired global event created decision: %v", err)
	}
	if _, err := e.st.GetEvent(e.ctx, expiredGlobal.ID); err != nil {
		t.Fatalf("expired global event not stored: %v", err)
	}
	expiredAudits := e.audits(audit.AuditActionRuleMatchExpired)
	if len(expiredAudits) != 1 || expiredAudits[0].TargetType != audit.AuditTargetEvent ||
		!strings.Contains(expiredAudits[0].Detail, "decision_id=dec-expired-global") ||
		!strings.Contains(expiredAudits[0].Detail, "expires_at=") {
		t.Fatalf("expired global audits = %+v", expiredAudits)
	}

	// A new event reusing a removed decision id does not resurrect it or
	// broadcast; it only records rule_match.expired on the decision.
	removedEv := ruleMatchEvent("ev-global-removed", sid, "dec-global-removed", "203.0.113.72", protocol.ScopeGlobal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, removedEv); err != nil || res.Effect == nil {
		t.Fatalf("seed to-be-removed global decision res=%+v err=%v", res, err)
	}
	if _, err := e.st.UpdateDecisionStatus(e.ctx, removedEv.DecisionID, protocol.StatusRemoved); err != nil {
		t.Fatalf("remove global decision: %v", err)
	}
	resurrectEv := removedEv
	resurrectEv.ID = "ev-global-resurrect"
	resurrectEv.BanSeconds = 600
	resurrectEv.ExpiresAt = e.now + 600_000
	if res, err := e.svc.IngestEvent(e.ctx, sid, resurrectEv); err != nil || res.Effect != nil {
		t.Fatalf("resurrect global decision res=%+v err=%v, want no effect", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, removedEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved || d.ExpiresAt != removedEv.ExpiresAt {
		t.Fatalf("removed global decision after resurrect attempt = %+v, err %v", d, err)
	}
	foundResurrectAudit := false
	for _, entry := range e.audits(audit.AuditActionRuleMatchExpired) {
		if entry.TargetType == audit.AuditTargetDecision && entry.TargetID == removedEv.DecisionID &&
			strings.Contains(entry.Detail, "state=removed") {
			foundResurrectAudit = true
		}
	}
	if !foundResurrectAudit {
		t.Fatalf("missing rule_match.expired audit for removed global decision")
	}

	// Audit failure rolls back the event, decision and effect; the same event
	// succeeds once the audit table recovers.
	rollbackEv := ruleMatchEvent("ev-rollback", "srv-rollback", "dec-rollback", "203.0.113.97", protocol.ScopeGlobal, e.now)
	restoreAudit := hideAuditLog(t, e.dbPath)
	rollbackRes, err := e.svc.IngestEvent(e.ctx, "srv-rollback", rollbackEv)
	if err == nil {
		t.Fatal("IngestEvent succeeded while audit table was unavailable")
	}
	restoreAudit()
	if rollbackRes.Effect != nil {
		t.Fatalf("failed ingest effect = %+v, want nil", rollbackRes.Effect)
	}
	if _, err := e.st.GetEvent(e.ctx, rollbackEv.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("event persisted despite audit failure: %v", err)
	}
	if _, err := e.st.GetDecision(e.ctx, rollbackEv.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("decision persisted despite audit failure: %v", err)
	}
	rollbackRes, err = e.svc.IngestEvent(e.ctx, "srv-rollback", rollbackEv)
	if err != nil {
		t.Fatalf("retry after audit restore: %v", err)
	}
	if rollbackRes.Effect == nil || rollbackRes.Effect.Kind != EffectBroadcastBan {
		t.Fatalf("retry effect = %+v, want broadcast ban", rollbackRes.Effect)
	}
	if d, err := e.st.GetDecision(e.ctx, rollbackEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("decision after retry = %+v, err %v", d, err)
	}
}
