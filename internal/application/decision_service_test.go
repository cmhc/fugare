package application

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const decisionTestNow int64 = 1_700_000_000_000

func seedDecisionTestServer(t *testing.T, st *store.Store, id string) {
	t.Helper()
	ctx := context.Background()
	err := st.WithTx(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO servers (id, hostname, agent_token_hash, created_at) VALUES (?, ?, ?, ?)`,
			id, "host-"+id, "hash-"+id, decisionTestNow)
		return err
	})
	if err != nil {
		t.Fatalf("seed server %s: %v", id, err)
	}
}

func countDecisionByIP(t *testing.T, st *store.Store, ip string) int64 {
	t.Helper()
	n, err := st.CountDecisions(context.Background(), store.DecisionFilter{IP: ip, Limit: 1})
	if err != nil {
		t.Fatalf("CountDecisions(%s): %v", ip, err)
	}
	return n
}

func TestDecisionServiceCreateManualBan(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	seedDecisionTestServer(t, st, "srv-ban")
	svc := NewDecisionService(st, func() int64 { return decisionTestNow }, &recordingLogger{})

	global, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP:     "2001:0DB8:0000:0000:0000:0000:0000:0001",
		Scope:  protocol.ScopeGlobal,
		Reason: "  manual global  ",
		Actor:  "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan global: %v", err)
	}
	if global.IP != "2001:db8::1" || global.Scope != protocol.ScopeGlobal || global.ServerID != "" ||
		global.Action != protocol.ActionBan || global.Reason != "manual global" ||
		global.DurationSeconds != protocol.DefaultManualBanSeconds ||
		global.ExpiresAt != decisionTestNow+int64(protocol.DefaultManualBanSeconds)*1000 ||
		global.Status != protocol.StatusActive || global.Source != protocol.SourceCenter ||
		global.CreatedBy != "admin" || global.CreatedAt != decisionTestNow {
		t.Fatalf("global manual decision = %+v", global)
	}
	stored, err := st.GetDecision(ctx, global.ID)
	if err != nil || stored != global {
		t.Fatalf("stored decision = %+v err=%v, want %+v", stored, err, global)
	}
	banAudits := auditEntriesFor(t, st, audit.AuditActionBanCreate, "")
	if len(banAudits) != 1 {
		t.Fatalf("ban.create audits = %+v, want 1", banAudits)
	}
	if banAudits[0].Actor != "admin" || banAudits[0].TargetType != audit.AuditTargetDecision ||
		banAudits[0].TargetID != global.ID ||
		banAudits[0].Detail != "ip=2001:db8::1 scope=global duration_seconds=3600 expires_at="+strconv.FormatInt(global.ExpiresAt, 10) {
		t.Fatalf("ban.create audit = %+v", banAudits[0])
	}

	local, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "::ffff:203.0.113.30", Scope: protocol.ScopeLocal, ServerID: "srv-ban",
		DurationSeconds: 300, Reason: "manual local", RuleID: "rule-manual", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan local: %v", err)
	}
	if local.IP != "203.0.113.30" || local.Scope != protocol.ScopeLocal || local.ServerID != "srv-ban" ||
		local.RuleID != "rule-manual" || local.DurationSeconds != 300 ||
		local.ExpiresAt != decisionTestNow+300_000 {
		t.Fatalf("local manual decision = %+v", local)
	}

	// Validation and whitelist rejections do not create decisions or audits.
	beforeAudits := len(auditEntriesFor(t, st, audit.AuditActionBanCreate, ""))
	invalid := []ManualBanInput{
		{IP: "not-an-ip", Scope: protocol.ScopeGlobal, Reason: "bad ip"},
		{IP: "203.0.113.31", Scope: "world", Reason: "bad scope"},
		{IP: "203.0.113.31", Scope: protocol.ScopeGlobal, Reason: "   "},
		{IP: "203.0.113.31", Scope: protocol.ScopeGlobal, DurationSeconds: 10, Reason: "bad duration"},
		{IP: "203.0.113.31", Scope: protocol.ScopeLocal, Reason: "missing server"},
	}
	for _, in := range invalid {
		if _, err := svc.CreateManualBan(ctx, in); !errors.Is(err, ErrValidation) {
			t.Fatalf("CreateManualBan(%+v) error = %v, want ErrValidation", in, err)
		}
	}
	if _, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "127.0.0.1", Scope: protocol.ScopeGlobal, Reason: "loopback",
	}); !errors.Is(err, ErrWhitelistProtected) {
		t.Fatalf("loopback ban error = %v, want ErrWhitelistProtected", err)
	} else if err.Error() != "ip 127.0.0.1 is protected by loopback or global whitelist" {
		t.Fatalf("loopback ban error message = %q", err.Error())
	}
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append(settings.GlobalWhitelist, "203.0.113.32")
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	if _, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.32", Scope: protocol.ScopeGlobal, Reason: "whitelisted",
	}); !errors.Is(err, ErrWhitelistProtected) {
		t.Fatalf("whitelisted ban error = %v, want ErrWhitelistProtected", err)
	}
	if _, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.33", Scope: protocol.ScopeLocal, ServerID: "missing-server", Reason: "no server",
	}); !errors.Is(err, ErrNotFound) || err.Error() != "server not found" {
		t.Fatalf("missing server ban error = %v, want not found server", err)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionBanCreate, "")); got != beforeAudits {
		t.Fatalf("ban.create audits after rejected inputs = %d, want %d", got, beforeAudits)
	}
	if got := countDecisionByIP(t, st, "203.0.113.31"); got != 0 {
		t.Fatalf("rejected ban created %d decisions, want 0", got)
	}

	// The decision and its audit are one transaction: an audit failure rolls
	// back the decision row.
	before := countDecisionByIP(t, st, "203.0.113.34")
	restoreAudit := hideAuditLog(t, dbPath)
	_, err = svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.34", Scope: protocol.ScopeGlobal, DurationSeconds: 300, Reason: "audit failure", Actor: "admin",
	})
	if err == nil {
		t.Fatal("CreateManualBan succeeded while audit table was unavailable")
	}
	restoreAudit()
	if after := countDecisionByIP(t, st, "203.0.113.34"); after != before {
		t.Fatalf("decision persisted despite audit failure: count=%d want %d", after, before)
	}
}

func TestDecisionServiceUnban(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	svc := NewDecisionService(st, func() int64 { return decisionTestNow }, &recordingLogger{})

	created, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.40", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "to unban", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan: %v", err)
	}

	// Audit failure rolls back the status transition.
	restoreAudit := hideAuditLog(t, dbPath)
	if _, err := svc.Unban(ctx, created.ID, "admin"); err == nil {
		t.Fatal("Unban succeeded while audit table was unavailable")
	}
	restoreAudit()
	if d, err := st.GetDecision(ctx, created.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("decision after failed Unban = %+v err=%v, want active", d, err)
	}

	res, err := svc.Unban(ctx, created.ID, " admin ")
	if err != nil {
		t.Fatalf("Unban: %v", err)
	}
	if res.Decision.Status != protocol.StatusRemoved || !res.Broadcast {
		t.Fatalf("Unban result = %+v, want removed broadcast", res)
	}
	if stored, err := st.GetDecision(ctx, created.ID); err != nil || stored.Status != protocol.StatusRemoved {
		t.Fatalf("stored decision = %+v err=%v, want removed", stored, err)
	}
	unbanAudits := auditEntriesFor(t, st, audit.AuditActionUnban, "")
	if len(unbanAudits) != 1 || unbanAudits[0].Actor != "admin" ||
		unbanAudits[0].TargetID != created.ID ||
		unbanAudits[0].Detail != "ip=203.0.113.40 scope=global" {
		t.Fatalf("unban audits = %+v", unbanAudits)
	}

	// Repeating Unban is idempotent: no new audit and no broadcast.
	again, err := svc.Unban(ctx, created.ID, "admin")
	if err != nil {
		t.Fatalf("repeat Unban: %v", err)
	}
	if again.Decision.Status != protocol.StatusRemoved || again.Broadcast {
		t.Fatalf("repeat Unban result = %+v, want removed no broadcast", again)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionUnban, "")); got != 1 {
		t.Fatalf("unban audits after repeat = %d, want 1", got)
	}

	if _, err := svc.Unban(ctx, "missing-decision", "admin"); !errors.Is(err, ErrNotFound) ||
		err.Error() != "decision not found" {
		t.Fatalf("missing Unban error = %v, want not found decision", err)
	}
	if _, err := svc.Unban(ctx, "   ", "admin"); !errors.Is(err, ErrValidation) {
		t.Fatalf("empty Unban error = %v, want ErrValidation", err)
	}

	// Empty actor defaults to center.
	created2, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.41", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "default actor",
	})
	if err != nil {
		t.Fatalf("CreateManualBan second: %v", err)
	}
	if _, err := svc.Unban(ctx, created2.ID, "  "); err != nil {
		t.Fatalf("Unban with blank actor: %v", err)
	}
	foundCenter := false
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionUnban, "") {
		if entry.TargetID == created2.ID && entry.Actor == "center" {
			foundCenter = true
		}
	}
	if !foundCenter {
		t.Fatalf("missing center-actor unban audit for %s", created2.ID)
	}
}

func TestDecisionServicePreparePolicyPublish(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	seedDecisionTestServer(t, st, "srv-wl")
	svc := NewDecisionService(st, func() int64 { return decisionTestNow }, &recordingLogger{})

	protected, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.50", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "will be whitelisted", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan protected: %v", err)
	}
	keep, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.51", Scope: protocol.ScopeLocal, ServerID: "srv-wl", DurationSeconds: 600, Reason: "keep", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan keep: %v", err)
	}
	alreadyRemoved, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.52", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "already removed", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan removed: %v", err)
	}
	if _, err := st.UpdateDecisionStatus(ctx, alreadyRemoved.ID, protocol.StatusRemoved); err != nil {
		t.Fatalf("remove decision %s: %v", alreadyRemoved.ID, err)
	}

	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = []string{"203.0.113.50", "203.0.113.52"}
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}

	prepared, err := svc.PreparePolicyPublish(ctx)
	if err != nil {
		t.Fatalf("PreparePolicyPublish: %v", err)
	}
	if prepared.Revision != 1 {
		t.Fatalf("prepared revision = %d, want 1", prepared.Revision)
	}
	if len(prepared.Revoked) != 1 || prepared.Revoked[0].ID != protected.ID ||
		prepared.Revoked[0].Status != protocol.StatusRemoved || prepared.Revoked[0].IP != "203.0.113.50" {
		t.Fatalf("revoked = %+v, want only %s", prepared.Revoked, protected.ID)
	}
	if d, err := st.GetDecision(ctx, protected.ID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("protected decision after prepare = %+v err=%v, want removed", d, err)
	}
	if d, err := st.GetDecision(ctx, keep.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("keep decision after prepare = %+v err=%v, want active", d, err)
	}
	wlAudits := auditEntriesFor(t, st, audit.AuditActionUnban, "")
	found := false
	for _, entry := range wlAudits {
		if entry.TargetID == protected.ID && entry.Actor == "center" &&
			entry.Detail == "ip=203.0.113.50 scope=global reason=whitelist_protected" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing whitelist_protected unban audit for %s: %+v", protected.ID, wlAudits)
	}
	afterSettings, err := st.GetSettings(ctx)
	if err != nil || afterSettings.PolicyRevision != 1 {
		t.Fatalf("stored policy revision = %d err=%v, want 1", afterSettings.PolicyRevision, err)
	}

	// Repeating the prepare bumps the revision again but revokes nothing and
	// writes no duplicate audit.
	second, err := svc.PreparePolicyPublish(ctx)
	if err != nil {
		t.Fatalf("second PreparePolicyPublish: %v", err)
	}
	if second.Revision != 2 || len(second.Revoked) != 0 {
		t.Fatalf("second prepare = %+v, want revision 2 and no revoked", second)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionUnban, "")); got != len(wlAudits) {
		t.Fatalf("unban audits after second prepare = %d, want %d", got, len(wlAudits))
	}

	// Revocation, audit, and revision bump share one transaction: an audit
	// failure rolls back both the status change and the revision bump.
	next, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.53", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "next protected", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan next: %v", err)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append(settings.GlobalWhitelist, "203.0.113.53")
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	restoreAudit := hideAuditLog(t, dbPath)
	if _, err := svc.PreparePolicyPublish(ctx); err == nil {
		t.Fatal("PreparePolicyPublish succeeded while audit table was unavailable")
	}
	restoreAudit()
	if d, err := st.GetDecision(ctx, next.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("next decision after failed prepare = %+v err=%v, want active", d, err)
	}
	if s, err := st.GetSettings(ctx); err != nil || s.PolicyRevision != 2 {
		t.Fatalf("policy revision after failed prepare = %d err=%v, want 2", s.PolicyRevision, err)
	}

	recovered, err := svc.PreparePolicyPublish(ctx)
	if err != nil {
		t.Fatalf("PreparePolicyPublish after restore: %v", err)
	}
	if recovered.Revision != 3 || len(recovered.Revoked) != 1 || recovered.Revoked[0].ID != next.ID {
		t.Fatalf("recovered prepare = %+v, want revision 3 revoking %s", recovered, next.ID)
	}

	// Without any protected active decision the revision still increments.
	keep2, err := svc.CreateManualBan(ctx, ManualBanInput{
		IP: "203.0.113.60", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "keep active", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("CreateManualBan keep2: %v", err)
	}
	final, err := svc.PreparePolicyPublish(ctx)
	if err != nil {
		t.Fatalf("final PreparePolicyPublish: %v", err)
	}
	if final.Revision != 4 || len(final.Revoked) != 0 {
		t.Fatalf("final prepare = %+v, want revision 4 and no revoked", final)
	}
	if d, err := st.GetDecision(ctx, keep2.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("unprotected decision after prepare = %+v err=%v, want active", d, err)
	}
	if s, err := st.GetSettings(ctx); err != nil || s.PolicyRevision != 4 {
		t.Fatalf("final policy revision = %d err=%v, want 4", s.PolicyRevision, err)
	}
}

func TestDecisionServiceReportDecision(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	for _, id := range []string{"srv-report", "srv-other", "srv-rej", "srv-rej2", "srv-canon"} {
		seedDecisionTestServer(t, st, id)
	}
	now := decisionTestNow
	svc := NewDecisionService(st, func() int64 { return now }, &recordingLogger{})
	create := func(input ManualBanInput) protocol.Decision {
		t.Helper()
		if input.Actor == "" {
			input.Actor = "admin"
		}
		d, err := svc.CreateManualBan(ctx, input)
		if err != nil {
			t.Fatalf("CreateManualBan(%+v): %v", input, err)
		}
		return d
	}

	removable := create(ManualBanInput{
		IP: "203.0.113.70", Scope: protocol.ScopeLocal, ServerID: "srv-report",
		DurationSeconds: 600, Reason: "removable",
	})
	res, err := svc.ReportDecision(ctx, "srv-report", protocol.DecisionReport{
		DecisionID: removable.ID, IP: removable.IP, Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "unbanned locally", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("removed report res=%+v err=%v, want no effect", res, err)
	}
	if d, err := st.GetDecision(ctx, removable.ID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("removable status = %+v err=%v, want removed", d, err)
	}
	foundReport := false
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionReport, removable.ID) {
		if entry.Actor == "agent:srv-report" &&
			strings.Contains(entry.Detail, "state=removed") && strings.Contains(entry.Detail, "status=removed") {
			foundReport = true
		}
	}
	if !foundReport {
		t.Fatalf("missing decision.report audit for removed decision %s", removable.ID)
	}

	// Expired report is rejected before expires_at, then accepted once the
	// center clock reaches expires_at.
	expiring := create(ManualBanInput{
		IP: "203.0.113.71", Scope: protocol.ScopeLocal, ServerID: "srv-report",
		DurationSeconds: 600, Reason: "expiring",
	})
	res, err = svc.ReportDecision(ctx, "srv-report", protocol.DecisionReport{
		DecisionID: expiring.ID, IP: expiring.IP, Action: protocol.ActionUnban,
		State: protocol.StateExpired, Reason: "premature", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("premature expired report res=%+v err=%v", res, err)
	}
	if d, err := st.GetDecision(ctx, expiring.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("expiring status after premature report = %+v err=%v, want active", d, err)
	}
	foundReject := false
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionRejected, expiring.ID) {
		if strings.Contains(entry.Detail, "rejected=not_yet_expired") {
			foundReject = true
		}
	}
	if !foundReject {
		t.Fatalf("missing not_yet_expired rejection audit for %s", expiring.ID)
	}
	now = expiring.ExpiresAt
	res, err = svc.ReportDecision(ctx, "srv-report", protocol.DecisionReport{
		DecisionID: expiring.ID, IP: expiring.IP, Action: protocol.ActionUnban,
		State: protocol.StateExpired, Reason: "expired locally", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("expired report res=%+v err=%v", res, err)
	}
	if d, err := st.GetDecision(ctx, expiring.ID); err != nil || d.Status != protocol.StatusExpired {
		t.Fatalf("expiring status = %+v err=%v, want expired", d, err)
	}
	foundExpired := false
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionReport, expiring.ID) {
		if strings.Contains(entry.Detail, "state=expired") && strings.Contains(entry.Detail, "status=expired") {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("missing decision.report audit for expired decision %s", expiring.ID)
	}

	// Invalid semantic reports are rejected and audited without changing state.
	invalidReports := []struct {
		name   string
		server string
		report protocol.DecisionReport
		reason string
	}{
		{
			name: "ip_mismatch", server: "srv-report",
			report: protocol.DecisionReport{DecisionID: removable.ID, IP: "203.0.113.99", Action: protocol.ActionUnban, State: protocol.StateRemoved, Reason: "wrong ip", TS: now},
			reason: "rejected=ip_mismatch",
		},
		{
			name: "action_mismatch", server: "srv-report",
			report: protocol.DecisionReport{DecisionID: expiring.ID, IP: expiring.IP, Action: protocol.ActionBan, State: protocol.StateRemoved, Reason: "wrong action", TS: now},
			reason: "rejected=action_mismatch",
		},
		{
			name: "status_mismatch", server: "srv-report",
			report: protocol.DecisionReport{DecisionID: expiring.ID, IP: expiring.IP, Action: protocol.ActionUnban, State: protocol.StateRemoved, Reason: "conflicting state", TS: now},
			reason: "rejected=status_mismatch",
		},
		{
			name: "not_visible_to_server", server: "srv-other",
			report: protocol.DecisionReport{DecisionID: removable.ID, IP: removable.IP, Action: protocol.ActionUnban, State: protocol.StateRemoved, Reason: "spoofed", TS: now},
			reason: "rejected=not_visible_to_server",
		},
	}
	for _, tc := range invalidReports {
		res, err := svc.ReportDecision(ctx, tc.server, tc.report)
		if err != nil || res.Effect != nil {
			t.Fatalf("invalid report %s res=%+v err=%v", tc.name, res, err)
		}
		found := false
		for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionRejected, tc.report.DecisionID) {
			if strings.Contains(entry.Detail, "source=report") && strings.Contains(entry.Detail, tc.reason) {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing rejection audit %s for %s", tc.reason, tc.report.DecisionID)
		}
	}

	// Payload validation failure returns ErrValidation and writes no audit.
	reportsBefore := len(auditEntriesFor(t, st, audit.AuditActionDecisionReport, ""))
	if _, err := svc.ReportDecision(ctx, "srv-report", protocol.DecisionReport{}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid payload error = %v, want ErrValidation", err)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionDecisionReport, "")); got != reportsBefore {
		t.Fatalf("decision.report audits after payload validation failure = %d, want %d", got, reportsBefore)
	}

	// A valid report for a decision unknown to the center is audited without error.
	res, err = svc.ReportDecision(ctx, "srv-report", protocol.DecisionReport{
		DecisionID: "unknown-decision", IP: "203.0.113.72", Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "local agent rule", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("unknown decision report res=%+v err=%v", res, err)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionDecisionReport, "unknown-decision"); len(entries) != 1 {
		t.Fatalf("unknown decision audits = %+v, want 1", entries)
	}

	// The status update and its audit entry share one transaction: an audit
	// failure rolls back the status transition.
	rollback := create(ManualBanInput{
		IP: "203.0.113.73", Scope: protocol.ScopeLocal, ServerID: "srv-report",
		DurationSeconds: 600, Reason: "rollback",
	})
	restoreAudit := hideAuditLog(t, dbPath)
	if _, err := svc.ReportDecision(ctx, "srv-report", protocol.DecisionReport{
		DecisionID: rollback.ID, IP: rollback.IP, Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "audit failure", TS: now,
	}); err == nil {
		t.Fatal("ReportDecision succeeded while audit table was unavailable")
	}
	restoreAudit()
	if d, err := st.GetDecision(ctx, rollback.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("rollback decision after failed audit = %+v err=%v, want active", d, err)
	}

	// A global rejected report transitions to removed and returns a
	// broadcast-except-reporter unban effect; replay is idempotent and local
	// rejections do not request a broadcast.
	global := create(ManualBanInput{
		IP: "203.0.113.80", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "global rejected",
	})
	reason := "whitelist:local_whitelist"
	res, err = svc.ReportDecision(ctx, "srv-rej", protocol.DecisionReport{
		DecisionID: global.ID, IP: global.IP, Action: protocol.ActionBan,
		State: protocol.StateRejectedWhitelist, Reason: reason, TS: now,
	})
	if err != nil {
		t.Fatalf("ReportDecision rejected global: %v", err)
	}
	if res.Effect == nil || res.Effect.Kind != EffectBroadcastUnbanExceptReporter {
		t.Fatalf("rejected global effect = %+v, want broadcast unban except reporter", res.Effect)
	}
	if res.Effect.Decision.ID != global.ID || res.Effect.Decision.Status != protocol.StatusRemoved ||
		res.Effect.Decision.Scope != protocol.ScopeGlobal || res.Effect.Decision.IP != global.IP {
		t.Fatalf("effect decision = %+v", res.Effect.Decision)
	}
	if res.Effect.Reason != reason || res.Effect.ReporterServerID != "srv-rej" {
		t.Fatalf("effect reason/reporter = %q/%q", res.Effect.Reason, res.Effect.ReporterServerID)
	}
	if d, err := st.GetDecision(ctx, global.ID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("global decision after rejected report = %+v err=%v, want removed", d, err)
	}
	found := false
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionReport, global.ID) {
		if strings.Contains(entry.Detail, "state=rejected_whitelist") &&
			strings.Contains(entry.Detail, "status=removed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing decision.report audit for rejected global decision %s", global.ID)
	}

	replay, err := svc.ReportDecision(ctx, "srv-rej", protocol.DecisionReport{
		DecisionID: global.ID, IP: global.IP, Action: protocol.ActionBan,
		State: protocol.StateRejectedWhitelist, Reason: reason, TS: now,
	})
	if err != nil || replay.Effect != nil {
		t.Fatalf("replay rejected report res=%+v err=%v, want no effect", replay, err)
	}

	local := create(ManualBanInput{
		IP: "203.0.113.81", Scope: protocol.ScopeLocal, ServerID: "srv-rej",
		DurationSeconds: 600, Reason: "local rejected",
	})
	res, err = svc.ReportDecision(ctx, "srv-rej", protocol.DecisionReport{
		DecisionID: local.ID, IP: local.IP, Action: protocol.ActionBan,
		State: protocol.StateRejectedWhitelist, Reason: reason, TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("local rejected report res=%+v err=%v, want no effect", res, err)
	}
	if d, err := st.GetDecision(ctx, local.ID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("local decision after rejected report = %+v err=%v, want removed", d, err)
	}

	// A global active decision cannot be removed by a removed/expired report.
	globalActive := create(ManualBanInput{
		IP: "203.0.113.82", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "global active",
	})
	res, err = svc.ReportDecision(ctx, "srv-rej", protocol.DecisionReport{
		DecisionID: globalActive.ID, IP: globalActive.IP, Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "agent removed", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("global removed report res=%+v err=%v", res, err)
	}
	if d, err := st.GetDecision(ctx, globalActive.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("globalActive status = %+v err=%v, want active", d, err)
	}
	foundGlobalReject := false
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionRejected, globalActive.ID) {
		if strings.Contains(entry.Detail, "rejected=global_active_decision_requires_center_unban") {
			foundGlobalReject = true
		}
	}
	if !foundGlobalReject {
		t.Fatalf("missing global active rejection audit for %s", globalActive.ID)
	}

	// Manual bans store the canonical IP; reports using another accepted
	// representation of the same address still match.
	canonical := create(ManualBanInput{
		IP: "2001:0DB8:0000:0000:0000:0000:0000:0007", Scope: protocol.ScopeLocal,
		ServerID: "srv-canon", DurationSeconds: 600, Reason: "canonical",
	})
	if canonical.IP != "2001:db8::7" {
		t.Fatalf("stored decision IP = %q, want canonical", canonical.IP)
	}
	res, err = svc.ReportDecision(ctx, "srv-canon", protocol.DecisionReport{
		DecisionID: canonical.ID, IP: "2001:0db8:0:0:0:0:0:7", Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "removed by agent", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("non-canonical report res=%+v err=%v", res, err)
	}
	if d, err := st.GetDecision(ctx, canonical.ID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("decision after non-canonical report = %+v err=%v, want removed", d, err)
	}
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionRejected, canonical.ID) {
		if strings.Contains(entry.Detail, "rejected=ip_mismatch") {
			t.Fatalf("canonical-equivalent report rejected as ip_mismatch: %+v", entry)
		}
	}

	canonical4 := create(ManualBanInput{
		IP: "::ffff:203.0.113.90", Scope: protocol.ScopeLocal, ServerID: "srv-canon",
		DurationSeconds: 600, Reason: "canonical v4",
	})
	if canonical4.IP != "203.0.113.90" {
		t.Fatalf("stored v4 decision IP = %q", canonical4.IP)
	}
	res, err = svc.ReportDecision(ctx, "srv-canon", protocol.DecisionReport{
		DecisionID: canonical4.ID, IP: "::ffff:203.0.113.90", Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "removed by agent v4", TS: now,
	})
	if err != nil || res.Effect != nil {
		t.Fatalf("mapped v4 report res=%+v err=%v", res, err)
	}
	if d, err := st.GetDecision(ctx, canonical4.ID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("v4 decision after mapped report = %+v err=%v, want removed", d, err)
	}
	for _, entry := range auditEntriesFor(t, st, audit.AuditActionDecisionRejected, canonical4.ID) {
		if strings.Contains(entry.Detail, "rejected=ip_mismatch") {
			t.Fatalf("mapped v4 report rejected as ip_mismatch: %+v", entry)
		}
	}
}

func TestSyncCoordinatorSerializesExclusiveAccess(t *testing.T) {
	var coord *SyncCoordinator
	called := false
	if err := coord.WithLock(func() error {
		called = true
		return nil
	}); err != nil || !called {
		t.Fatalf("nil coordinator WithLock called=%v err=%v", called, err)
	}

	coord = NewSyncCoordinator()
	started := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = coord.WithLock(func() error {
			close(started)
			<-release
			return nil
		})
	}()
	<-started

	acquired := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		coord.Lock()
		coord.Unlock()
		close(acquired)
	}()

	select {
	case <-acquired:
		t.Fatal("second exclusive entry acquired the lock before the first released it")
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	select {
	case <-acquired:
	default:
		t.Fatal("second exclusive entry did not acquire the lock after release")
	}
}

func TestDecisionServiceEventTerminal(t *testing.T) {
	e := newIngestTestEnv(t)
	sid := "srv-term"
	otherSID := "srv-other"

	localEv := ruleMatchEvent("ev-term-local", sid, "dec-term-local", "203.0.113.10", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, localEv); err != nil || res.Effect != nil {
		t.Fatalf("seed local decision res=%+v err=%v", res, err)
	}
	globalEv := ruleMatchEvent("ev-term-global", sid, "dec-term-global", "203.0.113.11", protocol.ScopeGlobal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, globalEv); err != nil || res.Effect == nil {
		t.Fatalf("seed global decision res=%+v err=%v", res, err)
	}
	hasRejected := func(decisionID, reason string) bool {
		t.Helper()
		for _, entry := range e.audits(audit.AuditActionDecisionRejected) {
			if entry.TargetID == decisionID && strings.Contains(entry.Detail, "source=event") &&
				strings.Contains(entry.Detail, "rejected="+reason) {
				return true
			}
		}
		return false
	}

	terminal := func(id, serverID string, mutate func(*protocol.Event)) protocol.Event {
		ev := protocol.Event{
			ID:         id,
			ServerID:   serverID,
			TS:         e.now,
			Kind:       protocol.KindBanRemoved,
			IP:         localEv.IP,
			Scope:      protocol.ScopeLocal,
			Action:     protocol.ActionUnban,
			Reason:     "agent removed",
			DecisionID: localEv.DecisionID,
		}
		if mutate != nil {
			mutate(&ev)
		}
		return ev
	}

	// Active global decisions cannot be removed by an agent event.
	globalRemove := terminal("ev-term-global-remove", sid, func(ev *protocol.Event) {
		ev.DecisionID = globalEv.DecisionID
		ev.IP = globalEv.IP
		ev.Scope = protocol.ScopeGlobal
	})
	if res, err := e.svc.IngestEvent(e.ctx, sid, globalRemove); err != nil || res.Effect != nil {
		t.Fatalf("global remove res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, globalEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("global decision after rejected remove = %+v err=%v", d, err)
	}
	if !hasRejected(globalEv.DecisionID, "global_active_decision_requires_center_unban") {
		t.Fatal("missing global active rejection audit")
	}

	// Visibility, IP, action, and scope preconditions leave the decision active.
	mismatches := []struct {
		name   string
		server string
		mutate func(*protocol.Event)
		reason string
	}{
		{"not_visible_to_server", otherSID, nil, "not_visible_to_server"},
		{"ip_mismatch", sid, func(ev *protocol.Event) { ev.IP = "203.0.113.200" }, "ip_mismatch"},
		{"action_mismatch", sid, func(ev *protocol.Event) { ev.Action = protocol.ActionBan }, "action_mismatch"},
		{"scope_mismatch", sid, func(ev *protocol.Event) { ev.Scope = protocol.ScopeGlobal }, "scope_mismatch"},
	}
	for _, tc := range mismatches {
		ev := terminal("ev-term-bad-"+tc.name, tc.server, tc.mutate)
		if res, err := e.svc.IngestEvent(e.ctx, tc.server, ev); err != nil || res.Effect != nil {
			t.Fatalf("%s res=%+v err=%v", tc.name, res, err)
		}
		if d, err := e.st.GetDecision(e.ctx, localEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
			t.Fatalf("decision after %s = %+v err=%v", tc.name, d, err)
		}
		if !hasRejected(localEv.DecisionID, tc.reason) {
			t.Fatalf("missing rejection audit for %s", tc.name)
		}
	}

	// A valid local ban_removed transition records decision.removed.
	remove := terminal("ev-term-local-remove", sid, nil)
	if res, err := e.svc.IngestEvent(e.ctx, sid, remove); err != nil || res.Effect != nil {
		t.Fatalf("local remove res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, localEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("local decision after remove = %+v err=%v", d, err)
	}
	foundRemoved := false
	for _, entry := range e.audits(audit.AuditActionDecisionRemoved) {
		if entry.TargetID == localEv.DecisionID && entry.Detail == "event_id=ev-term-local-remove kind="+protocol.KindBanRemoved+" reason=agent removed" {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatal("missing decision.removed audit")
	}

	// Expiry is rejected before expires_at and accepted once the clock reaches it.
	expiringEv := ruleMatchEvent("ev-term-expiring", sid, "dec-term-expiring", "203.0.113.12", protocol.ScopeLocal, e.now)
	expiringEv.BanSeconds = 60
	expiringEv.ExpiresAt = e.now + 60_000
	if res, err := e.svc.IngestEvent(e.ctx, sid, expiringEv); err != nil || res.Effect != nil {
		t.Fatalf("seed expiring decision res=%+v err=%v", res, err)
	}
	expired := terminal("ev-term-expired", sid, func(ev *protocol.Event) {
		ev.Kind = protocol.KindBanExpired
		ev.DecisionID = expiringEv.DecisionID
		ev.IP = expiringEv.IP
		ev.Reason = "expired"
	})
	if res, err := e.svc.IngestEvent(e.ctx, sid, expired); err != nil || res.Effect != nil {
		t.Fatalf("early expiry res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, expiringEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("decision after early expiry = %+v err=%v", d, err)
	}
	if !hasRejected(expiringEv.DecisionID, "not_yet_expired") {
		t.Fatal("missing not_yet_expired rejection audit")
	}
	e.now = expiringEv.ExpiresAt
	expired.ID = "ev-term-expired-ok"
	if res, err := e.svc.IngestEvent(e.ctx, sid, expired); err != nil || res.Effect != nil {
		t.Fatalf("valid expiry res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, expiringEv.DecisionID); err != nil || d.Status != protocol.StatusExpired {
		t.Fatalf("decision after expiry = %+v err=%v", d, err)
	}
	foundExpired := false
	for _, entry := range e.audits(audit.AuditActionDecisionExpired) {
		if entry.TargetID == expiringEv.DecisionID && entry.Detail == "event_id=ev-term-expired-ok kind="+protocol.KindBanExpired+" reason=expired" {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatal("missing decision.expired audit")
	}
}

func TestDecisionServiceRejectedWhitelist(t *testing.T) {
	e := newIngestTestEnv(t)
	sid := "srv-reject"
	reason := "whitelist:local_whitelist"

	globalEv := ruleMatchEvent("ev-reject-global-ban", sid, "dec-reject-global", "203.0.113.20", protocol.ScopeGlobal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, globalEv); err != nil || res.Effect == nil {
		t.Fatalf("seed global decision res=%+v err=%v", res, err)
	}
	rejectGlobal := protocol.Event{
		ID:         "ev-reject-global",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         globalEv.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     reason,
		DecisionID: globalEv.DecisionID,
	}
	res, err := e.svc.IngestEvent(e.ctx, sid, rejectGlobal)
	if err != nil {
		t.Fatalf("IngestEvent rejected whitelist: %v", err)
	}
	if res.Effect == nil || res.Effect.Kind != EffectBroadcastUnbanExceptReporter ||
		res.Effect.Decision.ID != globalEv.DecisionID || res.Effect.Decision.Status != protocol.StatusRemoved ||
		res.Effect.Decision.Scope != protocol.ScopeGlobal || res.Effect.Reason != reason ||
		res.Effect.ReporterServerID != sid {
		t.Fatalf("rejected global effect = %+v", res.Effect)
	}
	if d, err := e.st.GetDecision(e.ctx, globalEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("global decision after rejection = %+v err=%v", d, err)
	}
	foundRemoved := false
	for _, entry := range e.audits(audit.AuditActionDecisionRemoved) {
		if entry.TargetID == globalEv.DecisionID &&
			entry.Detail == "event_id=ev-reject-global kind="+protocol.KindBanRejectedWhitelist+" reason="+reason {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatal("missing decision.removed audit for rejected global decision")
	}
	removedBeforeReplay := len(e.audits(audit.AuditActionDecisionRemoved))
	replay, err := e.svc.IngestEvent(e.ctx, sid, rejectGlobal)
	if err != nil || replay.Effect != nil {
		t.Fatalf("replay rejected whitelist res=%+v err=%v", replay, err)
	}
	if got := len(e.audits(audit.AuditActionDecisionRemoved)); got != removedBeforeReplay {
		t.Fatalf("decision.removed audits after replay = %d, want %d", got, removedBeforeReplay)
	}

	// A rejected local decision transitions without a broadcast effect.
	localEv := ruleMatchEvent("ev-reject-local-ban", sid, "dec-reject-local", "203.0.113.21", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, localEv); err != nil || res.Effect != nil {
		t.Fatalf("seed local decision res=%+v err=%v", res, err)
	}
	rejectLocal := protocol.Event{
		ID:         "ev-reject-local",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         localEv.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     reason,
		DecisionID: localEv.DecisionID,
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, rejectLocal); err != nil || res.Effect != nil {
		t.Fatalf("rejected local res=%+v err=%v", res, err)
	}
	if d, err := e.st.GetDecision(e.ctx, localEv.DecisionID); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("local decision after rejection = %+v err=%v", d, err)
	}

	// Mismatched rejected events are ignored, audited as decision.rejected, and
	// leave the decision active.
	activeEv := ruleMatchEvent("ev-reject-active", sid, "dec-reject-active", "203.0.113.22", protocol.ScopeLocal, e.now)
	if res, err := e.svc.IngestEvent(e.ctx, sid, activeEv); err != nil || res.Effect != nil {
		t.Fatalf("seed active decision res=%+v err=%v", res, err)
	}
	mismatches := []struct {
		name   string
		server string
		mutate func(*protocol.Event)
		reason string
	}{
		{"not_visible_to_server", "srv-other", func(ev *protocol.Event) {}, "not_visible_to_server"},
		{"ip_mismatch", sid, func(ev *protocol.Event) { ev.IP = "203.0.113.200" }, "ip_mismatch"},
		{"action_mismatch", sid, func(ev *protocol.Event) { ev.Action = protocol.ActionUnban }, "action_mismatch"},
		{"scope_mismatch", sid, func(ev *protocol.Event) { ev.Scope = protocol.ScopeGlobal }, "scope_mismatch"},
	}
	for _, tc := range mismatches {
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
		if res, err := e.svc.IngestEvent(e.ctx, tc.server, bad); err != nil || res.Effect != nil {
			t.Fatalf("%s res=%+v err=%v", tc.name, res, err)
		}
		if d, err := e.st.GetDecision(e.ctx, activeEv.DecisionID); err != nil || d.Status != protocol.StatusActive {
			t.Fatalf("decision after %s = %+v err=%v", tc.name, d, err)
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

	// Rejected event for a missing decision is stored without a broadcast or audit.
	missing := protocol.Event{
		ID:         "ev-reject-missing",
		ServerID:   sid,
		TS:         e.now,
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         "203.0.113.23",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     reason,
		DecisionID: "dec-missing",
	}
	if res, err := e.svc.IngestEvent(e.ctx, sid, missing); err != nil || res.Effect != nil {
		t.Fatalf("missing rejected event res=%+v err=%v", res, err)
	}
	if _, err := e.st.GetEvent(e.ctx, missing.ID); err != nil {
		t.Fatalf("missing rejected event not stored: %v", err)
	}
}

func TestDecisionServiceExpireDecisions(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	svc := NewDecisionService(st, func() int64 { return decisionTestNow }, &recordingLogger{})

	mk := func(id, status string, expires int64) protocol.Decision {
		return protocol.Decision{
			ID: id, Scope: protocol.ScopeGlobal, IP: "203.0.113.90",
			Action: protocol.ActionBan, Reason: "expire test", DurationSeconds: 60,
			ExpiresAt: expires, Status: status, Source: protocol.SourceCenter,
			CreatedBy: "admin", CreatedAt: decisionTestNow - 120_000,
		}
	}
	seed := []protocol.Decision{
		mk("dec-exp-boundary", protocol.StatusActive, decisionTestNow),
		mk("dec-exp-past", protocol.StatusActive, decisionTestNow-1000),
		mk("dec-exp-future", protocol.StatusActive, decisionTestNow+60_000),
		mk("dec-exp-removed", protocol.StatusRemoved, decisionTestNow-1000),
		mk("dec-exp-already", protocol.StatusExpired, decisionTestNow-1000),
	}
	for _, d := range seed {
		if _, created, err := st.CreateDecision(ctx, d); err != nil || !created {
			t.Fatalf("CreateDecision(%s): created=%v err=%v", d.ID, created, err)
		}
	}

	if _, err := svc.ExpireDecisions(ctx, 0); !errors.Is(err, ErrValidation) {
		t.Fatalf("ExpireDecisions(now=0) error = %v, want ErrValidation", err)
	}
	if _, err := svc.ExpireDecisions(ctx, -1); !errors.Is(err, ErrValidation) {
		t.Fatalf("ExpireDecisions(now=-1) error = %v, want ErrValidation", err)
	}

	count, err := svc.ExpireDecisions(ctx, decisionTestNow)
	if err != nil {
		t.Fatalf("ExpireDecisions: %v", err)
	}
	if count != 2 {
		t.Fatalf("ExpireDecisions count = %d, want 2", count)
	}
	for _, id := range []string{"dec-exp-boundary", "dec-exp-past"} {
		d, err := st.GetDecision(ctx, id)
		if err != nil || d.Status != protocol.StatusExpired {
			t.Fatalf("decision %s after expiry = %+v, %v; want expired", id, d, err)
		}
	}
	if d, err := st.GetDecision(ctx, "dec-exp-future"); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("future decision after expiry = %+v, %v; want active", d, err)
	}
	if d, err := st.GetDecision(ctx, "dec-exp-removed"); err != nil || d.Status != protocol.StatusRemoved {
		t.Fatalf("removed decision after expiry = %+v, %v; want removed", d, err)
	}
	if d, err := st.GetDecision(ctx, "dec-exp-already"); err != nil || d.Status != protocol.StatusExpired {
		t.Fatalf("already expired decision = %+v, %v; want expired", d, err)
	}

	audits := auditEntriesFor(t, st, audit.AuditActionDecisionExpired, "")
	if len(audits) != 2 {
		t.Fatalf("decision.expired audits = %+v, want 2", audits)
	}
	byTarget := map[string]store.AuditEntry{}
	for _, entry := range audits {
		if entry.Actor != "center" || entry.TargetType != audit.AuditTargetDecision {
			t.Fatalf("decision.expired audit = %+v", entry)
		}
		byTarget[entry.TargetID] = entry
	}
	for id, expires := range map[string]int64{
		"dec-exp-boundary": decisionTestNow,
		"dec-exp-past":     decisionTestNow - 1000,
	} {
		entry, ok := byTarget[id]
		if !ok {
			t.Fatalf("missing decision.expired audit for %s", id)
		}
		wantDetail := "ip=203.0.113.90 scope=global expires_at=" + strconv.FormatInt(expires, 10)
		if entry.Detail != wantDetail {
			t.Fatalf("audit detail for %s = %q, want %q", id, entry.Detail, wantDetail)
		}
	}

	count, err = svc.ExpireDecisions(ctx, decisionTestNow)
	if err != nil || count != 0 {
		t.Fatalf("second ExpireDecisions = %d, %v; want 0, nil", count, err)
	}
	if got := auditEntriesFor(t, st, audit.AuditActionDecisionExpired, ""); len(got) != 2 {
		t.Fatalf("decision.expired audits after second call = %d, want 2", len(got))
	}

	// The status updates and their audit entries share one transaction: an audit
	// failure rolls back every transition in the pass.
	rollback := mk("dec-exp-rollback", protocol.StatusActive, decisionTestNow+1000)
	if _, created, err := st.CreateDecision(ctx, rollback); err != nil || !created {
		t.Fatalf("CreateDecision rollback: created=%v err=%v", created, err)
	}
	restoreAudit := hideAuditLog(t, dbPath)
	count, err = svc.ExpireDecisions(ctx, decisionTestNow+1000)
	restoreAudit()
	if err == nil {
		t.Fatal("ExpireDecisions succeeded while audit table was unavailable")
	}
	if count != 0 {
		t.Fatalf("failed ExpireDecisions count = %d, want 0", count)
	}
	if d, err := st.GetDecision(ctx, rollback.ID); err != nil || d.Status != protocol.StatusActive {
		t.Fatalf("decision after failed expiry = %+v, %v; want active", d, err)
	}
}
