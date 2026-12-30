package store

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

func rdValidRule(id string) protocol.Rule {
	return protocol.Rule{
		ID:      id,
		Name:    "ssh brute force",
		Enabled: true,
		Version: 0,
		Parser:  protocol.ParserSSHD,
		Conditions: []protocol.Condition{
			{Field: "event", Operator: protocol.OperatorEq, Value: "failed_password"},
			{Field: "user", Operator: protocol.OperatorIn, Value: "root,admin"},
		},
		Threshold:        3,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 10,
	}
}

func rdDecision(id, scope, serverID, ip, action, status, source string, created, expires int64, duration int) protocol.Decision {
	return protocol.Decision{
		ID:              id,
		Scope:           scope,
		ServerID:        serverID,
		IP:              ip,
		Action:          action,
		Reason:          "test reason " + id,
		DurationSeconds: duration,
		ExpiresAt:       expires,
		Status:          status,
		Source:          source,
		CreatedBy:       "admin",
		CreatedAt:       created,
	}
}

func rdIDs(decisions []protocol.Decision) []string {
	ids := make([]string, len(decisions))
	for i, d := range decisions {
		ids[i] = d.ID
	}
	return ids
}

func TestRuleStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	invalidCases := []struct {
		name string
		mut  func(*protocol.Rule)
	}{
		{"empty id", func(r *protocol.Rule) { r.ID = "" }},
		{"empty name", func(r *protocol.Rule) { r.Name = " " }},
		{"negative version", func(r *protocol.Rule) { r.Version = -1 }},
		{"bad parser", func(r *protocol.Rule) { r.Parser = "haproxy" }},
		{"no conditions", func(r *protocol.Rule) { r.Conditions = nil }},
		{"condition empty field", func(r *protocol.Rule) {
			r.Conditions = []protocol.Condition{{Field: "", Operator: protocol.OperatorEq, Value: "x"}}
		}},
		{"condition bad operator", func(r *protocol.Rule) {
			r.Conditions = []protocol.Condition{{Field: "ip", Operator: "regex", Value: "x"}}
		}},
		{"condition empty value", func(r *protocol.Rule) {
			r.Conditions = []protocol.Condition{{Field: "ip", Operator: protocol.OperatorEq, Value: ""}}
		}},
		{"condition in empty item", func(r *protocol.Rule) {
			r.Conditions = []protocol.Condition{{Field: "user", Operator: protocol.OperatorIn, Value: "root,,admin"}}
		}},
		{"zero threshold", func(r *protocol.Rule) { r.Threshold = 0 }},
		{"negative threshold", func(r *protocol.Rule) { r.Threshold = -2 }},
		{"zero window", func(r *protocol.Rule) { r.WindowSeconds = 0 }},
		{"zero ban", func(r *protocol.Rule) { r.BanSeconds = 0 }},
		{"bad scope", func(r *protocol.Rule) { r.Scope = "cluster" }},
		{"zero max bans", func(r *protocol.Rule) { r.MaxBansPerMinute = 0 }},
	}
	for i, tc := range invalidCases {
		rule := rdValidRule(fmt.Sprintf("invalid-%d", i))
		tc.mut(&rule)
		if _, err := st.CreateRule(ctx, rule, "admin"); err == nil {
			t.Errorf("CreateRule invalid case %q: expected error", tc.name)
		}
	}
	if _, err := st.CreateRule(ctx, rdValidRule("missing-creator"), " "); err == nil {
		t.Error("CreateRule missing created_by: expected error")
	}
	rules, err := st.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules after invalid creates: %v", err)
	}
	if len(rules) != 0 || rules == nil {
		t.Fatalf("ListRules after invalid creates = %#v, want empty non-nil", rules)
	}
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings.PolicyRevision != 0 {
		t.Fatalf("policy_revision after invalid creates = %d, want 0", settings.PolicyRevision)
	}

	// Create normalizes the version to 1 and stores every field.
	input := rdValidRule("rule-1")
	input.Version = 7
	created, err := st.CreateRule(ctx, input, "admin")
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	wantCreated := input
	wantCreated.Version = 1
	if !reflect.DeepEqual(created, wantCreated) {
		t.Fatalf("CreateRule = %+v, want %+v", created, wantCreated)
	}
	got, err := st.GetRule(ctx, "rule-1")
	if err != nil {
		t.Fatalf("GetRule: %v", err)
	}
	if !reflect.DeepEqual(got, wantCreated) {
		t.Fatalf("GetRule = %+v, want %+v", got, wantCreated)
	}

	// Duplicate create is rejected with ErrRuleExists and leaves everything intact.
	dup := rdValidRule("rule-1")
	dup.Name = "should not overwrite"
	if _, err := st.CreateRule(ctx, dup, "admin"); !errors.Is(err, ErrRuleExists) {
		t.Fatalf("duplicate CreateRule error = %v, want ErrRuleExists", err)
	}
	got, err = st.GetRule(ctx, "rule-1")
	if err != nil || !reflect.DeepEqual(got, wantCreated) {
		t.Fatalf("rule changed after duplicate create: %+v, %v", got, err)
	}

	// Missing rules.
	if _, err := st.GetRule(ctx, "missing"); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("GetRule missing error = %v, want ErrRuleNotFound", err)
	}
	if _, err := st.UpdateRule(ctx, rdValidRule("missing"), "admin"); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("UpdateRule missing error = %v, want ErrRuleNotFound", err)
	}
	if _, err := st.SetRuleEnabled(ctx, "missing", false, "admin"); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("SetRuleEnabled missing error = %v, want ErrRuleNotFound", err)
	}
	if _, err := st.GetRule(ctx, " "); err == nil {
		t.Fatal("GetRule empty id: expected error")
	}

	// Invalid update is rejected and does not change the stored rule or revision.
	badUpdate := wantCreated
	badUpdate.Threshold = 0
	if _, err := st.UpdateRule(ctx, badUpdate, "admin"); err == nil {
		t.Fatal("UpdateRule invalid threshold: expected error")
	}
	badUpdate = wantCreated
	badUpdate.Parser = "haproxy"
	if _, err := st.UpdateRule(ctx, badUpdate, "admin"); err == nil {
		t.Fatal("UpdateRule invalid parser: expected error")
	}
	got, err = st.GetRule(ctx, "rule-1")
	if err != nil || !reflect.DeepEqual(got, wantCreated) {
		t.Fatalf("rule changed after invalid update: %+v, %v", got, err)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after invalid update: %v", err)
	}
	if settings.PolicyRevision != 1 {
		t.Fatalf("policy_revision after invalid update = %d, want 1", settings.PolicyRevision)
	}

	// Valid update increments the version even if caller supplies another value.
	updatedInput := wantCreated
	updatedInput.Version = 99
	updatedInput.Name = "nginx bad requests"
	updatedInput.Enabled = false
	updatedInput.Parser = protocol.ParserNginx
	updatedInput.Conditions = []protocol.Condition{
		{Field: "status", Operator: protocol.OperatorGte, Value: "400"},
	}
	updatedInput.Threshold = 5
	updatedInput.WindowSeconds = 120
	updatedInput.BanSeconds = 900
	updatedInput.Scope = protocol.ScopeGlobal
	updatedInput.MaxBansPerMinute = 20
	updated, err := st.UpdateRule(ctx, updatedInput, "ops")
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}
	wantUpdated := updatedInput
	wantUpdated.Version = 2
	if !reflect.DeepEqual(updated, wantUpdated) {
		t.Fatalf("UpdateRule = %+v, want %+v", updated, wantUpdated)
	}
	got, err = st.GetRule(ctx, "rule-1")
	if err != nil || !reflect.DeepEqual(got, wantUpdated) {
		t.Fatalf("GetRule after update = %+v, %v; want %+v", got, err, wantUpdated)
	}

	// Setting the current enabled state is a no-op; toggling increments the version.
	same, err := st.SetRuleEnabled(ctx, "rule-1", false, "ops")
	if err != nil {
		t.Fatalf("SetRuleEnabled no-op: %v", err)
	}
	if !reflect.DeepEqual(same, wantUpdated) {
		t.Fatalf("SetRuleEnabled no-op = %+v, want %+v", same, wantUpdated)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 2 {
		t.Fatalf("policy_revision after no-op toggle = %d, %v; want 2", settings.PolicyRevision, err)
	}
	enabledRule, err := st.SetRuleEnabled(ctx, "rule-1", true, "ops")
	if err != nil {
		t.Fatalf("SetRuleEnabled true: %v", err)
	}
	if !enabledRule.Enabled || enabledRule.Version != 3 {
		t.Fatalf("SetRuleEnabled true = %+v, want enabled version 3", enabledRule)
	}
	disabledRule, err := st.SetRuleEnabled(ctx, "rule-1", false, "ops")
	if err != nil {
		t.Fatalf("SetRuleEnabled false: %v", err)
	}
	if disabledRule.Enabled || disabledRule.Version != 4 {
		t.Fatalf("SetRuleEnabled false = %+v, want disabled version 4", disabledRule)
	}
	if _, err := st.SetRuleEnabled(ctx, "rule-1", true, " "); err == nil {
		t.Fatal("SetRuleEnabled missing created_by: expected error")
	}

	// Second rule plus list.
	second, err := st.CreateRule(ctx, rdValidRule("rule-2"), "admin")
	if err != nil {
		t.Fatalf("CreateRule second: %v", err)
	}
	if second.Version != 1 {
		t.Fatalf("second rule version = %d, want 1", second.Version)
	}
	all, err := st.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("ListRules len = %d, want 2", len(all))
	}
	byID := map[string]protocol.Rule{}
	for _, r := range all {
		byID[r.ID] = r
	}
	if !reflect.DeepEqual(byID["rule-1"], disabledRule) || !reflect.DeepEqual(byID["rule-2"], second) {
		t.Fatalf("ListRules content mismatch: %+v", byID)
	}
}

func TestRuleVersions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	created, err := st.CreateRule(ctx, rdValidRule("ver-rule"), "alice")
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}

	v2 := created
	v2.Name = "second"
	v2.Threshold = 7
	v2.Enabled = false
	updated, err := st.UpdateRule(ctx, v2, "bob")
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}
	if updated.Version != 2 {
		t.Fatalf("updated version = %d, want 2", updated.Version)
	}

	v3, err := st.SetRuleEnabled(ctx, "ver-rule", true, "carol")
	if err != nil {
		t.Fatalf("SetRuleEnabled: %v", err)
	}
	if v3.Version != 3 {
		t.Fatalf("enabled version = %d, want 3", v3.Version)
	}

	versions, err := st.ListRuleVersions(ctx, "ver-rule")
	if err != nil {
		t.Fatalf("ListRuleVersions: %v", err)
	}
	if len(versions) != 3 {
		t.Fatalf("ListRuleVersions len = %d, want 3", len(versions))
	}
	// Newest version first.
	if versions[0].Version != 3 || versions[1].Version != 2 || versions[2].Version != 1 {
		t.Fatalf("version order = %d,%d,%d; want 3,2,1",
			versions[0].Version, versions[1].Version, versions[2].Version)
	}
	if versions[0].CreatedBy != "carol" || versions[1].CreatedBy != "bob" || versions[2].CreatedBy != "alice" {
		t.Fatalf("version creators = %q,%q,%q",
			versions[0].CreatedBy, versions[1].CreatedBy, versions[2].CreatedBy)
	}
	for i, v := range versions {
		if v.RuleID != "ver-rule" {
			t.Errorf("version %d RuleID = %q, want ver-rule", i, v.RuleID)
		}
		if v.Rule.Version != v.Version {
			t.Errorf("version %d snapshot Rule.Version = %d", i, v.Rule.Version)
		}
		if v.CreatedAt <= 0 {
			t.Errorf("version %d CreatedAt = %d, want positive", i, v.CreatedAt)
		}
	}
	if !versions[0].Rule.Enabled || versions[0].Rule.Name != "second" || versions[0].Rule.Threshold != 7 {
		t.Errorf("v3 snapshot = %+v", versions[0].Rule)
	}
	if versions[1].Rule.Enabled || versions[1].Rule.Name != "second" || versions[1].Rule.Threshold != 7 {
		t.Errorf("v2 snapshot = %+v", versions[1].Rule)
	}
	// The earliest snapshot remains untouched by later updates.
	if !reflect.DeepEqual(versions[2].Rule, created) {
		t.Errorf("v1 snapshot changed: %+v, want %+v", versions[2].Rule, created)
	}

	var storedCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rule_versions WHERE rule_id = ?`, "ver-rule").Scan(&storedCount); err != nil {
		t.Fatalf("count rule_versions: %v", err)
	}
	if storedCount != 3 {
		t.Fatalf("rule_versions rows = %d, want 3", storedCount)
	}

	if _, err := st.ListRuleVersions(ctx, "missing"); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("ListRuleVersions missing error = %v, want ErrRuleNotFound", err)
	}
	if _, err := st.ListRuleVersions(ctx, " "); err == nil {
		t.Fatal("ListRuleVersions empty id: expected error")
	}
}

func TestPolicyRevision(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := int64(1_800_000_000_000)

	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings.PolicyRevision != 0 {
		t.Fatalf("initial policy_revision = %d, want 0", settings.PolicyRevision)
	}

	snap, err := st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot initial: %v", err)
	}
	if snap.Revision != 0 || snap.GeneratedAt != now {
		t.Fatalf("initial snapshot revision/generated_at = %d/%d, want 0/%d", snap.Revision, snap.GeneratedAt, now)
	}
	if snap.Rules == nil || len(snap.Rules) != 0 {
		t.Fatalf("initial snapshot rules = %#v, want empty non-nil", snap.Rules)
	}
	if snap.GlobalWhitelist == nil || len(snap.GlobalWhitelist) != 0 {
		t.Fatalf("initial snapshot whitelist = %#v, want empty non-nil", snap.GlobalWhitelist)
	}
	if snap.ActiveCenterDecisionIDs == nil || len(snap.ActiveCenterDecisionIDs) != 0 {
		t.Fatalf("initial snapshot active ids = %#v, want empty non-nil", snap.ActiveCenterDecisionIDs)
	}
	if _, err := st.PolicySnapshot(ctx, "srv-1", 0); err == nil {
		t.Fatal("PolicySnapshot zero now: expected error")
	}
	if _, err := st.PolicySnapshot(ctx, "srv-1", -1); err == nil {
		t.Fatal("PolicySnapshot negative now: expected error")
	}

	// Updating settings does not bump policy_revision itself.
	settings.GlobalWhitelist = []string{"10.0.0.0/8", "203.0.113.7"}
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	snap, err = st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot after settings: %v", err)
	}
	if snap.Revision != 0 {
		t.Fatalf("revision after PutSettings = %d, want 0", snap.Revision)
	}
	if !reflect.DeepEqual(snap.GlobalWhitelist, []string{"10.0.0.0/8", "203.0.113.7"}) {
		t.Fatalf("snapshot whitelist = %v", snap.GlobalWhitelist)
	}

	assertRevision := func(want int64) {
		t.Helper()
		s, err := st.GetSettings(ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		if s.PolicyRevision != want {
			t.Fatalf("policy_revision = %d, want %d", s.PolicyRevision, want)
		}
		ps, err := st.PolicySnapshot(ctx, "srv-1", now)
		if err != nil {
			t.Fatalf("PolicySnapshot: %v", err)
		}
		if ps.Revision != want {
			t.Fatalf("snapshot revision = %d, want %d", ps.Revision, want)
		}
	}

	rule := rdValidRule("policy-rule")
	created, err := st.CreateRule(ctx, rule, "admin")
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	assertRevision(1)
	snap, err = st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot after create: %v", err)
	}
	if len(snap.Rules) != 1 || !reflect.DeepEqual(snap.Rules[0], created) {
		t.Fatalf("snapshot rules = %+v, want %+v", snap.Rules, created)
	}
	if !reflect.DeepEqual(snap.GlobalWhitelist, []string{"10.0.0.0/8", "203.0.113.7"}) {
		t.Fatalf("snapshot whitelist lost after create: %v", snap.GlobalWhitelist)
	}

	updated, err := st.UpdateRule(ctx, created, "admin")
	if err != nil {
		t.Fatalf("UpdateRule: %v", err)
	}
	if updated.Version != 2 {
		t.Fatalf("updated version = %d, want 2", updated.Version)
	}
	assertRevision(2)

	if _, err := st.SetRuleEnabled(ctx, "policy-rule", false, "admin"); err != nil {
		t.Fatalf("SetRuleEnabled false: %v", err)
	}
	assertRevision(3)
	if _, err := st.SetRuleEnabled(ctx, "policy-rule", false, "admin"); err != nil {
		t.Fatalf("SetRuleEnabled no-op: %v", err)
	}
	assertRevision(3)
	bad := updated
	bad.Threshold = 0
	if _, err := st.UpdateRule(ctx, bad, "admin"); err == nil {
		t.Fatal("invalid UpdateRule: expected error")
	}
	assertRevision(3)
	if _, err := st.CreateRule(ctx, created, "admin"); !errors.Is(err, ErrRuleExists) {
		t.Fatalf("duplicate CreateRule error = %v, want ErrRuleExists", err)
	}
	assertRevision(3)

	rev, err := st.BumpPolicyRevision(ctx)
	if err != nil || rev != 4 {
		t.Fatalf("BumpPolicyRevision = %d, %v; want 4", rev, err)
	}
	assertRevision(4)
	next, err := st.BumpPolicyRevision(ctx)
	if err != nil || next != 5 {
		t.Fatalf("second BumpPolicyRevision = %d, %v; want 5", next, err)
	}
	assertRevision(5)

	// Snapshot generated_at tracks the caller's clock without altering revision.
	later := now + 12345
	snap, err = st.PolicySnapshot(ctx, "srv-1", later)
	if err != nil {
		t.Fatalf("PolicySnapshot later: %v", err)
	}
	if snap.Revision != 5 || snap.GeneratedAt != later {
		t.Fatalf("later snapshot revision/generated_at = %d/%d, want 5/%d", snap.Revision, snap.GeneratedAt, later)
	}

	// Active decisions show up in the snapshot; removed decisions disappear.
	dec := rdDecision("snap-dec", protocol.ScopeGlobal, "", "203.0.113.30", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, now-1000, now+60_000, 61)
	if _, created, err := st.CreateDecision(ctx, dec); err != nil || !created {
		t.Fatalf("CreateDecision: created=%v err=%v", created, err)
	}
	snap, err = st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot with decision: %v", err)
	}
	if !reflect.DeepEqual(snap.ActiveCenterDecisionIDs, []string{"snap-dec"}) {
		t.Fatalf("snapshot active ids = %v, want [snap-dec]", snap.ActiveCenterDecisionIDs)
	}
	if _, err := st.MarkDecisionRemoved(ctx, "snap-dec"); err != nil {
		t.Fatalf("MarkDecisionRemoved: %v", err)
	}
	snap, err = st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot after removal: %v", err)
	}
	if len(snap.ActiveCenterDecisionIDs) != 0 || snap.ActiveCenterDecisionIDs == nil {
		t.Fatalf("snapshot active ids after removal = %#v, want empty non-nil", snap.ActiveCenterDecisionIDs)
	}
	// Decision changes do not alter policy_revision.
	assertRevision(5)

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := st.PolicySnapshot(ctx, "srv-1", now); !errors.Is(err, ErrClosed) {
		t.Fatalf("PolicySnapshot closed error = %v, want ErrClosed", err)
	}
}

func TestDecisionStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := int64(1_800_000_000_000)

	invalidCases := []struct {
		name string
		mut  func(*protocol.Decision)
	}{
		{"empty id", func(d *protocol.Decision) { d.ID = "" }},
		{"bad scope", func(d *protocol.Decision) { d.Scope = "cluster" }},
		{"bad ip", func(d *protocol.Decision) { d.IP = "not-an-ip" }},
		{"zoned ip", func(d *protocol.Decision) { d.IP = "fe80::1%eth0" }},
		{"bad action", func(d *protocol.Decision) { d.Action = protocol.ActionPause }},
		{"empty reason", func(d *protocol.Decision) { d.Reason = " " }},
		{"zero duration", func(d *protocol.Decision) { d.DurationSeconds = 0 }},
		{"negative duration", func(d *protocol.Decision) { d.DurationSeconds = -1 }},
		{"missing expiry", func(d *protocol.Decision) { d.ExpiresAt = 0 }},
		{"expiry not after creation", func(d *protocol.Decision) { d.ExpiresAt = d.CreatedAt }},
		{"bad status", func(d *protocol.Decision) { d.Status = "bogus" }},
		{"bad source", func(d *protocol.Decision) { d.Source = "unknown" }},
		{"empty created_by", func(d *protocol.Decision) { d.CreatedBy = "" }},
		{"missing created_at", func(d *protocol.Decision) { d.CreatedAt = 0 }},
	}
	for i, tc := range invalidCases {
		d := rdDecision(fmt.Sprintf("invalid-%d", i), protocol.ScopeGlobal, "", "203.0.113.5",
			protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, base, base+3_600_000, 3600)
		tc.mut(&d)
		if _, _, err := st.CreateDecision(ctx, d); err == nil {
			t.Errorf("CreateDecision invalid case %q: expected error", tc.name)
		}
	}
	all, err := st.ListDecisions(ctx, DecisionFilter{})
	if err != nil {
		t.Fatalf("ListDecisions after invalid creates: %v", err)
	}
	if len(all) != 0 || all == nil {
		t.Fatalf("ListDecisions after invalid creates = %#v, want empty non-nil", all)
	}

	// Idempotent create by decision id.
	d1 := rdDecision("dec-idem", protocol.ScopeGlobal, "", "203.0.113.10", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base+1000, base+3_601_000, 3600)
	d1.RuleID = "rule-1"
	created, wasCreated, err := st.CreateDecision(ctx, d1)
	if err != nil || !wasCreated {
		t.Fatalf("CreateDecision d1: created=%v err=%v", wasCreated, err)
	}
	if !reflect.DeepEqual(created, d1) {
		t.Fatalf("CreateDecision d1 = %+v, want %+v", created, d1)
	}
	modified := d1
	modified.Reason = "different reason"
	modified.Status = protocol.StatusRemoved
	modified.Source = protocol.SourceAgentRule
	modified.ExpiresAt = base + 9_999_000
	modified.DurationSeconds = 9999
	duplicate, wasCreated, err := st.CreateDecision(ctx, modified)
	if err != nil || wasCreated {
		t.Fatalf("duplicate CreateDecision: created=%v err=%v, want created=false", wasCreated, err)
	}
	if !reflect.DeepEqual(duplicate, d1) {
		t.Fatalf("duplicate CreateDecision returned %+v, want original %+v", duplicate, d1)
	}
	got, err := st.GetDecision(ctx, "dec-idem")
	if err != nil || !reflect.DeepEqual(got, d1) {
		t.Fatalf("GetDecision after duplicate = %+v, %v; want %+v", got, err, d1)
	}
	if _, err := st.GetDecision(ctx, "missing"); !errors.Is(err, ErrDecisionNotFound) {
		t.Fatalf("GetDecision missing error = %v, want ErrDecisionNotFound", err)
	}
	if got := apperr.Code(fmt.Errorf("wrap: %w", ErrDecisionNotFound)); got != protocol.ErrCodeNotFound {
		t.Fatalf("apperr.Code(bare ErrDecisionNotFound) = %q, want %q", got, protocol.ErrCodeNotFound)
	}
	if _, err := st.GetDecision(ctx, " "); err == nil {
		t.Fatal("GetDecision empty id: expected error")
	}

	// A removed decision is never revived by replaying the same id.
	removed := rdDecision("dec-removed", protocol.ScopeGlobal, "", "203.0.113.11", protocol.ActionBan,
		protocol.StatusRemoved, protocol.SourceCenter, base+10, base+6_010, 6)
	if _, ok, err := st.CreateDecision(ctx, removed); err != nil || !ok {
		t.Fatalf("CreateDecision removed: created=%v err=%v", ok, err)
	}
	replay := removed
	replay.Status = protocol.StatusActive
	replay.Reason = "old event replay"
	replayed, wasCreated, err := st.CreateDecision(ctx, replay)
	if err != nil || wasCreated {
		t.Fatalf("replay removed decision: created=%v err=%v, want created=false nil", wasCreated, err)
	}
	if replayed.Status != protocol.StatusRemoved || replayed.Reason != removed.Reason {
		t.Fatalf("replayed removed decision = %+v, want original removed", replayed)
	}
	if _, err := st.UpdateDecisionStatus(ctx, "dec-removed", protocol.StatusActive); !errors.Is(err, ErrDecisionFinalized) {
		t.Fatalf("revive removed decision error = %v, want ErrDecisionFinalized", err)
	}
	if _, err := st.UpdateDecisionStatus(ctx, "dec-removed", protocol.StatusExpired); !errors.Is(err, ErrDecisionFinalized) {
		t.Fatalf("removed->expired error = %v, want ErrDecisionFinalized", err)
	}
	sameRemoved, err := st.UpdateDecisionStatus(ctx, "dec-removed", protocol.StatusRemoved)
	if err != nil || sameRemoved.Status != protocol.StatusRemoved {
		t.Fatalf("removed->removed = %+v, %v; want idempotent success", sameRemoved, err)
	}
	got, err = st.GetDecision(ctx, "dec-removed")
	if err != nil || got.Status != protocol.StatusRemoved {
		t.Fatalf("GetDecision removed = %+v, %v; want still removed", got, err)
	}

	// Expired decisions are final as well.
	expired := rdDecision("dec-expired-final", protocol.ScopeGlobal, "", "203.0.113.12", protocol.ActionBan,
		protocol.StatusExpired, protocol.SourceCenter, base+20, base+6_020, 6)
	if _, ok, err := st.CreateDecision(ctx, expired); err != nil || !ok {
		t.Fatalf("CreateDecision expired: created=%v err=%v", ok, err)
	}
	if _, err := st.UpdateDecisionStatus(ctx, "dec-expired-final", protocol.StatusActive); !errors.Is(err, ErrDecisionFinalized) {
		t.Fatalf("revive expired decision error = %v, want ErrDecisionFinalized", err)
	}
	replayedExpired, wasCreated, err := st.CreateDecision(ctx, rdDecision("dec-expired-final", protocol.ScopeGlobal, "",
		"203.0.113.12", protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, base+20, base+6_020, 6))
	if err != nil || wasCreated || replayedExpired.Status != protocol.StatusExpired {
		t.Fatalf("replay expired decision = %+v, created=%v, err=%v", replayedExpired, wasCreated, err)
	}

	// Active decisions can transition to removed or expired.
	trans := rdDecision("dec-trans", protocol.ScopeLocal, "srv-1", "203.0.113.13", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base+30, base+6_030, 6)
	if _, _, err := st.CreateDecision(ctx, trans); err != nil {
		t.Fatalf("CreateDecision trans: %v", err)
	}
	marked, err := st.MarkDecisionRemoved(ctx, "dec-trans")
	if err != nil || marked.Status != protocol.StatusRemoved {
		t.Fatalf("MarkDecisionRemoved = %+v, %v", marked, err)
	}
	markedAgain, err := st.MarkDecisionRemoved(ctx, "dec-trans")
	if err != nil || markedAgain.Status != protocol.StatusRemoved {
		t.Fatalf("MarkDecisionRemoved idempotent = %+v, %v", markedAgain, err)
	}

	trans2 := rdDecision("dec-trans-2", protocol.ScopeLocal, "srv-1", "203.0.113.14", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base+40, base+6_040, 6)
	if _, _, err := st.CreateDecision(ctx, trans2); err != nil {
		t.Fatalf("CreateDecision trans2: %v", err)
	}
	expiredMarked, err := st.MarkDecisionExpired(ctx, "dec-trans-2")
	if err != nil || expiredMarked.Status != protocol.StatusExpired {
		t.Fatalf("MarkDecisionExpired = %+v, %v", expiredMarked, err)
	}
	if _, err := st.UpdateDecisionStatus(ctx, "missing", protocol.StatusRemoved); !errors.Is(err, ErrDecisionNotFound) {
		t.Fatalf("UpdateDecisionStatus missing error = %v, want ErrDecisionNotFound", err)
	}
	if _, err := st.UpdateDecisionStatus(ctx, "dec-trans", "bogus"); err == nil {
		t.Fatal("UpdateDecisionStatus invalid status: expected error")
	}
	if _, err := st.UpdateDecisionStatus(ctx, " ", protocol.StatusRemoved); err == nil {
		t.Fatal("UpdateDecisionStatus empty id: expected error")
	}

	// ListExpiredDecisionIDs selects only active decisions with expires_at <= now,
	// and UpdateDecisionStatus marks the selected rows expired.
	expBoundary := rdDecision("dec-exp-boundary", protocol.ScopeGlobal, "", "203.0.113.15", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base, base+1000, 1)
	expBefore := rdDecision("dec-exp-before", protocol.ScopeGlobal, "", "203.0.113.16", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base, base+500, 1)
	expFuture := rdDecision("dec-exp-future", protocol.ScopeGlobal, "", "203.0.113.17", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base, base+5000, 5)
	expRemoved := rdDecision("dec-exp-removed", protocol.ScopeGlobal, "", "203.0.113.18", protocol.ActionBan,
		protocol.StatusRemoved, protocol.SourceCenter, base, base+500, 1)
	for _, d := range []protocol.Decision{expBoundary, expBefore, expFuture, expRemoved} {
		if _, _, err := st.CreateDecision(ctx, d); err != nil {
			t.Fatalf("CreateDecision %s: %v", d.ID, err)
		}
	}
	expiredIDs, err := st.ListExpiredDecisionIDs(ctx, base+1000)
	if err != nil {
		t.Fatalf("ListExpiredDecisionIDs: %v", err)
	}
	sort.Strings(expiredIDs)
	if want := []string{"dec-exp-before", "dec-exp-boundary"}; !reflect.DeepEqual(expiredIDs, want) {
		t.Fatalf("ListExpiredDecisionIDs = %v, want %v", expiredIDs, want)
	}
	for _, id := range expiredIDs {
		if _, err := st.UpdateDecisionStatus(ctx, id, protocol.StatusExpired); err != nil {
			t.Fatalf("UpdateDecisionStatus(%s): %v", id, err)
		}
	}
	for _, id := range []string{"dec-exp-boundary", "dec-exp-before"} {
		d, err := st.GetDecision(ctx, id)
		if err != nil || d.Status != protocol.StatusExpired {
			t.Errorf("decision %s after expire = %+v, %v; want expired", id, d, err)
		}
	}
	if d, err := st.GetDecision(ctx, "dec-exp-future"); err != nil || d.Status != protocol.StatusActive {
		t.Errorf("future decision after expire = %+v, %v; want active", d, err)
	}
	if d, err := st.GetDecision(ctx, "dec-exp-removed"); err != nil || d.Status != protocol.StatusRemoved {
		t.Errorf("removed decision after expire = %+v, %v; want removed", d, err)
	}
	remainingIDs, err := st.ListExpiredDecisionIDs(ctx, base+1000)
	if err != nil || len(remainingIDs) != 0 {
		t.Fatalf("second ListExpiredDecisionIDs = %v, %v; want empty", remainingIDs, err)
	}
	if _, err := st.ListExpiredDecisionIDs(ctx, 0); err == nil {
		t.Fatal("ListExpiredDecisionIDs zero now: expected error")
	}

	// Filtering and pagination on a fresh store.
	st2 := newTestStore(t)
	fixtures := []protocol.Decision{
		func() protocol.Decision {
			d := rdDecision("dec-1", protocol.ScopeLocal, "srv-1", "198.51.100.7", protocol.ActionBan,
				protocol.StatusActive, protocol.SourceAgentRule, base+2000, base+602_000, 600)
			d.RuleID = "rule-1"
			return d
		}(),
		func() protocol.Decision {
			d := rdDecision("dec-2", protocol.ScopeLocal, "srv-2", "198.51.100.8", protocol.ActionBan,
				protocol.StatusRemoved, protocol.SourceCenter, base+3000, base+603_000, 600)
			d.RuleID = "rule-2"
			return d
		}(),
		func() protocol.Decision {
			d := rdDecision("dec-3", protocol.ScopeGlobal, "srv-1", "203.0.113.10", protocol.ActionUnban,
				protocol.StatusExpired, protocol.SourceCenter, base+4000, base+604_000, 600)
			d.RuleID = "rule-1"
			return d
		}(),
		func() protocol.Decision {
			d := rdDecision("dec-4", protocol.ScopeLocal, "srv-1", "198.51.100.7", protocol.ActionBan,
				protocol.StatusActive, protocol.SourceCenter, base+5000, base+605_000, 600)
			d.RuleID = "rule-1"
			return d
		}(),
		func() protocol.Decision {
			d := rdDecision("dec-5", protocol.ScopeGlobal, "srv-1", "203.0.113.11", protocol.ActionBan,
				protocol.StatusActive, protocol.SourceCenter, base+5000, base+605_000, 600)
			d.RuleID = "rule-3"
			return d
		}(),
	}
	for _, d := range fixtures {
		if _, created, err := st2.CreateDecision(ctx, d); err != nil || !created {
			t.Fatalf("CreateDecision fixture %s: created=%v err=%v", d.ID, created, err)
		}
	}

	assertList := func(name string, filter DecisionFilter, want []string) []protocol.Decision {
		t.Helper()
		got, err := st2.ListDecisions(ctx, filter)
		if err != nil {
			t.Fatalf("%s ListDecisions: %v", name, err)
		}
		if got == nil {
			t.Fatalf("%s ListDecisions returned nil slice", name)
		}
		if want == nil {
			if len(got) != 0 {
				t.Fatalf("%s ListDecisions = %v, want empty", name, rdIDs(got))
			}
			return got
		}
		if !reflect.DeepEqual(rdIDs(got), want) {
			t.Fatalf("%s ListDecisions ids = %v, want %v", name, rdIDs(got), want)
		}
		return got
	}

	assertList("all", DecisionFilter{}, []string{"dec-5", "dec-4", "dec-3", "dec-2", "dec-1"})
	assertList("server srv-1", DecisionFilter{ServerID: "srv-1"}, []string{"dec-5", "dec-4", "dec-3", "dec-1"})
	assertList("server srv-2", DecisionFilter{ServerID: "srv-2"}, []string{"dec-2"})
	assertList("scope global", DecisionFilter{Scope: protocol.ScopeGlobal}, []string{"dec-5", "dec-3"})
	assertList("status active", DecisionFilter{Status: protocol.StatusActive}, []string{"dec-5", "dec-4", "dec-1"})
	assertList("source agent_rule", DecisionFilter{Source: protocol.SourceAgentRule}, []string{"dec-1"})
	assertList("action unban", DecisionFilter{Action: protocol.ActionUnban}, []string{"dec-3"})
	assertList("rule-1", DecisionFilter{RuleID: "rule-1"}, []string{"dec-4", "dec-3", "dec-1"})
	assertList("ip", DecisionFilter{IP: "198.51.100.7"}, []string{"dec-4", "dec-1"})
	assertList("created range", DecisionFilter{SinceMS: base + 3000, UntilMS: base + 4000}, []string{"dec-3", "dec-2"})
	assertList("combined", DecisionFilter{
		ServerID: "srv-1", Scope: protocol.ScopeLocal, Status: protocol.StatusActive,
		Source: protocol.SourceCenter, Action: protocol.ActionBan, RuleID: "rule-1", IP: "198.51.100.7",
	}, []string{"dec-4"})
	assertList("no match", DecisionFilter{IP: "192.0.2.99"}, nil)
	assertList("no match server", DecisionFilter{ServerID: "srv-unknown"}, nil)

	assertList("page 1", DecisionFilter{Limit: 2, Offset: 0}, []string{"dec-5", "dec-4"})
	assertList("page 2", DecisionFilter{Limit: 2, Offset: 2}, []string{"dec-3", "dec-2"})
	assertList("page 3", DecisionFilter{Limit: 2, Offset: 4}, []string{"dec-1"})
	assertList("past end", DecisionFilter{Limit: 2, Offset: 10}, nil)
	assertList("negative offset", DecisionFilter{Limit: 2, Offset: -5}, []string{"dec-5", "dec-4"})

	total, err := st2.CountDecisions(ctx, DecisionFilter{ServerID: "srv-1", Limit: 1, Offset: 2})
	if err != nil || total != 4 {
		t.Fatalf("CountDecisions srv-1 = %d, %v; want 4", total, err)
	}
	total, err = st2.CountDecisions(ctx, DecisionFilter{})
	if err != nil || total != 5 {
		t.Fatalf("CountDecisions all = %d, %v; want 5", total, err)
	}

	// Default and maximum limits on the same store.
	err = st2.WithTx(ctx, func(tx *Tx) error {
		for i := 0; i < MaxDecisionLimit+5; i++ {
			id := fmt.Sprintf("bulk-%03d", i)
			createdAt := base + 10_000 + int64(i)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO decisions (id, scope, server_id, ip, action, rule_id, reason,
					duration_seconds, expires_at, status, source, created_by, created_at)
				 VALUES (?, 'global', '', '203.0.113.99', 'ban', '', 'bulk', 1, ?, 'active', 'center', 'admin', ?)`,
				id, createdAt+1000, createdAt,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("insert bulk decisions: %v", err)
	}
	defaultPage, err := st2.ListDecisions(ctx, DecisionFilter{})
	if err != nil {
		t.Fatalf("ListDecisions default: %v", err)
	}
	if len(defaultPage) != DefaultDecisionLimit {
		t.Fatalf("default decision page len = %d, want %d", len(defaultPage), DefaultDecisionLimit)
	}
	if defaultPage[0].ID != fmt.Sprintf("bulk-%03d", MaxDecisionLimit+4) {
		t.Fatalf("default page[0] = %q, want newest bulk row", defaultPage[0].ID)
	}
	cappedPage, err := st2.ListDecisions(ctx, DecisionFilter{Limit: 999})
	if err != nil {
		t.Fatalf("ListDecisions capped: %v", err)
	}
	if len(cappedPage) != MaxDecisionLimit {
		t.Fatalf("capped decision page len = %d, want %d", len(cappedPage), MaxDecisionLimit)
	}
	total, err = st2.CountDecisions(ctx, DecisionFilter{})
	if err != nil || total != int64(5+MaxDecisionLimit+5) {
		t.Fatalf("CountDecisions total = %d, %v; want %d", total, err, 5+MaxDecisionLimit+5)
	}
}

func TestActiveDecisions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := int64(1_800_000_000_000)
	start := now - 100_000

	mk := func(id, scope, serverID string, created, expires int64, status string) protocol.Decision {
		return rdDecision(id, scope, serverID, "203.0.113.20", protocol.ActionBan,
			status, protocol.SourceCenter, created, expires, 60)
	}
	fixtures := []protocol.Decision{
		mk("g-future-any", protocol.ScopeGlobal, "", start+0, now+60_000, protocol.StatusActive),
		mk("g-future-srv2", protocol.ScopeGlobal, "srv-2", start+1000, now+120_000, protocol.StatusActive),
		mk("l-srv1-future", protocol.ScopeLocal, "srv-1", start+2000, now+60_000, protocol.StatusActive),
		mk("l-srv2-future", protocol.ScopeLocal, "srv-2", start+3000, now+60_000, protocol.StatusActive),
		mk("l-srv1-boundary", protocol.ScopeLocal, "srv-1", start+4000, now, protocol.StatusActive),
		mk("l-srv1-edge", protocol.ScopeLocal, "srv-1", start+5000, now+1, protocol.StatusActive),
		mk("g-removed", protocol.ScopeGlobal, "", start+6000, now+60_000, protocol.StatusRemoved),
		mk("l-srv1-expired", protocol.ScopeLocal, "srv-1", start+7000, now+60_000, protocol.StatusExpired),
		mk("g-past", protocol.ScopeGlobal, "", start+8000, now-1000, protocol.StatusActive),
		mk("l-empty-future", protocol.ScopeLocal, "", start+9000, now+60_000, protocol.StatusActive),
		mk("l-srv1-future-2", protocol.ScopeLocal, "srv-1", start+10_000, now+90_000, protocol.StatusActive),
	}
	for _, d := range fixtures {
		if d.ExpiresAt <= d.CreatedAt {
			t.Fatalf("bad fixture %s: expires %d <= created %d", d.ID, d.ExpiresAt, d.CreatedAt)
		}
		if _, created, err := st.CreateDecision(ctx, d); err != nil || !created {
			t.Fatalf("CreateDecision %s: created=%v err=%v", d.ID, created, err)
		}
	}

	srv1Want := []string{"g-future-any", "g-future-srv2", "l-srv1-future", "l-srv1-edge", "l-srv1-future-2"}
	srv2Want := []string{"g-future-any", "g-future-srv2", "l-srv2-future"}

	srv1, err := st.ListActiveCenterDecisions(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions srv-1: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(srv1), srv1Want) {
		t.Fatalf("srv-1 active decisions = %v, want %v", rdIDs(srv1), srv1Want)
	}
	for _, d := range srv1 {
		if d.Scope != protocol.ScopeGlobal && d.ServerID != "srv-1" {
			t.Errorf("srv-1 active decision %s has scope %s server %q", d.ID, d.Scope, d.ServerID)
		}
		if d.Status != protocol.StatusActive || d.ExpiresAt <= now {
			t.Errorf("srv-1 active decision %s status=%s expires=%d now=%d", d.ID, d.Status, d.ExpiresAt, now)
		}
	}

	srv2, err := st.ListActiveCenterDecisions(ctx, "srv-2", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions srv-2: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(srv2), srv2Want) {
		t.Fatalf("srv-2 active decisions = %v, want %v", rdIDs(srv2), srv2Want)
	}

	ids, err := st.ActiveCenterDecisionIDs(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("ActiveCenterDecisionIDs srv-1: %v", err)
	}
	if !reflect.DeepEqual(ids, srv1Want) {
		t.Fatalf("ActiveCenterDecisionIDs srv-1 = %v, want %v", ids, srv1Want)
	}

	none, err := st.ListActiveCenterDecisions(ctx, "", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions empty server: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(none), []string{"g-future-any", "g-future-srv2"}) {
		t.Fatalf("empty server active decisions = %v, want globals only", rdIDs(none))
	}

	snap, err := st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot srv-1: %v", err)
	}
	if !reflect.DeepEqual(snap.ActiveCenterDecisionIDs, srv1Want) {
		t.Fatalf("snapshot active ids = %v, want %v", snap.ActiveCenterDecisionIDs, srv1Want)
	}
	snap2, err := st.PolicySnapshot(ctx, "srv-2", now)
	if err != nil {
		t.Fatalf("PolicySnapshot srv-2: %v", err)
	}
	if !reflect.DeepEqual(snap2.ActiveCenterDecisionIDs, srv2Want) {
		t.Fatalf("snapshot srv-2 active ids = %v, want %v", snap2.ActiveCenterDecisionIDs, srv2Want)
	}

	// Non-positive now is rejected.
	if _, err := st.ListActiveCenterDecisions(ctx, "srv-1", 0); err == nil {
		t.Fatal("ListActiveCenterDecisions zero now: expected error")
	}
	if _, err := st.ActiveCenterDecisionIDs(ctx, "srv-1", -1); err == nil {
		t.Fatal("ActiveCenterDecisionIDs negative now: expected error")
	}

	// Removing an active decision removes it from active queries and snapshot,
	// and replaying its id with an active payload does not revive it.
	if _, err := st.MarkDecisionRemoved(ctx, "l-srv1-future"); err != nil {
		t.Fatalf("MarkDecisionRemoved: %v", err)
	}
	srv1WantAfterRemove := []string{"g-future-any", "g-future-srv2", "l-srv1-edge", "l-srv1-future-2"}
	srv1, err = st.ListActiveCenterDecisions(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions after remove: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(srv1), srv1WantAfterRemove) {
		t.Fatalf("active decisions after remove = %v, want %v", rdIDs(srv1), srv1WantAfterRemove)
	}
	replay := mk("l-srv1-future", protocol.ScopeLocal, "srv-1", start+2000, now+60_000, protocol.StatusActive)
	replay.Reason = "old event"
	if got, created, err := st.CreateDecision(ctx, replay); err != nil || created || got.Status != protocol.StatusRemoved {
		t.Fatalf("replayed removed decision = %+v, created=%v, err=%v; want removed unchanged", got, created, err)
	}
	if _, err := st.UpdateDecisionStatus(ctx, "l-srv1-future", protocol.StatusActive); !errors.Is(err, ErrDecisionFinalized) {
		t.Fatalf("revive via status error = %v, want ErrDecisionFinalized", err)
	}
	snap, err = st.PolicySnapshot(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("PolicySnapshot after remove: %v", err)
	}
	if !reflect.DeepEqual(snap.ActiveCenterDecisionIDs, srv1WantAfterRemove) {
		t.Fatalf("snapshot active ids after remove = %v, want %v", snap.ActiveCenterDecisionIDs, srv1WantAfterRemove)
	}

	// The expired-decision primitive lists the active decisions whose
	// expires_at <= now (the boundary row and the past row) without affecting
	// future active rows.
	expiredIDs, err := st.ListExpiredDecisionIDs(ctx, now)
	if err != nil {
		t.Fatalf("ListExpiredDecisionIDs: %v", err)
	}
	sort.Strings(expiredIDs)
	if want := []string{"g-past", "l-srv1-boundary"}; !reflect.DeepEqual(expiredIDs, want) {
		t.Fatalf("ListExpiredDecisionIDs = %v, want %v", expiredIDs, want)
	}
	for _, id := range expiredIDs {
		if _, err := st.UpdateDecisionStatus(ctx, id, protocol.StatusExpired); err != nil {
			t.Fatalf("UpdateDecisionStatus(%s): %v", id, err)
		}
	}
	for _, id := range []string{"l-srv1-boundary", "g-past"} {
		d, err := st.GetDecision(ctx, id)
		if err != nil || d.Status != protocol.StatusExpired {
			t.Errorf("decision %s after expiry = %+v, %v; want expired", id, d, err)
		}
	}
	srv1, err = st.ListActiveCenterDecisions(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions after expiry: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(srv1), srv1WantAfterRemove) {
		t.Fatalf("active decisions after expiry = %v, want %v", rdIDs(srv1), srv1WantAfterRemove)
	}

	// Removing a global decision removes it for every server.
	if _, err := st.MarkDecisionRemoved(ctx, "g-future-any"); err != nil {
		t.Fatalf("MarkDecisionRemoved global: %v", err)
	}
	srv2, err = st.ListActiveCenterDecisions(ctx, "srv-2", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions srv-2 after global remove: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(srv2), []string{"g-future-srv2", "l-srv2-future"}) {
		t.Fatalf("srv-2 active decisions after global remove = %v", rdIDs(srv2))
	}
	srv1, err = st.ListActiveCenterDecisions(ctx, "srv-1", now)
	if err != nil {
		t.Fatalf("ListActiveCenterDecisions srv-1 after global remove: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(srv1), []string{"g-future-srv2", "l-srv1-edge", "l-srv1-future-2"}) {
		t.Fatalf("srv-1 active decisions after global remove = %v", rdIDs(srv1))
	}
}
