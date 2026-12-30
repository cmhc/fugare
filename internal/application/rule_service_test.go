package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/rulewire"
	"github.com/fugare/fugare/internal/store"
)

const (
	ruleTestActor    = "rule-actor"
	ruleTestRemoteIP = "203.0.113.10"
)

func strPtr(v string) *string { return &v }
func boolPtr(v bool) *bool    { return &v }
func intPtr(v int) *int       { return &v }
func condPtr(v []rulewire.ConditionFields) *[]rulewire.ConditionFields {
	return &v
}
func ruleCondition(field, operator, value string) rulewire.ConditionFields {
	return rulewire.ConditionFields{Field: strPtr(field), Operator: strPtr(operator), Value: strPtr(value)}
}
func stringSlicePtr(v []string) *[]string { return &v }

func newApplicationTestStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open(%q): %v", path, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	return st, path
}

// hideAuditLog renames audit_log so AppendAudit fails inside a transaction.
// The returned function restores the table; callers must call it before
// inspecting the store again.
func hideAuditLog(t *testing.T, dbPath string) func() {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		_ = raw.Close()
		t.Fatalf("set raw busy_timeout: %v", err)
	}
	if _, err := raw.Exec(`ALTER TABLE audit_log RENAME TO audit_log_hidden`); err != nil {
		_ = raw.Close()
		t.Fatalf("hide audit_log: %v", err)
	}
	return func() {
		if _, err := raw.Exec(`ALTER TABLE audit_log_hidden RENAME TO audit_log`); err != nil {
			t.Errorf("restore audit_log: %v", err)
		}
		if err := raw.Close(); err != nil {
			t.Errorf("close raw sqlite: %v", err)
		}
	}
}

func auditEntriesFor(t *testing.T, st *store.Store, action, targetID string) []store.AuditEntry {
	t.Helper()
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{
		Action:   action,
		TargetID: targetID,
		Limit:    store.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit(%q, %q): %v", action, targetID, err)
	}
	return entries
}

type fakePolicyPublisher struct {
	calls int
	err   error
}

func (f *fakePolicyPublisher) PublishPolicy(context.Context) error {
	f.calls++
	return f.err
}

type fakeLogSourcePublisher struct {
	ids []string
	err error
}

func (f *fakeLogSourcePublisher) PublishLogSources(_ context.Context, serverID string) error {
	f.ids = append(f.ids, serverID)
	return f.err
}

func (f *fakeLogSourcePublisher) calls() []string {
	return append([]string(nil), f.ids...)
}

type recordingLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *recordingLogger) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *recordingLogger) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func validCreateRuleInput(id string) CreateRuleInput {
	return CreateRuleInput{
		ID: id,
		Fields: rulewire.Fields{
			Name:             strPtr("ssh brute force"),
			Enabled:          boolPtr(true),
			Parser:           strPtr("sshd"),
			Conditions:       condPtr([]rulewire.ConditionFields{ruleCondition("event", "eq", "ssh_failed_password")}),
			Threshold:        intPtr(5),
			WindowSeconds:    intPtr(60),
			BanSeconds:       intPtr(600),
			Scope:            strPtr("global"),
			MaxBansPerMinute: intPtr(10),
		},
		Actor:    ruleTestActor,
		RemoteIP: ruleTestRemoteIP,
	}
}

func TestRuleServiceCreate(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{}
	logger := &recordingLogger{}
	svc := NewRuleService(st, pub, logger)

	created, err := svc.Create(ctx, validCreateRuleInput("rule-1"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.ID != "rule-1" || created.Version != 1 || !created.Enabled {
		t.Fatalf("created rule = %+v, want id rule-1 version 1 enabled true", created)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after create = %d, want 1", pub.calls)
	}
	entries := auditEntriesFor(t, st, audit.AuditActionRuleCreate, "rule-1")
	if len(entries) != 1 {
		t.Fatalf("rule.create audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.TargetType != audit.AuditTargetRule {
		t.Fatalf("audit target_type = %q, want %q", entry.TargetType, audit.AuditTargetRule)
	}
	if entry.Actor != ruleTestActor || entry.RemoteIP != ruleTestRemoteIP {
		t.Fatalf("audit actor/remote_ip = %q/%q, want %q/%q", entry.Actor, entry.RemoteIP, ruleTestActor, ruleTestRemoteIP)
	}
	if want := "name=ssh brute force version=1 enabled=true"; entry.Detail != want {
		t.Fatalf("audit detail = %q, want %q", entry.Detail, want)
	}

	// Creating the same id again conflicts without another publish or audit.
	if _, err := svc.Create(ctx, validCreateRuleInput("rule-1")); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Create error = %v, want ErrConflict", err)
	} else if err.Error() != "rule already exists" {
		t.Fatalf("duplicate Create message = %q, want %q", err.Error(), "rule already exists")
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after conflict = %d, want 1", pub.calls)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleCreate, "rule-1")); got != 1 {
		t.Fatalf("rule.create audit entries after conflict = %d, want 1", got)
	}

	// Validation failures write nothing and do not publish.
	bad := validCreateRuleInput("rule-bad")
	bad.Threshold = intPtr(0)
	if _, err := svc.Create(ctx, bad); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid Create error = %v, want ErrValidation", err)
	} else {
		if !protocol.IsValidationError(err) {
			t.Fatalf("invalid Create error = %v, want protocol validation error in chain", err)
		}
		if !strings.Contains(err.Error(), "threshold") {
			t.Fatalf("invalid Create message = %q, want threshold validation message", err.Error())
		}
	}
	if _, err := st.GetRule(ctx, "rule-bad"); !errors.Is(err, store.ErrRuleNotFound) {
		t.Fatalf("GetRule rule-bad error = %v, want ErrRuleNotFound", err)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after validation failure = %d, want 1", pub.calls)
	}

	// An omitted or blank id generates a new id and still creates v1.
	generated := validCreateRuleInput("   ")
	createdGen, err := svc.Create(ctx, generated)
	if err != nil {
		t.Fatalf("Create generated id: %v", err)
	}
	if createdGen.ID == "" || createdGen.Version != 1 {
		t.Fatalf("generated rule = %+v, want non-empty id and version 1", createdGen)
	}
	if pub.calls != 2 {
		t.Fatalf("publish calls after generated create = %d, want 2", pub.calls)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleCreate, createdGen.ID)); got != 1 {
		t.Fatalf("generated rule.create audit entries = %d, want 1", got)
	}
	if msg := logger.text(); msg != "" {
		t.Fatalf("unexpected log output: %s", msg)
	}
}

func TestRuleServiceUpdateToggleAndNoop(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{}
	svc := NewRuleService(st, pub, &recordingLogger{})

	if _, err := svc.Create(ctx, validCreateRuleInput("rule-1")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after create = %d, want 1", pub.calls)
	}

	const (
		actor  = "rule-updater"
		remote = "203.0.113.11"
	)

	// Content change: new version and rule.update audit.
	updated, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-1",
		Actor:    actor,
		RemoteIP: remote,
		Fields: rulewire.Fields{
			Threshold: intPtr(9),
		},
	})
	if err != nil {
		t.Fatalf("Update content: %v", err)
	}
	if updated.Version != 2 || updated.Threshold != 9 || !updated.Enabled {
		t.Fatalf("updated rule = %+v, want version 2 threshold 9 enabled true", updated)
	}
	if pub.calls != 2 {
		t.Fatalf("publish calls after content update = %d, want 2", pub.calls)
	}
	updateEntries := auditEntriesFor(t, st, audit.AuditActionRuleUpdate, "rule-1")
	if len(updateEntries) != 1 {
		t.Fatalf("rule.update audit entries = %d, want 1", len(updateEntries))
	}
	if updateEntries[0].TargetType != audit.AuditTargetRule ||
		updateEntries[0].Actor != actor || updateEntries[0].RemoteIP != remote ||
		updateEntries[0].Detail != "version=2 enabled=true" {
		t.Fatalf("rule.update audit entry = %+v", updateEntries[0])
	}

	// Pure disable toggle: new version and rule.disable audit.
	disabled, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-1",
		Actor:    actor,
		RemoteIP: remote,
		Fields: rulewire.Fields{
			Enabled: boolPtr(false),
		},
	})
	if err != nil {
		t.Fatalf("Update disable: %v", err)
	}
	if disabled.Version != 3 || disabled.Enabled {
		t.Fatalf("disabled rule = %+v, want version 3 enabled false", disabled)
	}
	if pub.calls != 3 {
		t.Fatalf("publish calls after disable = %d, want 3", pub.calls)
	}
	disableEntries := auditEntriesFor(t, st, audit.AuditActionRuleDisable, "rule-1")
	if len(disableEntries) != 1 {
		t.Fatalf("rule.disable audit entries = %d, want 1", len(disableEntries))
	}
	if disableEntries[0].TargetType != audit.AuditTargetRule ||
		disableEntries[0].Actor != actor || disableEntries[0].RemoteIP != remote ||
		disableEntries[0].Detail != "version=3" {
		t.Fatalf("rule.disable audit entry = %+v", disableEntries[0])
	}

	// Pure enable toggle: new version and rule.enable audit.
	enabled, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-1",
		Actor:    actor,
		RemoteIP: remote,
		Fields: rulewire.Fields{
			Enabled: boolPtr(true),
		},
	})
	if err != nil {
		t.Fatalf("Update enable: %v", err)
	}
	if enabled.Version != 4 || !enabled.Enabled {
		t.Fatalf("enabled rule = %+v, want version 4 enabled true", enabled)
	}
	if pub.calls != 4 {
		t.Fatalf("publish calls after enable = %d, want 4", pub.calls)
	}
	enableEntries := auditEntriesFor(t, st, audit.AuditActionRuleEnable, "rule-1")
	if len(enableEntries) != 1 {
		t.Fatalf("rule.enable audit entries = %d, want 1", len(enableEntries))
	}
	if enableEntries[0].Actor != actor || enableEntries[0].RemoteIP != remote ||
		enableEntries[0].Detail != "version=4" {
		t.Fatalf("rule.enable audit entry = %+v", enableEntries[0])
	}

	// Identical update is a no-op: no version bump, audit, or publish.
	noop, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-1",
		Actor:    actor,
		RemoteIP: remote,
		Fields: rulewire.Fields{
			Enabled:   boolPtr(true),
			Threshold: intPtr(9),
		},
	})
	if err != nil {
		t.Fatalf("Update no-op: %v", err)
	}
	if noop.Version != 4 || noop.Threshold != 9 {
		t.Fatalf("no-op rule = %+v, want version 4 threshold 9", noop)
	}
	if pub.calls != 4 {
		t.Fatalf("publish calls after no-op = %d, want 4", pub.calls)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleUpdate, "rule-1")); got != 1 {
		t.Fatalf("rule.update audit entries after no-op = %d, want 1", got)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleEnable, "rule-1")); got != 1 {
		t.Fatalf("rule.enable audit entries after no-op = %d, want 1", got)
	}

	// Body id mismatch is a validation error and changes nothing.
	mismatch := "other-rule"
	if _, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-1",
		BodyID:   &mismatch,
		Actor:    actor,
		RemoteIP: remote,
		Fields: rulewire.Fields{
			Threshold: intPtr(12),
		},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("Update body id mismatch error = %v, want ErrValidation", err)
	} else if err.Error() != "rule id in body must match path id" {
		t.Fatalf("body id mismatch message = %q", err.Error())
	}
	if pub.calls != 4 {
		t.Fatalf("publish calls after mismatch = %d, want 4", pub.calls)
	}
	stored, err := st.GetRule(ctx, "rule-1")
	if err != nil {
		t.Fatalf("GetRule after mismatch: %v", err)
	}
	if stored.Version != 4 || stored.Threshold != 9 {
		t.Fatalf("stored rule after mismatch = %+v, want version 4 threshold 9", stored)
	}

	// Missing rule returns the not-found sentinel without publishing.
	if _, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "missing",
		Actor:    actor,
		RemoteIP: remote,
		Fields: rulewire.Fields{
			Threshold: intPtr(1),
		},
	}); !errors.Is(err, ErrNotFound) || !errors.Is(err, store.ErrRuleNotFound) {
		t.Fatalf("Update missing error = %v, want ErrNotFound wrapping ErrRuleNotFound", err)
	}
	if pub.calls != 4 {
		t.Fatalf("publish calls after missing update = %d, want 4", pub.calls)
	}

	versions, err := st.ListRuleVersions(ctx, "rule-1")
	if err != nil {
		t.Fatalf("ListRuleVersions: %v", err)
	}
	if len(versions) != 4 {
		t.Fatalf("version count = %d, want 4", len(versions))
	}
	if versions[0].Version != 4 || !versions[0].Rule.Enabled || versions[0].Rule.Threshold != 9 {
		t.Fatalf("newest version = %+v, want v4 enabled threshold 9", versions[0])
	}
	if versions[1].Version != 3 || versions[1].Rule.Enabled {
		t.Fatalf("second version = %+v, want v3 disabled", versions[1])
	}
}

func TestRuleServicePublishFailureCommits(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{err: errors.New("publish policy down")}
	logger := &recordingLogger{}
	svc := NewRuleService(st, pub, logger)

	created, err := svc.Create(ctx, validCreateRuleInput("rule-pub"))
	if err != nil {
		t.Fatalf("Create with publish failure returned error: %v", err)
	}
	if created.Version != 1 || pub.calls != 1 {
		t.Fatalf("Create with publish failure: version=%d publishCalls=%d, want 1 and 1", created.Version, pub.calls)
	}
	if !strings.Contains(logger.text(), "publish policy down") {
		t.Fatalf("publish failure was not logged: %q", logger.text())
	}
	stored, err := st.GetRule(ctx, "rule-pub")
	if err != nil {
		t.Fatalf("GetRule after publish failure: %v", err)
	}
	if stored.Name != "ssh brute force" || stored.Version != 1 {
		t.Fatalf("stored rule after publish failure = %+v", stored)
	}
	createEntries := auditEntriesFor(t, st, audit.AuditActionRuleCreate, "rule-pub")
	if len(createEntries) != 1 || createEntries[0].Actor != ruleTestActor || createEntries[0].RemoteIP != ruleTestRemoteIP {
		t.Fatalf("rule.create audit after publish failure = %+v", createEntries)
	}

	updated, err := svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-pub",
		Actor:    ruleTestActor,
		RemoteIP: ruleTestRemoteIP,
		Fields: rulewire.Fields{
			Threshold: intPtr(7),
		},
	})
	if err != nil {
		t.Fatalf("Update with publish failure returned error: %v", err)
	}
	if updated.Version != 2 || updated.Threshold != 7 || pub.calls != 2 {
		t.Fatalf("Update with publish failure = %+v publishCalls=%d", updated, pub.calls)
	}
	stored, err = st.GetRule(ctx, "rule-pub")
	if err != nil {
		t.Fatalf("GetRule after update publish failure: %v", err)
	}
	if stored.Version != 2 || stored.Threshold != 7 {
		t.Fatalf("stored rule after update publish failure = %+v", stored)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleUpdate, "rule-pub")); got != 1 {
		t.Fatalf("rule.update audit entries after publish failure = %d, want 1", got)
	}
}

func TestRuleServiceAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{}
	svc := NewRuleService(st, pub, &recordingLogger{})

	// Failed audit on create rolls back the rule, version, revision, and
	// skips publishing.
	restore := hideAuditLog(t, dbPath)
	_, err := svc.Create(ctx, validCreateRuleInput("rule-audit-create"))
	restore()
	if !errors.Is(err, ErrInternal) {
		t.Fatalf("Create with audit failure error = %v, want ErrInternal", err)
	}
	if pub.calls != 0 {
		t.Fatalf("publish calls after failed create audit = %d, want 0", pub.calls)
	}
	if _, err := st.GetRule(ctx, "rule-audit-create"); !errors.Is(err, store.ErrRuleNotFound) {
		t.Fatalf("GetRule after failed create audit error = %v, want ErrRuleNotFound", err)
	}
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after failed create audit: %v", err)
	}
	if settings.PolicyRevision != 0 {
		t.Fatalf("policy revision after failed create audit = %d, want 0", settings.PolicyRevision)
	}

	// Seed a rule normally, then fail its update audit.
	if _, err := svc.Create(ctx, validCreateRuleInput("rule-audit-update")); err != nil {
		t.Fatalf("seed Create: %v", err)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after seed create = %d, want 1", pub.calls)
	}

	restore = hideAuditLog(t, dbPath)
	_, err = svc.Update(ctx, UpdateRuleInput{
		ID:       "rule-audit-update",
		Actor:    ruleTestActor,
		RemoteIP: ruleTestRemoteIP,
		Fields: rulewire.Fields{
			Threshold: intPtr(42),
		},
	})
	restore()
	if !errors.Is(err, ErrInternal) {
		t.Fatalf("Update with audit failure error = %v, want ErrInternal", err)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after failed update audit = %d, want 1", pub.calls)
	}
	stored, err := st.GetRule(ctx, "rule-audit-update")
	if err != nil {
		t.Fatalf("GetRule after failed update audit: %v", err)
	}
	if stored.Version != 1 || stored.Threshold != 5 {
		t.Fatalf("stored rule after failed update audit = %+v, want version 1 threshold 5", stored)
	}
	versions, err := st.ListRuleVersions(ctx, "rule-audit-update")
	if err != nil {
		t.Fatalf("ListRuleVersions after failed update audit: %v", err)
	}
	if len(versions) != 1 {
		t.Fatalf("version count after failed update audit = %d, want 1", len(versions))
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleCreate, "rule-audit-update")); got != 1 {
		t.Fatalf("rule.create audit entries = %d, want 1", got)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionRuleUpdate, "rule-audit-update")); got != 0 {
		t.Fatalf("rule.update audit entries after failed audit = %d, want 0", got)
	}
}

func TestRuleServiceExpectedVersionConflict(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	svc := NewRuleService(st, nil, &recordingLogger{})
	ctx := context.Background()
	created, err := svc.Create(ctx, validCreateRuleInput("rule-version"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	stale := created.Version - 1
	name := "updated"
	if _, err := svc.Update(ctx, UpdateRuleInput{
		ID:              created.ID,
		ExpectedVersion: &stale,
		Actor:           ruleTestActor,
		Fields: rulewire.Fields{
			Name: &name,
		},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale ExpectedVersion error = %v, want ErrConflict", err)
	}
	unchanged, err := st.GetRule(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetRule: %v", err)
	}
	if unchanged.Name != created.Name || unchanged.Version != created.Version {
		t.Fatalf("rule changed after stale update: %+v", unchanged)
	}
	current := created.Version
	updated, err := svc.Update(ctx, UpdateRuleInput{
		ID:              created.ID,
		ExpectedVersion: &current,
		Actor:           ruleTestActor,
		Fields: rulewire.Fields{
			Name: &name,
		},
	})
	if err != nil {
		t.Fatalf("current ExpectedVersion update: %v", err)
	}
	if updated.Name != name || updated.Version != created.Version+1 {
		t.Fatalf("updated rule = %+v, want name %q version %d", updated, name, created.Version+1)
	}
}

func TestRuleServiceOutboxTracksPublishOutcome(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	failing := &fakePolicyPublisher{err: errors.New("publish down")}
	svc := NewRuleService(st, failing, &recordingLogger{})
	created, err := svc.Create(ctx, validCreateRuleInput("rule-outbox"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	entries, err := st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox: %v", err)
	}
	if len(entries) != 1 || entries[0].Kind != store.OutboxKindPolicy {
		t.Fatalf("outbox after publish failure = %+v, want one policy entry", entries)
	}
	// A later successful publish acknowledges only the new task; the failed
	// task stays pending for the background dispatcher.
	ok := &fakePolicyPublisher{}
	svc2 := NewRuleService(st, ok, &recordingLogger{})
	if _, err := svc2.Update(ctx, UpdateRuleInput{ID: created.ID, Fields: rulewire.Fields{Enabled: boolPtr(false)}, Actor: ruleTestActor}); err != nil {
		t.Fatalf("Update: %v", err)
	}
	entries, err = st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox: %v", err)
	}
	if len(entries) != 1 || entries[0].Kind != store.OutboxKindPolicy {
		t.Fatalf("outbox after mixed publish outcomes = %+v, want one remaining", entries)
	}
}

func TestRuleServiceConditionValidationAndNormalization(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewRuleService(st, nil, &recordingLogger{})

	cases := []struct {
		name       string
		conditions *[]rulewire.ConditionFields
		want       string
	}{
		{
			name: "missing condition value",
			conditions: condPtr([]rulewire.ConditionFields{{
				Field:    strPtr("event"),
				Operator: strPtr("eq"),
			}}),
			want: `rule condition 0: condition value is required for field "event"`,
		},
		{
			name: "missing condition field",
			conditions: condPtr([]rulewire.ConditionFields{{
				Operator: strPtr("eq"),
				Value:    strPtr("x"),
			}}),
			want: "rule condition 0: condition field is required",
		},
		{
			name: "missing condition operator",
			conditions: condPtr([]rulewire.ConditionFields{{
				Field: strPtr("event"),
				Value: strPtr("x"),
			}}),
			want: `rule condition 0: invalid condition operator ""`,
		},
		{
			name:       "empty condition list",
			conditions: condPtr([]rulewire.ConditionFields{}),
			want:       "rule conditions must not be empty",
		},
		{
			name: "invalid in list",
			conditions: condPtr([]rulewire.ConditionFields{{
				Field:    strPtr("user"),
				Operator: strPtr("in"),
				Value:    strPtr("root,,admin"),
			}}),
			want: `rule condition 0: condition value for operator "in" must be non-empty comma-separated items`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := validCreateRuleInput("rule-bad")
			input.Conditions = tc.conditions
			_, err := svc.Create(ctx, input)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("Create error = %v, want ErrValidation", err)
			}
			if err.Error() != tc.want {
				t.Fatalf("Create error message = %q, want %q", err.Error(), tc.want)
			}
		})
	}

	// Field and operator are trimmed, Value keeps its surrounding whitespace,
	// and "in" values are not normalized by the application layer.
	input := validCreateRuleInput("rule-conditions")
	input.Conditions = condPtr([]rulewire.ConditionFields{
		{
			Field:    strPtr(" event "),
			Operator: strPtr(" eq "),
			Value:    strPtr(" ssh_failed_password "),
		},
		{
			Field:    strPtr(" user "),
			Operator: strPtr(" in "),
			Value:    strPtr(" root , admin "),
		},
	})
	created, err := svc.Create(ctx, input)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	wantConditions := []protocol.Condition{
		{Field: "event", Operator: "eq", Value: " ssh_failed_password "},
		{Field: "user", Operator: "in", Value: " root , admin "},
	}
	if len(created.Conditions) != 2 || created.Conditions[0] != wantConditions[0] || created.Conditions[1] != wantConditions[1] {
		t.Fatalf("created conditions = %+v, want %+v", created.Conditions, wantConditions)
	}

	// Omitting conditions on update preserves the stored non-nil slice.
	threshold := 7
	updated, err := svc.Update(ctx, UpdateRuleInput{
		ID:     "rule-conditions",
		Fields: rulewire.Fields{Threshold: &threshold},
		Actor:  ruleTestActor,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if len(updated.Conditions) != 2 || updated.Conditions[0] != wantConditions[0] || updated.Conditions[1] != wantConditions[1] {
		t.Fatalf("updated conditions = %+v, want %+v", updated.Conditions, wantConditions)
	}
}
