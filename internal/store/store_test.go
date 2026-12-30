package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fugare-center-test.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open(%q): %v", path, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st
}

func TestOpenWAL(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "center.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var mode string
	if err := st.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var foreignKeys int
	if err := st.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, want 1", foreignKeys)
	}
	var busyTimeout int
	if err := st.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != busyTimeoutMS {
		t.Fatalf("busy_timeout = %d, want %d", busyTimeout, busyTimeoutMS)
	}

	// foreign_keys=ON is enforced.
	_, err = st.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES ('s1', 'missing-user', 'csrf', 1, 2)`)
	if err == nil {
		t.Fatal("expected foreign key violation for session with unknown user")
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := st.WithTx(ctx, func(*Tx) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("WithTx after Close error = %v, want ErrClosed", err)
	}

	// Reopening keeps WAL and does not duplicate migrations or default settings.
	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen Open: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("Close reopened: %v", err)
		}
	}()
	if err := reopened.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("query journal_mode after reopen: %v", err)
	}
	if !strings.EqualFold(mode, "wal") {
		t.Fatalf("journal_mode after reopen = %q, want wal", mode)
	}
	var settingCount int
	if err := reopened.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE key = ?`, SettingRetentionDays).Scan(&settingCount); err != nil {
		t.Fatalf("count default settings: %v", err)
	}
	if settingCount != 1 {
		t.Fatalf("retention_days rows = %d, want 1", settingCount)
	}
}

func TestSchemaTables(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	wantTables := []string{
		"users", "sessions", "servers", "enrollment_tokens", "rules", "rule_versions",
		"decisions", "events", "ai_drafts", "audit_log", "settings", "outbox",
	}
	rows, err := st.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatalf("query tables: %v", err)
	}
	defer rows.Close()
	tables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		tables[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate tables: %v", err)
	}
	for _, name := range wantTables {
		if !tables[name] {
			t.Errorf("missing table %q", name)
		}
	}
	if len(tables) != len(wantTables) {
		t.Errorf("got %d tables %v, want %d", len(tables), tables, len(wantTables))
	}

	wantIndexes := []string{
		"idx_sessions_user_id", "idx_sessions_expires_at", "idx_servers_online",
		"idx_enrollment_tokens_expires_at", "idx_rule_versions_rule_id",
		"idx_decisions_status_expires_at", "idx_decisions_ip", "idx_decisions_server_id",
		"idx_events_ts", "idx_events_server_ts", "idx_events_kind", "idx_events_ip",
		"idx_events_decision_id", "idx_ai_drafts_status",
		"idx_audit_log_ts", "idx_audit_log_action", "idx_audit_log_actor",
		"idx_outbox_created_at", "idx_outbox_claimed_until",
	}
	irows, err := st.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatalf("query indexes: %v", err)
	}
	defer irows.Close()
	indexes := make(map[string]bool)
	for irows.Next() {
		var name string
		if err := irows.Scan(&name); err != nil {
			t.Fatalf("scan index name: %v", err)
		}
		indexes[name] = true
	}
	if err := irows.Err(); err != nil {
		t.Fatalf("iterate indexes: %v", err)
	}
	for _, name := range wantIndexes {
		if !indexes[name] {
			t.Errorf("missing index %q", name)
		}
	}

	// Key columns align with protocol field names for shared tables.
	wantColumns := map[string][]string{
		"decisions": {"id", "scope", "server_id", "ip", "action", "rule_id", "reason", "duration_seconds", "expires_at", "status", "source", "created_by", "created_at"},
		"events":    {"id", "server_id", "ts", "kind", "rule_id", "ip", "scope", "action", "reason", "decision_id", "ban_seconds", "expires_at", "evidence"},
		"settings":  {"key", "value", "updated_at"},
	}
	for table, want := range wantColumns {
		crows, err := st.db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			t.Fatalf("query columns for %s: %v", table, err)
		}
		got := make(map[string]bool)
		for crows.Next() {
			var name string
			if err := crows.Scan(&name); err != nil {
				crows.Close()
				t.Fatalf("scan column for %s: %v", table, err)
			}
			got[name] = true
		}
		if err := crows.Err(); err != nil {
			crows.Close()
			t.Fatalf("iterate columns for %s: %v", table, err)
		}
		crows.Close()
		for _, col := range want {
			if !got[col] {
				t.Errorf("table %s missing column %q", table, col)
			}
		}
	}
}

func TestSettings(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	got, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings defaults: %v", err)
	}
	wantDefaults := Settings{
		RetentionDays:     30,
		GlobalWhitelist:   []string{},
		PolicyRevision:    0,
		LLMBaseURL:        "",
		LLMAPIKey:         "",
		LLMModel:          "",
		LLMTimeoutSeconds: 30,
	}
	if !reflect.DeepEqual(got, wantDefaults) {
		t.Fatalf("default settings = %+v, want %+v", got, wantDefaults)
	}
	if got.LLMConfigured() {
		t.Fatal("default settings should not report LLM configured")
	}
	if got.GlobalWhitelist == nil {
		t.Fatal("default global whitelist must be an empty slice, not nil")
	}

	// Raw setting round-trip.
	if err := st.SetSetting(ctx, "custom_key", "custom_value"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	v, err := st.GetSetting(ctx, "custom_key")
	if err != nil || v != "custom_value" {
		t.Fatalf("GetSetting = %q, %v; want custom_value", v, err)
	}
	if _, err := st.GetSetting(ctx, "missing_key"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetSetting missing error = %v, want sql.ErrNoRows", err)
	}

	// Full round-trip including CIDR whitelist and LLM keys.
	updated := Settings{
		RetentionDays:     7,
		GlobalWhitelist:   []string{"10.0.0.0/8", "2001:db8::/32", "203.0.113.5"},
		PolicyRevision:    99, // ignored by PutSettings
		LLMBaseURL:        "https://llm.example.com/v1",
		LLMAPIKey:         "secret-key",
		LLMModel:          "gpt-test",
		LLMTimeoutSeconds: 45,
	}
	if err := st.PutSettings(ctx, updated); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after Put: %v", err)
	}
	want := updated
	want.PolicyRevision = 0
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("settings after Put = %+v, want %+v", got, want)
	}
	if !got.LLMConfigured() {
		t.Fatal("expected LLMConfigured true with base_url and model set")
	}

	// Invalid settings are rejected and leave stored values untouched.
	invalid := []Settings{
		func() Settings { s := want; s.RetentionDays = 0; return s }(),
		func() Settings { s := want; s.RetentionDays = MaxRetentionDays + 1; return s }(),
		func() Settings { s := want; s.GlobalWhitelist = []string{"10.0.0.0/33"}; return s }(),
		func() Settings { s := want; s.GlobalWhitelist = []string{"not-an-ip"}; return s }(),
		func() Settings { s := want; s.GlobalWhitelist = []string{"fe80::1%eth0"}; return s }(),
		func() Settings { s := want; s.LLMTimeoutSeconds = 0; return s }(),
		func() Settings { s := want; s.LLMTimeoutSeconds = MaxLLMTimeoutSeconds + 1; return s }(),
	}
	for i, bad := range invalid {
		if err := st.PutSettings(ctx, bad); err == nil {
			t.Errorf("invalid settings case %d: expected error", i)
		}
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after invalid puts: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("settings changed by invalid Put: %+v, want %+v", got, want)
	}

	// Clearing the API key is allowed; nil whitelist becomes [].
	cleared := want
	cleared.LLMAPIKey = ""
	cleared.GlobalWhitelist = nil
	if err := st.PutSettings(ctx, cleared); err != nil {
		t.Fatalf("PutSettings clear api key: %v", err)
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after clear: %v", err)
	}
	if got.LLMAPIKey != "" || got.GlobalWhitelist == nil || len(got.GlobalWhitelist) != 0 {
		t.Fatalf("cleared settings = %+v", got)
	}

	// Policy revision is monotonic and independent of PutSettings.
	rev1, err := st.BumpPolicyRevision(ctx)
	if err != nil || rev1 != 1 {
		t.Fatalf("BumpPolicyRevision #1 = %d, %v; want 1", rev1, err)
	}
	rev2, err := st.BumpPolicyRevision(ctx)
	if err != nil || rev2 != 2 {
		t.Fatalf("BumpPolicyRevision #2 = %d, %v; want 2", rev2, err)
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after bump: %v", err)
	}
	if got.PolicyRevision != 2 {
		t.Fatalf("policy_revision = %d, want 2", got.PolicyRevision)
	}

	// Missing keys fall back to defaults.
	if _, err := st.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, SettingRetentionDays); err != nil {
		t.Fatalf("delete retention_days: %v", err)
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings missing key: %v", err)
	}
	if got.RetentionDays != DefaultRetentionDays {
		t.Fatalf("retention_days fallback = %d, want %d", got.RetentionDays, DefaultRetentionDays)
	}
}

func TestAudit(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := protocol.NowMS() - 1_000_000

	entries := []AuditEntry{
		{TS: base + 100, Actor: "admin", Action: "login", TargetType: "session", TargetID: "s1", Detail: "login ok", RemoteIP: "192.0.2.1"},
		{TS: base + 200, Actor: "admin", Action: "rule.create", TargetType: "rule", TargetID: "r1", Detail: "created"},
		{TS: base + 300, Actor: "admin", Action: "rule.update", TargetType: "rule", TargetID: "r1", Detail: "updated"},
		{TS: base + 400, Actor: "ai", Action: "draft.create", TargetType: "draft", TargetID: "d1", Detail: "draft"},
		{TS: base + 500, Actor: "admin", Action: "decision.ban", TargetType: "decision", TargetID: "dec1", Detail: "manual ban", RemoteIP: "192.0.2.1"},
		{TS: base + 600, Actor: "admin", Action: "settings.update", TargetType: "settings", TargetID: "", Detail: "retention"},
	}
	appended := make([]AuditEntry, 0, len(entries))
	for i, e := range entries {
		out, err := st.AppendAudit(ctx, e)
		if err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
		if out.ID <= 0 {
			t.Fatalf("AppendAudit %d: id = %d, want positive", i, out.ID)
		}
		if out.TS != e.TS {
			t.Fatalf("AppendAudit %d: ts = %d, want %d", i, out.TS, e.TS)
		}
		appended = append(appended, out)
	}
	if !(appended[0].ID < appended[1].ID && appended[4].ID < appended[5].ID) {
		t.Fatalf("audit ids not increasing: %+v", appended)
	}

	// Default listing is newest first.
	all, err := st.ListAudit(ctx, AuditFilter{})
	if err != nil {
		t.Fatalf("ListAudit all: %v", err)
	}
	if len(all) != len(entries) {
		t.Fatalf("ListAudit all len = %d, want %d", len(all), len(entries))
	}
	for i := range all {
		want := entries[len(entries)-1-i]
		if all[i].TS != want.TS || all[i].Action != want.Action || all[i].Actor != want.Actor {
			t.Fatalf("ListAudit[%d] = %+v, want action %s ts %d", i, all[i], want.Action, want.TS)
		}
	}

	// Auto-filled timestamp.
	nowBefore := protocol.NowMS()
	auto, err := st.AppendAudit(ctx, AuditEntry{Actor: "admin", Action: "logout"})
	if err != nil {
		t.Fatalf("AppendAudit auto ts: %v", err)
	}
	if auto.TS < nowBefore {
		t.Fatalf("auto ts = %d, want >= %d", auto.TS, nowBefore)
	}

	// Pagination.
	page1, err := st.ListAudit(ctx, AuditFilter{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("ListAudit page1: %v", err)
	}
	page2, err := st.ListAudit(ctx, AuditFilter{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("ListAudit page2: %v", err)
	}
	page3, err := st.ListAudit(ctx, AuditFilter{Limit: 2, Offset: 4})
	if err != nil {
		t.Fatalf("ListAudit page3: %v", err)
	}
	if len(page1) != 2 || len(page2) != 2 || len(page3) != 2 {
		t.Fatalf("page sizes = %d,%d,%d; want 2,2,2", len(page1), len(page2), len(page3))
	}
	seen := make(map[int64]bool)
	for _, page := range [][]AuditEntry{page1, page2, page3} {
		for _, e := range page {
			if seen[e.ID] {
				t.Fatalf("duplicate audit id %d across pages", e.ID)
			}
			seen[e.ID] = true
		}
	}
	// Appended auto entry is newest (timestamp >= base entries), so page1[0] is it.
	if page1[0].ID != auto.ID {
		t.Fatalf("page1[0].ID = %d, want newest auto id %d", page1[0].ID, auto.ID)
	}
	if !(page1[0].TS >= page1[1].TS && page2[0].TS >= page2[1].TS && page3[0].TS >= page3[1].TS) {
		t.Fatal("pages not ordered newest first")
	}

	// Filters.
	byAction, err := st.ListAudit(ctx, AuditFilter{Action: "rule.update"})
	if err != nil {
		t.Fatalf("ListAudit by action: %v", err)
	}
	if len(byAction) != 1 || byAction[0].TargetID != "r1" {
		t.Fatalf("filter action = %+v", byAction)
	}
	byActor, err := st.ListAudit(ctx, AuditFilter{Actor: "ai"})
	if err != nil {
		t.Fatalf("ListAudit by actor: %v", err)
	}
	if len(byActor) != 1 || byActor[0].Action != "draft.create" {
		t.Fatalf("filter actor = %+v", byActor)
	}
	byTarget, err := st.ListAudit(ctx, AuditFilter{TargetType: "rule", TargetID: "r1"})
	if err != nil {
		t.Fatalf("ListAudit by target: %v", err)
	}
	if len(byTarget) != 2 {
		t.Fatalf("filter target len = %d, want 2", len(byTarget))
	}
	byRange, err := st.ListAudit(ctx, AuditFilter{SinceMS: base + 200, UntilMS: base + 500, Action: "rule.create"})
	if err != nil {
		t.Fatalf("ListAudit by range+action: %v", err)
	}
	if len(byRange) != 1 || byRange[0].TS != base+200 {
		t.Fatalf("filter range+action = %+v", byRange)
	}
	byRangeAll, err := st.ListAudit(ctx, AuditFilter{SinceMS: base + 200, UntilMS: base + 500})
	if err != nil {
		t.Fatalf("ListAudit by range: %v", err)
	}
	if len(byRangeAll) != 4 {
		t.Fatalf("filter inclusive range len = %d, want 4", len(byRangeAll))
	}
	none, err := st.ListAudit(ctx, AuditFilter{Action: "does-not-exist"})
	if err != nil {
		t.Fatalf("ListAudit no match: %v", err)
	}
	if none == nil || len(none) != 0 {
		t.Fatalf("ListAudit no match = %#v, want empty non-nil slice", none)
	}
	total, err := st.CountAudit(ctx, AuditFilter{TargetType: "rule"})
	if err != nil || total != 2 {
		t.Fatalf("CountAudit target rule = %d, %v; want 2", total, err)
	}
	totalAll, err := st.CountAudit(ctx, AuditFilter{Limit: 1, Offset: 10})
	if err != nil || totalAll != int64(len(entries)+1) {
		t.Fatalf("CountAudit all = %d, %v; want %d", totalAll, err, len(entries)+1)
	}

	// Validation.
	if _, err := st.AppendAudit(ctx, AuditEntry{Action: "login"}); err == nil {
		t.Fatal("expected error for missing actor")
	}
	if _, err := st.AppendAudit(ctx, AuditEntry{Actor: "admin"}); err == nil {
		t.Fatal("expected error for missing action")
	}
	if _, err := st.AppendAudit(ctx, AuditEntry{Actor: "admin", Action: "login", TS: -1}); err == nil {
		t.Fatal("expected error for negative ts")
	}

	// AppendAudit joins the caller's transaction and rolls back with it.
	txErr := errors.New("abort")
	err = st.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.AppendAudit(ctx, AuditEntry{TS: base + 700, Actor: "admin", Action: "tx.rollback"}); err != nil {
			return err
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("WithTx rollback error = %v, want %v", err, txErr)
	}
	rolledBack, err := st.CountAudit(ctx, AuditFilter{Action: "tx.rollback"})
	if err != nil || rolledBack != 0 {
		t.Fatalf("rolled back audit count = %d, %v; want 0", rolledBack, err)
	}
	err = st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.AppendAudit(ctx, AuditEntry{TS: base + 700, Actor: "admin", Action: "tx.commit"})
		return err
	})
	if err != nil {
		t.Fatalf("WithTx commit: %v", err)
	}
	committed, err := st.ListAudit(ctx, AuditFilter{Action: "tx.commit"})
	if err != nil || len(committed) != 1 {
		t.Fatalf("committed audit = %+v, %v; want 1 row", committed, err)
	}
}

func TestRetention(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := int64(1_800_000_000_000)
	days := 7
	cutoff := now - int64(days)*msPerDay

	insertEvent := func(id string, ts int64) {
		t.Helper()
		_, err := st.db.ExecContext(ctx,
			`INSERT INTO events (id, server_id, ts, kind, ip, scope, action, reason)
			 VALUES (?, 'srv-1', ?, 'rule_match', '203.0.113.9', 'local', 'ban', 'test')`,
			id, ts)
		if err != nil {
			t.Fatalf("insert event %s: %v", id, err)
		}
	}
	insertDecision := func(id string, expiresAt int64, status string) {
		t.Helper()
		_, err := st.db.ExecContext(ctx,
			`INSERT INTO decisions (id, scope, server_id, ip, action, reason, duration_seconds, expires_at, status, source, created_by, created_at)
			 VALUES (?, 'global', '', '203.0.113.10', 'ban', 'test', 3600, ?, ?, 'center', 'admin', ?)`,
			id, expiresAt, status, expiresAt-3600_000)
		if err != nil {
			t.Fatalf("insert decision %s: %v", id, err)
		}
	}

	// Events: one older than cutoff, one exactly at cutoff, one recent.
	insertEvent("ev-old", cutoff-1)
	insertEvent("ev-boundary", cutoff)
	insertEvent("ev-new", now-60_000)

	// Audit: old and new.
	oldAudit, err := st.AppendAudit(ctx, AuditEntry{TS: cutoff - 1, Actor: "admin", Action: "old"})
	if err != nil {
		t.Fatalf("append old audit: %v", err)
	}
	if _, err := st.AppendAudit(ctx, AuditEntry{TS: cutoff, Actor: "admin", Action: "boundary"}); err != nil {
		t.Fatalf("append boundary audit: %v", err)
	}
	if _, err := st.AppendAudit(ctx, AuditEntry{TS: now - 1000, Actor: "admin", Action: "new"}); err != nil {
		t.Fatalf("append new audit: %v", err)
	}

	// Decisions: expired before cutoff, expired recently, active, removed old.
	insertDecision("dec-old-expired", cutoff-1, protocol.StatusExpired)
	insertDecision("dec-removed-old", cutoff-1, protocol.StatusRemoved)
	insertDecision("dec-boundary", cutoff, protocol.StatusExpired)
	insertDecision("dec-recent-expired", now-3600_000, protocol.StatusExpired)
	insertDecision("dec-active", now+3600_000, protocol.StatusActive)

	res, err := st.PurgeOlderThan(ctx, now, days)
	if err != nil {
		t.Fatalf("PurgeOlderThan: %v", err)
	}
	if res.EventsDeleted != 1 {
		t.Errorf("EventsDeleted = %d, want 1", res.EventsDeleted)
	}
	if res.AuditDeleted != 1 {
		t.Errorf("AuditDeleted = %d, want 1", res.AuditDeleted)
	}
	if res.DecisionsDeleted != 2 {
		t.Errorf("DecisionsDeleted = %d, want 2", res.DecisionsDeleted)
	}

	// Verify remaining rows.
	countRows := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := st.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("count query %q: %v", query, err)
		}
		return n
	}
	if n := countRows(`SELECT COUNT(*) FROM events`); n != 2 {
		t.Errorf("events remaining = %d, want 2", n)
	}
	if n := countRows(`SELECT COUNT(*) FROM events WHERE id = ?`, "ev-boundary"); n != 1 {
		t.Errorf("boundary event was deleted")
	}
	if n := countRows(`SELECT COUNT(*) FROM events WHERE id = ?`, "ev-old"); n != 0 {
		t.Errorf("old event was not deleted")
	}
	if n := countRows(`SELECT COUNT(*) FROM audit_log`); n != 2 {
		t.Errorf("audit remaining = %d, want 2", n)
	}
	if entries, err := st.ListAudit(ctx, AuditFilter{Actor: "admin"}); err != nil || len(entries) != 2 {
		t.Errorf("ListAudit after purge = %+v, %v; want 2 entries", entries, err)
	}
	if entries, _ := st.ListAudit(ctx, AuditFilter{Action: "old"}); len(entries) != 0 {
		t.Errorf("old audit entry %+v should be purged (id %d)", entries, oldAudit.ID)
	}
	if n := countRows(`SELECT COUNT(*) FROM decisions`); n != 3 {
		t.Errorf("decisions remaining = %d, want 3", n)
	}
	for _, id := range []string{"dec-boundary", "dec-recent-expired", "dec-active"} {
		if n := countRows(`SELECT COUNT(*) FROM decisions WHERE id = ?`, id); n != 1 {
			t.Errorf("decision %s should be retained", id)
		}
	}
	for _, id := range []string{"dec-old-expired", "dec-removed-old"} {
		if n := countRows(`SELECT COUNT(*) FROM decisions WHERE id = ?`, id); n != 0 {
			t.Errorf("decision %s should be purged", id)
		}
	}

	// Invalid arguments are rejected without deleting anything.
	if _, err := st.PurgeOlderThan(ctx, now, 0); err == nil {
		t.Error("expected error for days=0")
	}
	if _, err := st.PurgeOlderThan(ctx, now, -3); err == nil {
		t.Error("expected error for negative days")
	}
	if _, err := st.PurgeOlderThan(ctx, 0, 7); err == nil {
		t.Error("expected error for non-positive now")
	}
	res, err = st.PurgeOlderThan(ctx, now, days)
	if err != nil {
		t.Fatalf("second PurgeOlderThan: %v", err)
	}
	if res.EventsDeleted != 0 || res.AuditDeleted != 0 || res.DecisionsDeleted != 0 {
		t.Errorf("second purge deleted %+v, want zero", res)
	}
	if n := countRows(`SELECT COUNT(*) FROM events`); n != 2 {
		t.Errorf("events after second purge = %d, want 2", n)
	}

	// A tiny retention window removes recently expired data as well.
	res, err = st.PurgeOlderThan(ctx, now, 1)
	if err != nil {
		t.Fatalf("PurgeOlderThan 1 day: %v", err)
	}
	if res.DecisionsDeleted != 1 {
		t.Errorf("1-day purge DecisionsDeleted = %d, want 1 (recent expired)", res.DecisionsDeleted)
	}
	if n := countRows(`SELECT COUNT(*) FROM decisions WHERE status = ?`, protocol.StatusActive); n != 1 {
		t.Errorf("active decision must never be purged, active count = %d", n)
	}
}

func TestWithTxRollbackOnPanic(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		_ = st.WithTx(ctx, func(tx *Tx) error {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO settings (key, value, updated_at) VALUES ('panic_key', 'v', ?)`, protocol.NowMS()); err != nil {
				t.Fatalf("insert in tx: %v", err)
			}
			panic("boom")
		})
	}()
	if _, err := st.GetSetting(ctx, "panic_key"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetSetting panic_key error = %v, want sql.ErrNoRows", err)
	}
	// Store remains usable after the rollback.
	if err := st.SetSetting(ctx, "after_panic", "ok"); err != nil {
		t.Fatalf("SetSetting after panic: %v", err)
	}
	if v, err := st.GetSetting(ctx, "after_panic"); err != nil || v != "ok" {
		t.Fatalf("GetSetting after_panic = %q, %v; want ok", v, err)
	}
}
