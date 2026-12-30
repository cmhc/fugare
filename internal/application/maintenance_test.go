package application

import (
	"context"
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestRunMaintenanceOnceValidation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	decisions := NewDecisionService(st, nil, &recordingLogger{})
	if _, err := RunMaintenanceOnce(context.Background(), nil, decisions, 1); err == nil {
		t.Fatal("RunMaintenanceOnce(nil store) expected error")
	}
	if _, err := RunMaintenanceOnce(context.Background(), st, nil, 1); err == nil {
		t.Fatal("RunMaintenanceOnce(nil decision service) expected error")
	}
	if _, err := RunMaintenanceOnce(context.Background(), st, decisions, 0); err == nil {
		t.Fatal("RunMaintenanceOnce(now=0) expected error")
	}
}

func TestRunMaintenanceOncePurgesOldRowsAndExpiredSessions(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, err := store.HashPassword("maintenance-test-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.CreateUser(ctx, "admin", hash); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		t.Fatalf("busy_timeout: %v", err)
	}

	now := time.Now().UnixMilli()
	old := now - (400 * 24 * time.Hour).Milliseconds()
	if _, err := raw.Exec(`INSERT INTO audit_log (ts, actor, action, target_type, target_id, detail, remote_ip) VALUES (?, 'admin', 'test.old', '', '', '', '')`, old); err != nil {
		t.Fatalf("insert old audit: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO audit_log (ts, actor, action, target_type, target_id, detail, remote_ip) VALUES (?, 'admin', 'test.new', '', '', '', '')`, now); err != nil {
		t.Fatalf("insert new audit: %v", err)
	}
	// Create a session for the bootstrapped admin and force it to be expired.
	adminID := ""
	if err := raw.QueryRow(`SELECT id FROM users ORDER BY created_at LIMIT 1`).Scan(&adminID); err != nil {
		t.Fatalf("select user: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES ('expired-session', ?, 'csrf', ?, ?)`, adminID, old, old); err != nil {
		t.Fatalf("insert expired session: %v", err)
	}

	res, err := RunMaintenanceOnce(ctx, st, NewDecisionService(st, nil, &recordingLogger{}), now)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if res.Purged.AuditDeleted != 1 {
		t.Fatalf("AuditDeleted = %d, want 1", res.Purged.AuditDeleted)
	}
	if res.SessionsDeleted != 1 {
		t.Fatalf("SessionsDeleted = %d, want 1", res.SessionsDeleted)
	}
	var remaining int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'test.old'`).Scan(&remaining); err != nil {
		t.Fatalf("count old audit: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("old audit rows remaining = %d, want 0", remaining)
	}
}

func TestRunMaintenanceOnceExpiresDecisions(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	now := time.Now().UnixMilli()
	svc := NewDecisionService(st, func() int64 { return now }, &recordingLogger{})
	for _, d := range []protocol.Decision{
		{
			ID: "dec-maint-expired", Scope: protocol.ScopeGlobal, IP: "203.0.113.70",
			Action: protocol.ActionBan, Reason: "expired", DurationSeconds: 60,
			ExpiresAt: now - 1, Status: protocol.StatusActive,
			Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: now - 61_000,
		},
		{
			ID: "dec-maint-active", Scope: protocol.ScopeGlobal, IP: "203.0.113.71",
			Action: protocol.ActionBan, Reason: "future", DurationSeconds: 60,
			ExpiresAt: now + 60_000, Status: protocol.StatusActive,
			Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: now,
		},
	} {
		if _, _, err := st.CreateDecision(ctx, d); err != nil {
			t.Fatalf("CreateDecision(%s): %v", d.ID, err)
		}
	}

	res, err := RunMaintenanceOnce(ctx, st, svc, now)
	if err != nil {
		t.Fatalf("RunMaintenanceOnce: %v", err)
	}
	if res.DecisionsExpired != 1 {
		t.Fatalf("DecisionsExpired = %d, want 1", res.DecisionsExpired)
	}
	expired, err := st.GetDecision(ctx, "dec-maint-expired")
	if err != nil || expired.Status != protocol.StatusExpired {
		t.Fatalf("expired decision = %+v, %v; want expired", expired, err)
	}
	active, err := st.GetDecision(ctx, "dec-maint-active")
	if err != nil || active.Status != protocol.StatusActive {
		t.Fatalf("future decision = %+v, %v; want active", active, err)
	}
	audits := auditEntriesFor(t, st, audit.AuditActionDecisionExpired, "dec-maint-expired")
	if len(audits) != 1 {
		t.Fatalf("decision.expired audits = %+v, want 1", audits)
	}
	if audits[0].Actor != "center" ||
		audits[0].Detail != "ip=203.0.113.70 scope=global expires_at="+strconv.FormatInt(now-1, 10) {
		t.Fatalf("decision.expired audit = %+v", audits[0])
	}

	res, err = RunMaintenanceOnce(ctx, st, svc, now)
	if err != nil {
		t.Fatalf("second RunMaintenanceOnce: %v", err)
	}
	if res.DecisionsExpired != 0 {
		t.Fatalf("second DecisionsExpired = %d, want 0", res.DecisionsExpired)
	}
	if got := auditEntriesFor(t, st, audit.AuditActionDecisionExpired, "dec-maint-expired"); len(got) != 1 {
		t.Fatalf("decision.expired audits after second pass = %d, want 1", len(got))
	}
}

func TestRunMaintenanceOnceExpiresDecisionsUnderSyncCoordinator(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	now := time.Now().UnixMilli()
	coord := NewSyncCoordinator()
	svc := NewDecisionService(st, func() int64 { return now }, &recordingLogger{}, coord)
	if _, _, err := st.CreateDecision(ctx, protocol.Decision{
		ID: "dec-maint-lock", Scope: protocol.ScopeGlobal, IP: "203.0.113.72",
		Action: protocol.ActionBan, Reason: "expired under lock", DurationSeconds: 60,
		ExpiresAt: now - 1, Status: protocol.StatusActive,
		Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: now - 61_000,
	}); err != nil {
		t.Fatalf("CreateDecision: %v", err)
	}

	coord.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := RunMaintenanceOnce(ctx, st, svc, now)
		done <- err
	}()
	select {
	case err := <-done:
		coord.Unlock()
		t.Fatalf("maintenance finished while sync coordinator was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if d, err := st.GetDecision(ctx, "dec-maint-lock"); err != nil || d.Status != protocol.StatusActive {
		coord.Unlock()
		t.Fatalf("decision changed while coordinator held = %+v, %v", d, err)
	}
	coord.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunMaintenanceOnce after unlock: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("maintenance did not finish after coordinator unlock")
	}
	if d, err := st.GetDecision(ctx, "dec-maint-lock"); err != nil || d.Status != protocol.StatusExpired {
		t.Fatalf("decision after maintenance = %+v, %v; want expired", d, err)
	}
}

func TestRunMaintenanceOnceIsolatesStepFailures(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	now := time.Now().UnixMilli()
	if err := st.SetSetting(ctx, store.SettingRetentionDays, "1"); err != nil {
		t.Fatalf("SetSetting retention_days: %v", err)
	}
	old := now - (400 * 24 * time.Hour).Milliseconds()
	if _, err := st.AppendAudit(ctx, store.AuditEntry{TS: old, Actor: "admin", Action: "test.old"}); err != nil {
		t.Fatalf("AppendAudit old: %v", err)
	}
	hash, err := store.HashPassword("maintenance-test-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.CreateUser(ctx, "admin", hash); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	admin, err := st.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		t.Fatalf("busy_timeout: %v", err)
	}
	if _, err := raw.Exec(`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES ('expired-session', ?, 'csrf', ?, ?)`, admin.ID, old, old); err != nil {
		t.Fatalf("insert expired session: %v", err)
	}

	// A failing decision service must not stop the retention purge or session
	// cleanup, and its error is returned joined with the pass result.
	failing := NewDecisionService(nil, nil, &recordingLogger{})
	res, err := RunMaintenanceOnce(ctx, st, failing, now)
	if err == nil {
		t.Fatal("RunMaintenanceOnce with failing decision service expected error")
	}
	if res.Purged.AuditDeleted != 1 {
		t.Fatalf("AuditDeleted = %d, want 1 despite expiry failure", res.Purged.AuditDeleted)
	}
	if res.SessionsDeleted != 1 {
		t.Fatalf("SessionsDeleted = %d, want 1 despite expiry failure", res.SessionsDeleted)
	}
}
