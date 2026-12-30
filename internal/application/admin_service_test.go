package application

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/store"
)

const (
	adminTestActor    = "admin-actor"
	adminTestRemoteIP = "203.0.113.40"
	adminTestPassword = "initial-admin-password"
)

func seedAdminUser(t *testing.T, st *store.Store) store.User {
	t.Helper()
	hash, err := store.HashPassword(adminTestPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := st.CreateUser(context.Background(), "admin", hash)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return user
}

func TestAdminServiceChangePasswordSuccess(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	user := seedAdminUser(t, st)
	svc := NewAdminService(st, &recordingLogger{})

	token1, _, err := st.CreateSession(ctx, user.ID)
	if err != nil {
		t.Fatalf("CreateSession first: %v", err)
	}
	token2, _, err := st.CreateSession(ctx, user.ID)
	if err != nil {
		t.Fatalf("CreateSession second: %v", err)
	}

	newPassword := "new-admin-password-456"
	err = svc.ChangePassword(ctx, ChangePasswordInput{
		UserID:          user.ID,
		CurrentPassword: adminTestPassword,
		NewPassword:     newPassword,
		Actor:           adminTestActor,
		RemoteIP:        adminTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}

	// Password is updated and old password no longer authenticates.
	if _, err := st.Authenticate(ctx, "admin", newPassword); err != nil {
		t.Fatalf("Authenticate with new password: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", adminTestPassword); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate with old password error = %v, want ErrInvalidCredentials", err)
	}

	// Every session of the user is invalidated.
	for name, token := range map[string]string{"first": token1, "second": token2} {
		if _, err := st.GetSession(ctx, token); !errors.Is(err, store.ErrSessionInvalid) {
			t.Fatalf("%s session after password change error = %v, want ErrSessionInvalid", name, err)
		}
	}

	// Audit entry matches the contract exactly.
	entries := auditEntriesFor(t, st, audit.AuditActionPasswordChange, user.ID)
	if len(entries) != 1 {
		t.Fatalf("auth.password_change audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Action != "auth.password_change" || audit.AuditActionPasswordChange != "auth.password_change" {
		t.Fatalf("audit action = %q, want %q", entry.Action, "auth.password_change")
	}
	if audit.AuditTargetUser != "user" || entry.TargetType != "user" {
		t.Fatalf("audit target_type = %q, want %q", entry.TargetType, "user")
	}
	if entry.TargetID != user.ID {
		t.Fatalf("audit target_id = %q, want %q", entry.TargetID, user.ID)
	}
	if entry.Detail != "administrator password changed" {
		t.Fatalf("audit detail = %q, want %q", entry.Detail, "administrator password changed")
	}
	if entry.Actor != adminTestActor || entry.RemoteIP != adminTestRemoteIP {
		t.Fatalf("audit actor/remote_ip = %q/%q, want %q/%q", entry.Actor, entry.RemoteIP, adminTestActor, adminTestRemoteIP)
	}
	if strings.Contains(entry.Detail, adminTestPassword) || strings.Contains(entry.Detail, newPassword) {
		t.Fatalf("audit detail leaks password material: %q", entry.Detail)
	}
	if legacy := auditEntriesFor(t, st, "password.change", ""); len(legacy) != 0 {
		t.Fatalf("legacy password.change audit entries = %+v, want none", legacy)
	}
}

func TestAdminServiceChangePasswordValidation(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	user := seedAdminUser(t, st)
	svc := NewAdminService(st, &recordingLogger{})
	token, _, err := st.CreateSession(ctx, user.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	cases := []struct {
		name      string
		current   string
		newPwd    string
		wantInMsg string
	}{
		{"missing fields", "", "", "current_password and new_password are required"},
		{"missing current password", "", "new-admin-password", "current_password and new_password are required"},
		{"missing new password", adminTestPassword, "", "current_password and new_password are required"},
		{"short new password", adminTestPassword, "short", "new_password must be at least 8 characters"},
		{"too long new password", adminTestPassword, strings.Repeat("a", MaxAdminPasswordLength+1), "new_password must be at most 256 characters"},
		{"same password", adminTestPassword, adminTestPassword, "new_password must differ from current_password"},
	}
	for _, tc := range cases {
		err := svc.ChangePassword(ctx, ChangePasswordInput{
			UserID:          user.ID,
			CurrentPassword: tc.current,
			NewPassword:     tc.newPwd,
			Actor:           adminTestActor,
			RemoteIP:        adminTestRemoteIP,
		})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: error = %v, want ErrValidation", tc.name, err)
		}
		if err.Error() != tc.wantInMsg {
			t.Fatalf("%s: message = %q, want %q", tc.name, err.Error(), tc.wantInMsg)
		}
	}

	// Wrong current password returns current-password-invalid and writes
	// nothing.
	wrongErr := svc.ChangePassword(ctx, ChangePasswordInput{
		UserID:          user.ID,
		CurrentPassword: "not-the-current-password",
		NewPassword:     "new-admin-password-456",
		Actor:           adminTestActor,
		RemoteIP:        adminTestRemoteIP,
	})
	if !errors.Is(wrongErr, ErrCurrentPasswordInvalid) {
		t.Fatalf("wrong current password error = %v, want ErrCurrentPasswordInvalid", wrongErr)
	}
	if wrongErr.Error() != "current password is incorrect" {
		t.Fatalf("wrong current password message = %q, want %q", wrongErr.Error(), "current password is incorrect")
	}
	if !errors.Is(wrongErr, store.ErrInvalidCredentials) {
		t.Fatalf("wrong current password error = %v, want store.ErrInvalidCredentials in chain", wrongErr)
	}

	// Rune-count validation accepts an 8-rune non-ASCII password, so that
	// request reaches current-password verification instead of validation.
	runeErr := svc.ChangePassword(ctx, ChangePasswordInput{
		UserID:          user.ID,
		CurrentPassword: "not-the-current-password",
		NewPassword:     strings.Repeat("密", MinAdminPasswordLength),
		Actor:           adminTestActor,
		RemoteIP:        adminTestRemoteIP,
	})
	if errors.Is(runeErr, ErrValidation) || !errors.Is(runeErr, ErrCurrentPasswordInvalid) {
		t.Fatalf("8-rune password error = %v, want ErrCurrentPasswordInvalid without validation error", runeErr)
	}

	// No audit entries and no state changes after all failures.
	if entries := auditEntriesFor(t, st, audit.AuditActionPasswordChange, ""); len(entries) != 0 {
		t.Fatalf("auth.password_change audit entries after failures = %+v, want none", entries)
	}
	if _, err := st.GetSession(ctx, token); err != nil {
		t.Fatalf("session after failed password changes: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", adminTestPassword); err != nil {
		t.Fatalf("old password after failed password changes: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", "new-admin-password-456"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("new password after failed password changes error = %v, want ErrInvalidCredentials", err)
	}

	// Missing user IDs return not-found without audit.
	for _, id := range []string{"missing-user", "   "} {
		err := svc.ChangePassword(ctx, ChangePasswordInput{
			UserID:          id,
			CurrentPassword: adminTestPassword,
			NewPassword:     "new-admin-password-456",
			Actor:           adminTestActor,
			RemoteIP:        adminTestRemoteIP,
		})
		if !errors.Is(err, ErrNotFound) || !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("ChangePassword missing user %q error = %v, want ErrNotFound wrapping sql.ErrNoRows", id, err)
		}
	}
}

func TestAdminPasswordResetUsesApplicationService(t *testing.T) {
	ctx := context.Background()

	// Existing user reset: AdminService updates the hash, invalidates sessions,
	// and writes the password_reset audit entry in one transaction.
	st, dbPath := newApplicationTestStore(t)
	user := seedAdminUser(t, st)
	sessionToken, _, err := st.CreateSession(ctx, user.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	const resetPassword = "reset-admin-password"
	adminSvc := NewAdminService(st, &recordingLogger{})
	if err := adminSvc.ResetPassword(ctx, ResetAdminPasswordInput{
		UserID:   user.ID,
		Password: resetPassword,
		Actor:    audit.AuditActorCLI,
	}); err != nil {
		t.Fatalf("ResetPassword existing user: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", resetPassword); err != nil {
		t.Fatalf("Authenticate with reset password: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", adminTestPassword); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate with old password error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := st.GetSession(ctx, sessionToken); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("session after reset error = %v, want ErrSessionInvalid", err)
	}
	entries := auditEntriesFor(t, st, audit.AuditActionPasswordReset, user.ID)
	if len(entries) != 1 {
		t.Fatalf("auth.password_reset audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Action != "auth.password_reset" || entry.TargetType != audit.AuditTargetUser ||
		entry.TargetID != user.ID || entry.Actor != audit.AuditActorCLI ||
		entry.RemoteIP != "" || entry.Detail != "管理员密码通过 fugarectl 重置" {
		t.Fatalf("password_reset audit entry = %+v", entry)
	}
	if strings.Contains(entry.Detail, resetPassword) {
		t.Fatalf("audit detail leaks password material: %q", entry.Detail)
	}

	// Missing users return not-found without an audit entry.
	if err := adminSvc.ResetPassword(ctx, ResetAdminPasswordInput{
		UserID:   "missing-user",
		Password: resetPassword,
		Actor:    audit.AuditActorCLI,
	}); !errors.Is(err, ErrNotFound) || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("ResetPassword missing user error = %v, want ErrNotFound wrapping sql.ErrNoRows", err)
	}

	// Audit failure rolls back the existing user's password change.
	restore := hideAuditLog(t, dbPath)
	failedErr := adminSvc.ResetPassword(ctx, ResetAdminPasswordInput{
		UserID:   user.ID,
		Password: "failed-reset-password",
		Actor:    audit.AuditActorCLI,
	})
	restore()
	if !errors.Is(failedErr, ErrInternal) {
		t.Fatalf("ResetPassword with audit failure error = %v, want ErrInternal", failedErr)
	}
	if _, err := st.Authenticate(ctx, "admin", resetPassword); err != nil {
		t.Fatalf("password after failed reset audit: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", "failed-reset-password"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("failed reset password accepted, error = %v", err)
	}
	if got := auditEntriesFor(t, st, audit.AuditActionPasswordReset, user.ID); len(got) != 1 {
		t.Fatalf("auth.password_reset audit entries after failure = %d, want 1", len(got))
	}

	// Bootstrap creating the first administrator writes the audit entry in the
	// same transaction.
	stCreate, _ := newApplicationTestStore(t)
	bootstrapSvc := NewAdminBootstrapService(stCreate, &recordingLogger{})
	created, err := bootstrapSvc.ResetPassword(ctx, AdminBootstrapResetInput{
		Username: "admin",
		Password: "bootstrap-password",
		Actor:    audit.AuditActorCLI,
	})
	if err != nil {
		t.Fatalf("Bootstrap ResetPassword create: %v", err)
	}
	if !created.Created || created.User.ID == "" || created.User.Username != "admin" {
		t.Fatalf("bootstrap create result = %+v", created)
	}
	if ok, err := store.VerifyPassword(created.User.PasswordHash, "bootstrap-password"); err != nil || !ok {
		t.Fatalf("bootstrap password hash verifies = %v, %v; want true, nil", ok, err)
	}
	if _, err := stCreate.Authenticate(ctx, "admin", "bootstrap-password"); err != nil {
		t.Fatalf("Authenticate bootstrapped password: %v", err)
	}
	createdEntries := auditEntriesFor(t, stCreate, audit.AuditActionPasswordReset, created.User.ID)
	if len(createdEntries) != 1 || createdEntries[0].Actor != audit.AuditActorCLI ||
		createdEntries[0].TargetType != audit.AuditTargetUser ||
		createdEntries[0].Detail != "管理员密码通过 fugarectl 重置" {
		t.Fatalf("bootstrap create audit entries = %+v", createdEntries)
	}

	// Bootstrap race path: another process created the administrator before the
	// reset transaction. That account is reset and audited as existing.
	stRace, _ := newApplicationTestStore(t)
	raceHash, err := store.HashPassword("concurrent-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	concurrent, err := stRace.CreateUser(ctx, "root", raceHash)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	raceSession, _, err := stRace.CreateSession(ctx, concurrent.ID)
	if err != nil {
		t.Fatalf("CreateSession race: %v", err)
	}
	raceSvc := NewAdminBootstrapService(stRace, &recordingLogger{})
	raced, err := raceSvc.ResetPassword(ctx, AdminBootstrapResetInput{
		Username: "other-admin",
		Password: "race-password",
		Actor:    audit.AuditActorCLI,
	})
	if err != nil {
		t.Fatalf("Bootstrap ResetPassword race: %v", err)
	}
	if raced.Created || raced.User.ID != concurrent.ID || raced.User.Username != "root" {
		t.Fatalf("bootstrap race result = %+v, want existing root user unchanged", raced)
	}
	if ok, err := store.VerifyPassword(raced.User.PasswordHash, "race-password"); err != nil || !ok {
		t.Fatalf("bootstrap race returned hash verifies = %v, %v; want true, nil", ok, err)
	}
	if _, err := stRace.Authenticate(ctx, "root", "race-password"); err != nil {
		t.Fatalf("Authenticate race reset password: %v", err)
	}
	if _, err := stRace.Authenticate(ctx, "root", "concurrent-password"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate old concurrent password error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := stRace.GetSession(ctx, raceSession); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("race session after reset error = %v, want ErrSessionInvalid", err)
	}
	if _, err := stRace.GetUserByUsername(ctx, "other-admin"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetUserByUsername(other-admin) error = %v, want sql.ErrNoRows", err)
	}
	first, err := stRace.GetFirstUser(ctx)
	if err != nil || first.ID != concurrent.ID {
		t.Fatalf("GetFirstUser after bootstrap race = %+v, %v; want concurrent admin", first, err)
	}
	raceEntries := auditEntriesFor(t, stRace, audit.AuditActionPasswordReset, concurrent.ID)
	if len(raceEntries) != 1 || raceEntries[0].Actor != audit.AuditActorCLI ||
		raceEntries[0].TargetType != audit.AuditTargetUser ||
		raceEntries[0].Detail != "管理员密码通过 fugarectl 重置" {
		t.Fatalf("bootstrap race audit entries = %+v", raceEntries)
	}

	// Audit failure rolls back first-administrator creation.
	stFail, dbFail := newApplicationTestStore(t)
	failSvc := NewAdminBootstrapService(stFail, &recordingLogger{})
	restoreBootstrap := hideAuditLog(t, dbFail)
	_, failErr := failSvc.ResetPassword(ctx, AdminBootstrapResetInput{
		Username: "admin",
		Password: "bootstrap-fail-password",
		Actor:    audit.AuditActorCLI,
	})
	restoreBootstrap()
	if !errors.Is(failErr, ErrInternal) {
		t.Fatalf("Bootstrap ResetPassword with audit failure error = %v, want ErrInternal", failErr)
	}
	if _, err := stFail.GetFirstUser(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetFirstUser after failed bootstrap audit error = %v, want sql.ErrNoRows", err)
	}
}

func TestAdminServiceChangePasswordAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	user := seedAdminUser(t, st)
	svc := NewAdminService(st, &recordingLogger{})
	token, _, err := st.CreateSession(ctx, user.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	before, err := st.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID before: %v", err)
	}

	restore := hideAuditLog(t, dbPath)
	changeErr := svc.ChangePassword(ctx, ChangePasswordInput{
		UserID:          user.ID,
		CurrentPassword: adminTestPassword,
		NewPassword:     "new-admin-password-456",
		Actor:           adminTestActor,
		RemoteIP:        adminTestRemoteIP,
	})
	restore()

	if !errors.Is(changeErr, ErrInternal) {
		t.Fatalf("ChangePassword with audit failure error = %v, want ErrInternal", changeErr)
	}

	// Password hash and session must be untouched after rollback.
	after, err := st.GetUserByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("GetUserByID after: %v", err)
	}
	if after.PasswordHash != before.PasswordHash {
		t.Fatalf("password hash changed despite audit failure")
	}
	if _, err := st.GetSession(ctx, token); err != nil {
		t.Fatalf("session after audit failure rollback: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", adminTestPassword); err != nil {
		t.Fatalf("old password after audit failure rollback: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", "new-admin-password-456"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("new password after audit failure rollback error = %v, want ErrInvalidCredentials", err)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionPasswordChange, user.ID); len(entries) != 0 {
		t.Fatalf("auth.password_change audit entries after failed audit = %+v, want none", entries)
	}
}
