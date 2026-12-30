package application

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/store"
)

func TestAdminBootstrap(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	svc := NewAdminBootstrapService(st, &recordingLogger{})

	// First bootstrap with an empty password generates a random one shown once.
	res, err := svc.BootstrapAdmin(ctx, "", "", nil)
	if err != nil {
		t.Fatalf("BootstrapAdmin generated: %v", err)
	}
	if !res.Created {
		t.Fatal("first bootstrap should create the admin")
	}
	if res.GeneratedPassword == "" {
		t.Fatal("generated password must be returned on first creation")
	}
	if res.User.Username != "admin" {
		t.Fatalf("default username = %q, want admin", res.User.Username)
	}
	if res.User.ID == "" || res.User.CreatedAt <= 0 {
		t.Fatalf("user = %+v, want id and created_at", res.User)
	}
	if !strings.HasPrefix(res.User.PasswordHash, "$argon2id$") {
		t.Fatalf("password hash = %q, want argon2id", res.User.PasswordHash)
	}
	if ok, err := store.VerifyPassword(res.User.PasswordHash, res.GeneratedPassword); err != nil || !ok {
		t.Fatalf("generated password does not verify: %v, %v", ok, err)
	}
	storedUser, err := st.GetUserByID(ctx, res.User.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if storedUser.PasswordHash != res.User.PasswordHash || strings.Contains(storedUser.PasswordHash, res.GeneratedPassword) {
		t.Fatal("database must store the argon2id hash, not the plaintext password")
	}

	// Authentication succeeds only with the right password.
	user, err := st.Authenticate(ctx, "admin", res.GeneratedPassword)
	if err != nil || user.ID != res.User.ID {
		t.Fatalf("Authenticate generated password = %+v, %v", user, err)
	}
	if _, err := st.Authenticate(ctx, "admin", "wrong"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate wrong password error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := st.Authenticate(ctx, "nobody", res.GeneratedPassword); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate unknown user error = %v, want ErrInvalidCredentials", err)
	}
	if _, err := st.Authenticate(ctx, "", ""); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate empty credentials error = %v, want ErrInvalidCredentials", err)
	}

	// Second bootstrap does not create another admin or change the password.
	again, err := svc.BootstrapAdmin(ctx, "root", "other-password", nil)
	if err != nil {
		t.Fatalf("second BootstrapAdmin: %v", err)
	}
	if again.Created || again.GeneratedPassword != "" || again.User.ID != res.User.ID {
		t.Fatalf("second BootstrapAdmin = %+v, want existing user unchanged", again)
	}
	if _, err := st.Authenticate(ctx, "admin", res.GeneratedPassword); err != nil {
		t.Fatalf("original password stopped working: %v", err)
	}
	if _, err := st.Authenticate(ctx, "root", "other-password"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("second bootstrap password should not be accepted, err = %v", err)
	}

	// User lookups.
	byID, err := st.GetUserByID(ctx, res.User.ID)
	if err != nil || byID.ID != res.User.ID || byID.PasswordHash != res.User.PasswordHash {
		t.Fatalf("GetUserByID = %+v, %v", byID, err)
	}
	byName, err := st.GetUserByUsername(ctx, "admin")
	if err != nil || byName.ID != res.User.ID {
		t.Fatalf("GetUserByUsername = %+v, %v", byName, err)
	}
	if _, err := st.GetUserByID(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetUserByID missing error = %v, want sql.ErrNoRows", err)
	}
	if _, err := st.GetUserByUsername(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetUserByUsername missing error = %v, want sql.ErrNoRows", err)
	}

	// Changing the password invalidates existing sessions.
	sessionToken, _, err := st.CreateSession(ctx, res.User.ID)
	if err != nil {
		t.Fatalf("CreateSession before password update: %v", err)
	}
	if err := st.UpdateUserPassword(ctx, res.User.ID, "new-password"); err != nil {
		t.Fatalf("UpdateUserPassword: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", res.GeneratedPassword); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("old password still accepted after update: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", "new-password"); err != nil {
		t.Fatalf("new password not accepted: %v", err)
	}
	if _, err := st.GetSession(ctx, sessionToken); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("session after password update error = %v, want ErrSessionInvalid", err)
	}
	if err := st.UpdateUserPassword(ctx, "missing-user", "pw"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateUserPassword missing user error = %v, want sql.ErrNoRows", err)
	}
	if err := st.UpdateUserPassword(ctx, res.User.ID, ""); err == nil {
		t.Fatal("UpdateUserPassword empty password: expected error")
	}

	// The admin survives reopening the database and is not recreated.
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatalf("reopen Open: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Errorf("Close reopened: %v", err)
		}
	}()
	reopenedRes, err := NewAdminBootstrapService(reopened, nil).BootstrapAdmin(ctx, "", "ignored", nil)
	if err != nil {
		t.Fatalf("BootstrapAdmin after reopen: %v", err)
	}
	if reopenedRes.Created || reopenedRes.User.ID != res.User.ID || reopenedRes.GeneratedPassword != "" {
		t.Fatalf("BootstrapAdmin after reopen = %+v, want existing user", reopenedRes)
	}
	if _, err := reopened.Authenticate(ctx, "admin", "new-password"); err != nil {
		t.Fatalf("Authenticate after reopen: %v", err)
	}

	// Explicit initial password is used as-is and not echoed back.
	other := NewAdminBootstrapService(newAdminBootstrapTestStore(t), nil)
	provided, err := other.BootstrapAdmin(ctx, "root", "provided-secret", nil)
	if err != nil {
		t.Fatalf("BootstrapAdmin provided password: %v", err)
	}
	if !provided.Created || provided.GeneratedPassword != "" || provided.User.Username != "root" {
		t.Fatalf("BootstrapAdmin provided = %+v", provided)
	}
	providedAgain, err := other.BootstrapAdmin(ctx, "", "", nil)
	if err != nil {
		t.Fatalf("BootstrapAdmin provided again: %v", err)
	}
	if providedAgain.Created || providedAgain.User.ID != provided.User.ID || providedAgain.GeneratedPassword != "" {
		t.Fatalf("BootstrapAdmin provided again = %+v", providedAgain)
	}
}

func newAdminBootstrapTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	return st
}

func TestAdminBootstrapFromEnv(t *testing.T) {
	ctx := context.Background()

	// Unset credentials generate a random password that is printed once and
	// the account default username is "admin".
	st := newAdminBootstrapTestStore(t)
	t.Setenv(AdminUsernameEnv, "")
	t.Setenv(AdminPasswordEnv, "")
	var generated bytes.Buffer
	svc := NewAdminBootstrapService(st, &recordingLogger{})
	res, err := svc.BootstrapAdminFromEnv(ctx, &generated)
	if err != nil {
		t.Fatalf("BootstrapAdminFromEnv generated: %v", err)
	}
	if !res.Created || res.GeneratedPassword == "" || res.User.Username != "admin" {
		t.Fatalf("generated env result = %+v, want created admin with generated password", res)
	}
	out := generated.String()
	if !strings.Contains(out, res.GeneratedPassword) ||
		!strings.Contains(out, "save this password now; it will not be shown again") {
		t.Fatalf("generated password output = %q", out)
	}
	if _, err := st.Authenticate(ctx, "admin", res.GeneratedPassword); err != nil {
		t.Fatalf("Authenticate generated env password: %v", err)
	}

	// A second call is a no-op and prints nothing.
	var second bytes.Buffer
	again, err := svc.BootstrapAdminFromEnv(ctx, &second)
	if err != nil {
		t.Fatalf("BootstrapAdminFromEnv second: %v", err)
	}
	if again.Created || again.GeneratedPassword != "" || again.User.ID != res.User.ID {
		t.Fatalf("second env bootstrap = %+v, want existing admin", again)
	}
	if second.Len() != 0 {
		t.Fatalf("second env bootstrap printed output: %q", second.String())
	}

	// Explicit environment credentials seed the account and never print the
	// provided password.
	st2 := newAdminBootstrapTestStore(t)
	t.Setenv(AdminUsernameEnv, "  root  ")
	t.Setenv(AdminPasswordEnv, "from-env-password")
	var envOut bytes.Buffer
	envRes, err := NewAdminBootstrapService(st2, nil).BootstrapAdminFromEnv(ctx, &envOut)
	if err != nil {
		t.Fatalf("BootstrapAdminFromEnv env: %v", err)
	}
	if !envRes.Created || envRes.GeneratedPassword != "" || envRes.User.Username != "root" {
		t.Fatalf("env bootstrap result = %+v, want created root without generated password", envRes)
	}
	if strings.Contains(envOut.String(), "from-env-password") {
		t.Fatalf("env-provided password must not be printed: %q", envOut.String())
	}
	if !strings.Contains(envOut.String(), AdminPasswordEnv) {
		t.Fatalf("env bootstrap output = %q, want reference to %s", envOut.String(), AdminPasswordEnv)
	}
	if _, err := st2.Authenticate(ctx, "root", "from-env-password"); err != nil {
		t.Fatalf("Authenticate with env password: %v", err)
	}
}
