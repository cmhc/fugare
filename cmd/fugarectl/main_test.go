package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/store"
)

func newTestStore(t *testing.T) (string, *store.Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fugare-center.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return path, st
}

func seedTestAdmin(t *testing.T, st *store.Store, username, password string) store.User {
	t.Helper()
	hash, err := store.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := st.CreateUser(context.Background(), username, hash)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return user
}

func TestPasswdResetsExistingAdminAndInvalidatesSessions(t *testing.T) {
	ctx := context.Background()
	dbPath, st := newTestStore(t)
	boot := seedTestAdmin(t, st, "admin", "old-password")
	session, _, err := st.CreateSession(ctx, boot.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	var out, errOut bytes.Buffer
	stdin := strings.NewReader("new-password\r\nnew-password\r\n")
	if err := run(ctx, []string{"passwd", "--db", dbPath}, stdin, &out, &errOut); err != nil {
		t.Fatalf("run passwd: %v (stderr: %s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "已更新管理员") {
		t.Fatalf("stdout = %q, want success message", out.String())
	}
	if strings.Contains(out.String(), "new-password") {
		t.Fatalf("stdout leaks password: %q", out.String())
	}
	if _, err := st.Authenticate(ctx, "admin", "new-password"); err != nil {
		t.Fatalf("Authenticate with new password: %v", err)
	}
	if _, err := st.Authenticate(ctx, "admin", "old-password"); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate with old password err = %v, want ErrInvalidCredentials", err)
	}
	if _, err := st.GetSession(ctx, session); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("session after reset err = %v, want ErrSessionInvalid", err)
	}

	entries, err := st.ListAudit(ctx, store.AuditFilter{Action: audit.AuditActionPasswordReset})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].Actor != audit.AuditActorCLI || entries[0].TargetType != audit.AuditTargetUser || entries[0].TargetID != boot.ID {
		t.Fatalf("audit entry = %+v", entries[0])
	}
	if strings.Contains(entries[0].Detail, "new-password") {
		t.Fatalf("audit detail leaks password: %q", entries[0].Detail)
	}
}

func TestPasswdImproperInput(t *testing.T) {
	ctx := context.Background()
	dbPath, st := newTestStore(t)
	seedTestAdmin(t, st, "admin", "old-password")

	cases := []struct {
		name    string
		stdin   string
		args    []string
		wantSub string
	}{
		{name: "mismatch", stdin: "new-password\nother-password\n", wantSub: "不一致"},
		{name: "too short", stdin: "short\n", wantSub: "至少需要 8 个字符"},
		{name: "same as current", stdin: "old-password\n", wantSub: "不能与当前密码相同"},
		{name: "unknown username", stdin: "", args: []string{"--username", "nobody"}, wantSub: "不存在"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"passwd", "--db", dbPath}, tc.args...)
			var out, errOut bytes.Buffer
			err := run(ctx, args, strings.NewReader(tc.stdin), &out, &errOut)
			if err == nil {
				t.Fatalf("run passwd succeeded, want error containing %q", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
	if _, err := st.Authenticate(ctx, "admin", "old-password"); err != nil {
		t.Fatalf("old password should still work: %v", err)
	}
}

func TestPasswdCreatesAdminWhenDatabaseHasNone(t *testing.T) {
	ctx := context.Background()
	dbPath, st := newTestStore(t)

	var out, errOut bytes.Buffer
	stdin := strings.NewReader("first-password\nfirst-password\n")
	if err := run(ctx, []string{"passwd", "--db", dbPath}, stdin, &out, &errOut); err != nil {
		t.Fatalf("run passwd: %v (stderr: %s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "已创建管理员") {
		t.Fatalf("stdout = %q, want created message", out.String())
	}
	if _, err := st.Authenticate(ctx, "admin", "first-password"); err != nil {
		t.Fatalf("Authenticate new admin: %v", err)
	}
}

func TestPasswdRefusesMissingDatabaseUnlessCreate(t *testing.T) {
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "missing.db")

	var out, errOut bytes.Buffer
	err := run(ctx, []string{"passwd", "--db", missing}, strings.NewReader("new-password\nnew-password\n"), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "数据库文件不存在") {
		t.Fatalf("passwd on missing db err = %v, want missing database error", err)
	}
	if _, statErr := os.Stat(missing); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missing db was created: stat err = %v", statErr)
	}

	out.Reset()
	errOut.Reset()
	err = run(ctx, []string{"show", "--db", missing}, strings.NewReader(""), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "数据库文件不存在") {
		t.Fatalf("show on missing db err = %v, want missing database error", err)
	}
	if _, statErr := os.Stat(missing); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("show created database: stat err = %v", statErr)
	}

	out.Reset()
	errOut.Reset()
	err = run(ctx, []string{"passwd", "--db", missing, "--create"}, strings.NewReader("first-password\nfirst-password\n"), &out, &errOut)
	if err != nil {
		t.Fatalf("passwd --create: %v (stderr: %s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "已创建管理员") {
		t.Fatalf("stdout = %q, want created message", out.String())
	}
	st, err := store.Open(missing)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.Authenticate(ctx, "admin", "first-password"); err != nil {
		t.Fatalf("Authenticate created admin: %v", err)
	}
}

func TestPasswdUsernameFlag(t *testing.T) {
	ctx := context.Background()
	dbPath, st := newTestStore(t)
	seedTestAdmin(t, st, "rootuser", "old-password")

	var out, errOut bytes.Buffer
	stdin := strings.NewReader("new-password\nnew-password\n")
	if err := run(ctx, []string{"--db", dbPath, "passwd", "--username", "rootuser"}, stdin, &out, &errOut); err != nil {
		t.Fatalf("run passwd: %v (stderr: %s)", err, errOut.String())
	}
	if _, err := st.Authenticate(ctx, "rootuser", "new-password"); err != nil {
		t.Fatalf("Authenticate rootuser: %v", err)
	}
}

func TestShowAndMenu(t *testing.T) {
	ctx := context.Background()
	dbPath, st := newTestStore(t)
	seedTestAdmin(t, st, "admin", "old-password")

	var out, errOut bytes.Buffer
	if err := run(ctx, []string{"show", "--db", dbPath}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("run show: %v", err)
	}
	if !strings.Contains(out.String(), "admin") || !strings.Contains(out.String(), dbPath) {
		t.Fatalf("show output = %q", out.String())
	}

	out.Reset()
	errOut.Reset()
	// Menu: view account, reset password, then quit.
	stdin := strings.NewReader("2\n1\nnew-password\nnew-password\n3\n")
	if err := run(ctx, []string{"menu", "--db", dbPath}, stdin, &out, &errOut); err != nil {
		t.Fatalf("run menu: %v (stderr: %s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "fugare 管理工具") || !strings.Contains(out.String(), "已更新管理员") {
		t.Fatalf("menu output = %q", out.String())
	}
	if _, err := st.Authenticate(ctx, "admin", "new-password"); err != nil {
		t.Fatalf("Authenticate after menu reset: %v", err)
	}
}

func TestTokenCreateRawIsUsableAndAudited(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "fugare-center.db")

	var out, errOut bytes.Buffer
	if err := run(ctx, []string{"token", "create", "--db", dbPath, "--create", "--ttl", "never", "--raw"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("run token create: %v (stderr: %s)", err, errOut.String())
	}
	token := strings.TrimSpace(out.String())
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		t.Fatalf("raw output = %q, want a single token", out.String())
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	res, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{Token: token, Hostname: "local", Version: "test"})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	if res.Server.ID == "" || res.AgentToken == "" {
		t.Fatalf("enroll result = %+v", res)
	}

	entries, err := st.ListAudit(ctx, store.AuditFilter{Action: audit.AuditActionEnrollmentTokenCreate})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(entries))
	}
	if entries[0].Actor != audit.AuditActorCLI || entries[0].TargetType != audit.AuditTargetEnrollmentToken {
		t.Fatalf("audit entry = %+v", entries[0])
	}
}

func TestTokenCreateRequiresExistingDatabase(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "missing.db")

	var out, errOut bytes.Buffer
	err := run(ctx, []string{"token", "create", "--db", dbPath}, strings.NewReader(""), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "数据库文件不存在") {
		t.Fatalf("run token create err = %v, want missing database error", err)
	}
	if _, statErr := os.Stat(dbPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("database was created without --create: %v", statErr)
	}
}
