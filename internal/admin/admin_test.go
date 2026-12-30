package admin

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/authpolicy"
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

func TestFindAdminNoRows(t *testing.T) {
	ctx := context.Background()
	_, st := newTestStore(t)
	if _, found, err := FindAdmin(ctx, st, ""); err != nil || found {
		t.Fatalf("FindAdmin empty = (found=%v, err=%v), want (false, nil)", found, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := FindAdmin(ctx, st, ""); err == nil {
		t.Fatal("FindAdmin on closed store succeeded")
	}
}

func TestParseTokenTTL(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    int64
		wantErr bool
	}{
		{name: "hours", input: "24h", want: int64(24 * 3600 * 1e9)},
		{name: "days", input: "7d", want: int64(7 * 24 * 3600 * 1e9)},
		{name: "never case insensitive", input: " NEVER ", want: int64(store.NeverExpiresTokenTTL)},
		{name: "zero", input: "0s", wantErr: true},
		{name: "negative", input: "-1h", wantErr: true},
		{name: "garbage", input: "soon", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTokenTTL(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseTokenTTL(%q) = %v, want error", tc.input, got)
				}
				return
			}
			if err != nil || int64(got) != tc.want {
				t.Fatalf("ParseTokenTTL(%q) = %v, %v; want %d", tc.input, got, err, tc.want)
			}
		})
	}
}

func TestValidateNewPasswordRejectsAllPolicyErrors(t *testing.T) {
	if err := validateNewPassword(strings.Repeat("a", authpolicy.MinAdminPasswordLength)); err != nil {
		t.Fatalf("minimum password rejected: %v", err)
	}
	if err := validateNewPassword("short"); err == nil || !strings.Contains(err.Error(), strconv.Itoa(authpolicy.MinAdminPasswordLength)) {
		t.Fatalf("short password err = %v, want min length message", err)
	}
	if err := validateNewPassword(strings.Repeat("a", authpolicy.MaxAdminPasswordLength+1)); err == nil || !strings.Contains(err.Error(), strconv.Itoa(authpolicy.MaxAdminPasswordLength)) {
		t.Fatalf("long password err = %v, want max length message", err)
	}
	sentinel := errors.New("future complexity rule")
	err := localizePasswordError(sentinel)
	if err == nil || !errors.Is(err, sentinel) {
		t.Fatalf("localizePasswordError(unknown) = %v, want wrapped policy error", err)
	}
}

func TestPasswordPromptUsesPolicyMinimumLength(t *testing.T) {
	var prompts []string
	answers := []string{strings.Repeat("a", authpolicy.MinAdminPasswordLength), strings.Repeat("a", authpolicy.MinAdminPasswordLength)}
	var out bytes.Buffer
	opts := ResetPasswordOptions{
		Out:           &out,
		IsInteractive: func() bool { return false },
		ReadSecret: func(prompt string) (string, error) {
			prompts = append(prompts, prompt)
			answer := answers[0]
			answers = answers[1:]
			return answer, nil
		},
	}
	if _, err := promptNewPassword(opts, false, nil); err != nil {
		t.Fatalf("promptNewPassword: %v", err)
	}
	if len(prompts) == 0 {
		t.Fatal("no prompts recorded")
	}
	wantMin := strconv.Itoa(authpolicy.MinAdminPasswordLength)
	if !strings.Contains(prompts[0], wantMin) {
		t.Fatalf("first prompt = %q, want minimum length %s", prompts[0], wantMin)
	}
}

func TestShowMissingAdmin(t *testing.T) {
	ctx := context.Background()
	dbPath, _ := newTestStore(t)
	if err := Show(ctx, dbPath, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "数据库中还没有管理员") {
		t.Fatalf("Show empty db err = %v, want missing admin error", err)
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("Show should not remove db: %v", err)
	}
}

func TestParseTokenTTLRejectsOverflow(t *testing.T) {
	if _, err := ParseTokenTTL("200000d"); err == nil {
		t.Fatal("ParseTokenTTL overflow accepted, want error")
	}
}
