package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/authpolicy"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestLoginRequiresCaptcha(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())

	// Missing captcha fields are rejected before checking credentials.
	missing := doRequest(t, h, http.MethodPost, "/api/auth/login", map[string]string{
		"username": testAdminUser,
		"password": testAdminPass,
	}, nil, nil)
	if missing.Code != http.StatusBadRequest {
		t.Fatalf("login without captcha status = %d, want 400; body = %s", missing.Code, missing.Body.String())
	}
	if errResp := decodeError(t, missing); errResp.Error.Code != protocol.ErrCodeCaptchaInvalid {
		t.Fatalf("login without captcha error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCaptchaInvalid)
	}
	if len(missing.Result().Cookies()) != 0 {
		t.Fatal("login without captcha must not set a session cookie")
	}

	// A wrong answer is rejected and does not issue a session.
	wrongID, _ := fetchTestCaptcha(t, h)
	wrong := doRequest(t, h, http.MethodPost, "/api/auth/login", map[string]string{
		"username":     testAdminUser,
		"password":     testAdminPass,
		"captcha_id":   wrongID,
		"captcha_code": "WRONG",
	}, nil, nil)
	if wrong.Code != http.StatusBadRequest {
		t.Fatalf("login with wrong captcha status = %d, want 400; body = %s", wrong.Code, wrong.Body.String())
	}
	if errResp := decodeError(t, wrong); errResp.Error.Code != protocol.ErrCodeCaptchaInvalid {
		t.Fatalf("wrong captcha error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCaptchaInvalid)
	}
	if len(wrong.Result().Cookies()) != 0 {
		t.Fatal("wrong captcha must not set a session cookie")
	}

	// A valid captcha is consumed even when the password is wrong, so it
	// cannot be reused to keep guessing.
	reuseID, _ := fetchTestCaptcha(t, h)
	badPassword := doRequest(t, h, http.MethodPost, "/api/auth/login", map[string]string{
		"username":     testAdminUser,
		"password":     "wrong-password",
		"captcha_id":   reuseID,
		"captcha_code": testCaptchaCode,
	}, nil, nil)
	if badPassword.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password with captcha status = %d, want 401; body = %s", badPassword.Code, badPassword.Body.String())
	}
	replayAfterWrongPassword := doRequest(t, h, http.MethodPost, "/api/auth/login", map[string]string{
		"username":     testAdminUser,
		"password":     testAdminPass,
		"captcha_id":   reuseID,
		"captcha_code": testCaptchaCode,
	}, nil, nil)
	if replayAfterWrongPassword.Code != http.StatusBadRequest {
		t.Fatalf("replayed captcha status = %d, want 400; body = %s", replayAfterWrongPassword.Code, replayAfterWrongPassword.Body.String())
	}
	if errResp := decodeError(t, replayAfterWrongPassword); errResp.Error.Code != protocol.ErrCodeCaptchaInvalid {
		t.Fatalf("replayed captcha error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCaptchaInvalid)
	}

	// A freshly issued captcha succeeds, and a successful login also consumes
	// the challenge.
	okID, _ := fetchTestCaptcha(t, h)
	body := map[string]string{
		"username":     testAdminUser,
		"password":     testAdminPass,
		"captcha_id":   okID,
		"captcha_code": testCaptchaCode,
	}
	ok := doRequest(t, h, http.MethodPost, "/api/auth/login", body, nil, nil)
	if ok.Code != http.StatusOK {
		t.Fatalf("login with valid captcha status = %d, want 200; body = %s", ok.Code, ok.Body.String())
	}
	replay := doRequest(t, h, http.MethodPost, "/api/auth/login", body, nil, nil)
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("captcha replay after success status = %d, want 400; body = %s", replay.Code, replay.Body.String())
	}
	if errResp := decodeError(t, replay); errResp.Error.Code != protocol.ErrCodeCaptchaInvalid {
		t.Fatalf("captcha replay error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCaptchaInvalid)
	}
}

func TestCaptchaEndpointIsPublicAndNoStore(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())
	rec := doRequest(t, h, http.MethodGet, "/api/auth/captcha", nil, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/captcha = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var resp captchaTestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode captcha: %v", err)
	}
	if resp.CaptchaID == "" || !strings.HasPrefix(resp.Image, testCaptchaImage) || resp.ExpiresIn <= 0 {
		t.Fatalf("captcha response = %+v, want id, PNG data URI, positive expiry", resp)
	}
}

func TestChangePassword(t *testing.T) {
	h, st := newTestHandler(t, testStaticFS())
	ctx := context.Background()
	cookie, csrf, login := loginForTest(t, h)
	csrfHeader := map[string]string{CSRFHeader: csrf}

	newPassword := "new-admin-password-123"
	path := "/api/auth/password"

	// Authentication and CSRF are enforced by the existing middleware.
	unauth := doRequest(t, h, http.MethodPost, path, map[string]string{
		"current_password": testAdminPass,
		"new_password":     newPassword,
	}, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated password change status = %d, want 401", unauth.Code)
	}
	if errResp := decodeError(t, unauth); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
	noCSRF := doRequest(t, h, http.MethodPost, path, map[string]string{
		"current_password": testAdminPass,
		"new_password":     newPassword,
	}, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("password change without CSRF status = %d, want 403; body = %s", noCSRF.Code, noCSRF.Body.String())
	}
	if errResp := decodeError(t, noCSRF); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("missing CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}

	// Validation failures leave the existing password and session intact.
	invalidCases := []struct {
		name string
		body map[string]string
		code string
	}{
		{"missing fields", map[string]string{}, protocol.ErrCodeValidationError},
		{"missing new password", map[string]string{"current_password": testAdminPass}, protocol.ErrCodeValidationError},
		{"short new password", map[string]string{"current_password": testAdminPass, "new_password": "short"}, protocol.ErrCodeValidationError},
		{"too long new password", map[string]string{"current_password": testAdminPass, "new_password": strings.Repeat("a", authpolicy.MaxAdminPasswordLength+1)}, protocol.ErrCodeValidationError},
		{"same password", map[string]string{"current_password": testAdminPass, "new_password": testAdminPass}, protocol.ErrCodeValidationError},
		{"wrong current password", map[string]string{"current_password": "not-the-password", "new_password": newPassword}, protocol.ErrCodeCurrentPasswordInvalid},
	}
	for _, tc := range invalidCases {
		rec := doRequest(t, h, http.MethodPost, path, tc.body, []*http.Cookie{cookie}, csrfHeader)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400; body = %s", tc.name, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != tc.code {
			t.Fatalf("%s: error code = %q, want %q", tc.name, errResp.Error.Code, tc.code)
		}
	}
	stillValid := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{cookie}, nil)
	if stillValid.Code != http.StatusOK {
		t.Fatalf("session after failed password changes = %d, want 200", stillValid.Code)
	}

	// Create a second session to prove a password change invalidates all
	// sessions for the administrator, not just the current one.
	secondCookie, _, _ := loginForTest(t, h)

	rec := doRequest(t, h, http.MethodPost, path, map[string]string{
		"current_password": testAdminPass,
		"new_password":     newPassword,
	}, []*http.Cookie{cookie}, csrfHeader)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var ok map[string]bool
	if err := json.Unmarshal(rec.Body.Bytes(), &ok); err != nil || !ok["ok"] {
		t.Fatalf("password change body = %s, want {\"ok\":true}", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), testAdminPass) || strings.Contains(rec.Body.String(), newPassword) {
		t.Fatalf("password change response leaks password: %s", rec.Body.String())
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("password change must clear %s cookie; headers = %v", SessionCookieName, rec.Header().Values("Set-Cookie"))
	}

	for name, c := range map[string]*http.Cookie{"first": cookie, "second": secondCookie} {
		me := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{c}, nil)
		if me.Code != http.StatusUnauthorized {
			t.Fatalf("%s session after password change = %d, want 401", name, me.Code)
		}
	}

	// The old password no longer works; the new one works with a fresh captcha.
	oldLogin := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, testAdminPass), nil, nil)
	if oldLogin.Code != http.StatusUnauthorized {
		t.Fatalf("login with old password status = %d, want 401; body = %s", oldLogin.Code, oldLogin.Body.String())
	}
	newLogin := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, newPassword), nil, nil)
	if newLogin.Code != http.StatusOK {
		t.Fatalf("login with new password status = %d, want 200; body = %s", newLogin.Code, newLogin.Body.String())
	}

	// The change is recorded in the audit log without any password material.
	entries, err := st.ListAudit(ctx, store.AuditFilter{Action: audit.AuditActionPasswordChange})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want 1: %+v", len(entries), entries)
	}
	entry := entries[0]
	if entry.Action != audit.AuditActionPasswordChange || audit.AuditActionPasswordChange != "auth.password_change" {
		t.Fatalf("audit action = %q, want %q", entry.Action, "auth.password_change")
	}
	if audit.AuditTargetUser != "user" {
		t.Fatalf("AuditTargetUser = %q, want %q", audit.AuditTargetUser, "user")
	}
	if entry.Actor != testAdminUser || entry.RemoteIP != "192.0.2.1" ||
		entry.TargetType != audit.AuditTargetUser || entry.TargetID != login.User.ID {
		t.Fatalf("audit entry = %+v, want actor %q remote_ip 192.0.2.1 target %s/%s",
			entry, testAdminUser, audit.AuditTargetUser, login.User.ID)
	}
	if entry.Detail != "administrator password changed" {
		t.Fatalf("audit detail = %q, want %q", entry.Detail, "administrator password changed")
	}
	if strings.Contains(entry.Detail, testAdminPass) || strings.Contains(entry.Detail, newPassword) {
		t.Fatalf("audit detail leaks password: %q", entry.Detail)
	}
	if _, err := st.Authenticate(ctx, testAdminUser, newPassword); err != nil {
		t.Fatalf("store.Authenticate with new password: %v", err)
	}
	if _, err := st.Authenticate(ctx, testAdminUser, testAdminPass); err == nil {
		t.Fatal("store.Authenticate accepted old password after change")
	}
}

func TestChangePasswordAuditFailureRollback(t *testing.T) {
	h, st, dbPath := newCoreTestHandlerWithConfigAndDB(t, nil)
	ctx := context.Background()
	cookie, csrf, _ := loginForTest(t, h)
	newPassword := "new-admin-password-rollback"

	restore := hideAuditLog(t, dbPath)
	rec := doRequest(t, h, http.MethodPost, "/api/auth/password", map[string]string{
		"current_password": testAdminPass,
		"new_password":     newPassword,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("password change with audit failure status = %d, want 500; body = %s", rec.Code, rec.Body.String())
	}
	if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("password change audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName && c.MaxAge < 0 {
			t.Fatalf("password change audit failure must not clear %s cookie", SessionCookieName)
		}
	}

	// Password, session, and audit state are unchanged after the rollback.
	if _, err := st.Authenticate(ctx, testAdminUser, testAdminPass); err != nil {
		t.Fatalf("Authenticate with old password after audit failure: %v", err)
	}
	if _, err := st.Authenticate(ctx, testAdminUser, newPassword); !errors.Is(err, store.ErrInvalidCredentials) {
		t.Fatalf("Authenticate with new password after audit failure error = %v, want ErrInvalidCredentials", err)
	}
	me := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{cookie}, nil)
	if me.Code != http.StatusOK {
		t.Fatalf("session after password change audit failure = %d, want 200; body = %s", me.Code, me.Body.String())
	}
	entries, err := st.ListAudit(ctx, store.AuditFilter{Action: audit.AuditActionPasswordChange})
	if err != nil {
		t.Fatalf("ListAudit after audit failure: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("auth.password_change audit entries after failure = %+v, want none", entries)
	}
}
