package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/captcha"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const (
	testAdminUser    = "admin"
	testAdminPass    = "correct-horse-battery-staple"
	testCaptchaCode  = "K7M2P"
	testCaptchaImage = "data:image/png;base64,"
)

// testCaptchaManager returns a deterministic captcha manager whose issued
// challenges all use testCaptchaCode. Each issued challenge is still one-time
// and subject to the real verification rules.
func testCaptchaManager() *captcha.Manager {
	return captcha.New(captcha.Options{
		Code: func() (string, error) { return testCaptchaCode, nil },
	})
}

func testAPIConfig(fsys fs.FS) Config {
	return Config{StaticFS: fsys, Captcha: testCaptchaManager()}
}

func newTestServices(st *store.Store, settingsPublisher application.PolicyPublisher) Services {
	return Services{
		Queries:          application.NewQueryService(st),
		Auth:             application.NewAuthService(st, nil),
		Admin:            application.NewAdminService(st, nil),
		EnrollmentTokens: application.NewEnrollmentTokenService(st, nil),
		Settings:         application.NewSettingsService(st, settingsPublisher, nil),
	}
}

type captchaTestResponse struct {
	CaptchaID string `json:"captcha_id"`
	Image     string `json:"image"`
	ExpiresIn int64  `json:"expires_in"`
}

func fetchTestCaptcha(t *testing.T, h http.Handler) (string, captchaTestResponse) {
	t.Helper()
	rec := doRequest(t, h, http.MethodGet, "/api/auth/captcha", nil, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/captcha status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp captchaTestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode captcha response: %v", err)
	}
	if resp.CaptchaID == "" {
		t.Fatal("captcha response missing captcha_id")
	}
	if !strings.HasPrefix(resp.Image, testCaptchaImage) {
		t.Fatalf("captcha image = %q, want PNG data URI prefix", resp.Image)
	}
	if resp.ExpiresIn <= 0 {
		t.Fatalf("captcha expires_in = %d, want positive", resp.ExpiresIn)
	}
	return resp.CaptchaID, resp
}

func loginRequestBody(t *testing.T, h http.Handler, username, password string) map[string]string {
	t.Helper()
	id, _ := fetchTestCaptcha(t, h)
	return map[string]string{
		"username":     username,
		"password":     password,
		"captcha_id":   id,
		"captcha_code": testCaptchaCode,
	}
}

func testStaticFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                         &fstest.MapFile{Data: []byte("<!doctype html><html><body><div id=\"app\">fugare</div></body></html>")},
		"assets/app.js":                      &fstest.MapFile{Data: []byte("console.log('fugare');")},
		"install.sh":                         &fstest.MapFile{Data: []byte("#!/bin/sh\necho fugare-install\n")},
		"downloads/fugare-agent-linux-amd64": &fstest.MapFile{Data: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x01}},
		"downloads/fugare-agent-linux-arm64": &fstest.MapFile{Data: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x02}},
	}
}

func newTestStore(t *testing.T) *store.Store {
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
	if _, err := application.NewAdminBootstrapService(st, nil).BootstrapAdmin(context.Background(), testAdminUser, testAdminPass, nil); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	return st
}

func newTestHandler(t *testing.T, fsys fs.FS) (http.Handler, *store.Store) {
	t.Helper()
	st := newTestStore(t)
	srv, err := New(newTestServices(st, nil), testAPIConfig(fsys))
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	return srv.Handler(), st
}

func doRequest(t *testing.T, h http.Handler, method, target string, body any, cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(data)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) protocol.ErrorResponse {
	t.Helper()
	var env protocol.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error response %q: %v", rec.Body.String(), err)
	}
	return env
}

func loginForTest(t *testing.T, h http.Handler) (*http.Cookie, string, loginResponse) {
	t.Helper()
	rec := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, testAdminPass), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("login response missing %s cookie", SessionCookieName)
	}
	return cookie, resp.CSRFToken, resp
}

func TestLoginSession(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())

	rec := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, testAdminPass), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var login loginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &login); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if login.User.ID == "" || login.User.Username != testAdminUser {
		t.Fatalf("login user = %+v, want id and username %q", login.User, testAdminUser)
	}
	if login.CSRFToken == "" {
		t.Fatal("login response missing csrf_token")
	}
	if strings.Contains(rec.Body.String(), "password") || strings.Contains(rec.Body.String(), testAdminPass) {
		t.Fatalf("login response leaks password data: %s", rec.Body.String())
	}

	// Cookie attributes: fugare_session, HttpOnly, SameSite=Strict, Path=/, and
	// a non-empty session token.
	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatalf("Set-Cookie missing %s; headers = %v", SessionCookieName, rec.Header().Values("Set-Cookie"))
	}
	if sessionCookie.Value == "" {
		t.Fatal("session cookie value is empty")
	}
	if !sessionCookie.HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie SameSite = %v, want Strict", sessionCookie.SameSite)
	}
	if sessionCookie.Path != "/" {
		t.Fatalf("session cookie Path = %q, want /", sessionCookie.Path)
	}
	rawSetCookie := rec.Header().Get("Set-Cookie")
	if !strings.Contains(rawSetCookie, "HttpOnly") || !strings.Contains(rawSetCookie, "SameSite=Strict") {
		t.Fatalf("Set-Cookie header = %q, want HttpOnly and SameSite=Strict", rawSetCookie)
	}

	// The session cookie authenticates GET /api/auth/me.
	me := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{sessionCookie}, nil)
	if me.Code != http.StatusOK {
		t.Fatalf("me status = %d, body = %s", me.Code, me.Body.String())
	}
	var meResp loginResponse
	if err := json.Unmarshal(me.Body.Bytes(), &meResp); err != nil {
		t.Fatalf("decode me response: %v", err)
	}
	if meResp.User.ID != login.User.ID || meResp.User.Username != testAdminUser {
		t.Fatalf("me user = %+v, want %+v", meResp.User, login.User)
	}
	if meResp.CSRFToken != login.CSRFToken {
		t.Fatal("me csrf_token does not match login csrf_token")
	}

	// Wrong password is rejected with 401 UNAUTHENTICATED and no cookie.
	wrong := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, "wrong-password"), nil, nil)
	if wrong.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", wrong.Code)
	}
	if errResp := decodeError(t, wrong); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("wrong password error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
	if len(wrong.Result().Cookies()) != 0 {
		t.Fatal("failed login must not set a session cookie")
	}

	// Validation errors return 400 VALIDATION_ERROR.
	bad := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, ""), nil, nil)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("empty password status = %d, want 400", bad.Code)
	}
	if errResp := decodeError(t, bad); errResp.Error.Code != protocol.ErrCodeValidationError {
		t.Fatalf("empty password error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
	}

	// Logout with a valid CSRF token clears the cookie and invalidates the
	// session.
	out := doRequest(t, h, http.MethodPost, "/api/auth/logout", nil, []*http.Cookie{sessionCookie}, map[string]string{CSRFHeader: login.CSRFToken})
	if out.Code != http.StatusOK {
		t.Fatalf("logout status = %d, body = %s", out.Code, out.Body.String())
	}
	cleared := false
	for _, c := range out.Result().Cookies() {
		if c.Name == SessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("logout must clear %s cookie; headers = %v", SessionCookieName, out.Header().Values("Set-Cookie"))
	}
	after := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{sessionCookie}, nil)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("me after logout status = %d, want 401", after.Code)
	}
	if errResp := decodeError(t, after); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("me after logout error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
}

func TestCSRF(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())
	cookie, csrf, _ := loginForTest(t, h)

	// Missing CSRF header on a mutating request is rejected.
	missing := doRequest(t, h, http.MethodPost, "/api/auth/logout", nil, []*http.Cookie{cookie}, nil)
	if missing.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d, want 403; body = %s", missing.Code, missing.Body.String())
	}
	if errResp := decodeError(t, missing); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("missing CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}

	// Wrong CSRF header is rejected.
	wrong := doRequest(t, h, http.MethodPost, "/api/auth/logout", nil, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf + "-wrong"})
	if wrong.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF status = %d, want 403", wrong.Code)
	}
	if errResp := decodeError(t, wrong); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("wrong CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}

	// A rejected CSRF request must not have logged the session out.
	me := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{cookie}, nil)
	if me.Code != http.StatusOK {
		t.Fatalf("me after rejected CSRF status = %d, want 200", me.Code)
	}

	// GET requests do not require a CSRF token.
	meNoCSRF := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{cookie}, nil)
	if meNoCSRF.Code != http.StatusOK {
		t.Fatalf("GET me without CSRF status = %d, want 200", meNoCSRF.Code)
	}

	// Correct CSRF token succeeds.
	ok := doRequest(t, h, http.MethodPost, "/api/auth/logout", nil, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf})
	if ok.Code != http.StatusOK {
		t.Fatalf("logout with CSRF status = %d, body = %s", ok.Code, ok.Body.String())
	}
}

func TestUnauthenticated(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())

	// Protected API routes require a session.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/auth/me"},
		{http.MethodPost, "/api/auth/logout"},
		{http.MethodGet, "/api/servers"},
	} {
		rec := doRequest(t, h, tc.method, tc.path, nil, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status = %d, want 401; body = %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
			t.Fatalf("%s %s error code = %q, want %q", tc.method, tc.path, errResp.Error.Code, protocol.ErrCodeUnauthenticated)
		}
	}

	// An unknown/invalid session cookie is also 401.
	bogus := doRequest(t, h, http.MethodGet, "/api/auth/me", nil, []*http.Cookie{{Name: SessionCookieName, Value: "not-a-session"}}, nil)
	if bogus.Code != http.StatusUnauthorized {
		t.Fatalf("bogus cookie status = %d, want 401", bogus.Code)
	}
	if errResp := decodeError(t, bogus); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("bogus cookie error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}

	// A path traversal attempt must not bypass authentication via the public
	// /api/agent/ prefix.
	for _, p := range []string{"/api/agent/../servers", "/api/agent/%2e%2e/servers"} {
		rec := doRequest(t, h, http.MethodGet, p, nil, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("traversal %s status = %d, want 401; body = %s", p, rec.Code, rec.Body.String())
		}
	}

	// Health is public and does not require a session.
	health := doRequest(t, h, http.MethodGet, "/api/health", nil, nil, nil)
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", health.Code)
	}
	var healthBody map[string]string
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if healthBody["status"] != "ok" || healthBody["version"] == "" {
		t.Fatalf("health body = %v, want status=ok and version", healthBody)
	}

	// /api/agent/* bypasses session auth (handlers enforce bearer tokens).
	agent := doRequest(t, h, http.MethodPost, "/api/agent/enroll", map[string]string{}, nil, nil)
	if agent.Code == http.StatusUnauthorized {
		t.Fatalf("agent path must bypass session auth, got 401: %s", agent.Body.String())
	}

	// Login itself does not require a session or CSRF token.
	cookie, csrf, _ := loginForTest(t, h)
	if cookie.Value == "" || csrf == "" {
		t.Fatal("login returned empty cookie or csrf token")
	}
}

func TestStaticFallback(t *testing.T) {
	fsys := testStaticFS()
	h, _ := newTestHandler(t, fsys)

	// Root serves index.html.
	root := doRequest(t, h, http.MethodGet, "/", nil, nil, nil)
	if root.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", root.Code)
	}
	if !strings.Contains(root.Body.String(), `<div id="app">`) {
		t.Fatalf("GET / body = %q, want index.html", root.Body.String())
	}
	if ct := root.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET / Content-Type = %q, want text/html", ct)
	}

	// Existing static asset is served directly.
	asset := doRequest(t, h, http.MethodGet, "/assets/app.js", nil, nil, nil)
	if asset.Code != http.StatusOK {
		t.Fatalf("GET /assets/app.js status = %d, want 200", asset.Code)
	}
	if !strings.Contains(asset.Body.String(), "console.log") {
		t.Fatalf("GET /assets/app.js body = %q", asset.Body.String())
	}
	if ct := asset.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("asset Content-Type = %q, want javascript", ct)
	}

	// Client-side routes fall back to index.html.
	for _, route := range []string{"/servers", "/servers/abc123", "/rules/new"} {
		rec := doRequest(t, h, http.MethodGet, route, nil, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", route, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `<div id="app">`) {
			t.Fatalf("GET %s body = %q, want index.html fallback", route, rec.Body.String())
		}
	}

	// Missing files with extensions are 404 NOT_FOUND, not the SPA shell.
	missingAsset := doRequest(t, h, http.MethodGet, "/assets/missing.js", nil, nil, nil)
	if missingAsset.Code != http.StatusNotFound {
		t.Fatalf("GET /assets/missing.js status = %d, want 404", missingAsset.Code)
	}
	if errResp := decodeError(t, missingAsset); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("missing asset error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}

	// Static resources do not require a session.
	if rec := doRequest(t, h, http.MethodGet, "/", nil, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("unauthenticated static request status = %d, want 200", rec.Code)
	}
}

func TestStaticCacheValidation(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())

	for _, route := range []string{"/", "/assets/app.js"} {
		rec := doRequest(t, h, http.MethodGet, route, nil, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", route, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("GET %s Cache-Control = %q, want no-cache", route, got)
		}
		etag := rec.Header().Get("ETag")
		if etag == "" {
			t.Fatalf("GET %s missing ETag", route)
		}
		revalidated := doRequest(t, h, http.MethodGet, route, nil, nil, map[string]string{
			"If-None-Match": etag,
		})
		if revalidated.Code != http.StatusNotModified || revalidated.Body.Len() != 0 {
			t.Fatalf("GET %s with If-None-Match status = %d body = %q, want 304 with empty body", route, revalidated.Code, revalidated.Body.String())
		}
		weak := doRequest(t, h, http.MethodGet, route, nil, nil, map[string]string{
			"If-None-Match": "W/" + etag,
		})
		if weak.Code != http.StatusNotModified {
			t.Fatalf("GET %s with weak If-None-Match status = %d, want 304", route, weak.Code)
		}
		wrong := doRequest(t, h, http.MethodGet, route, nil, nil, map[string]string{
			"If-None-Match": `"different"`,
		})
		if wrong.Code != http.StatusOK || wrong.Body.Len() == 0 {
			t.Fatalf("GET %s with stale If-None-Match status = %d, want 200 with body", route, wrong.Code)
		}
	}
}

func TestDownloadMissing(t *testing.T) {
	// A filesystem without downloads/install.sh returns 404 DOWNLOAD_NOT_BUILT.
	emptyStatic := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
	}
	h, _ := newTestHandler(t, emptyStatic)
	for _, route := range []string{DownloadPathAgentAMD64, DownloadPathAgentARM64, InstallScriptPath} {
		rec := doRequest(t, h, http.MethodGet, route, nil, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404; body = %s", route, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeDownloadNotBuilt {
			t.Fatalf("GET %s error code = %q, want %q", route, errResp.Error.Code, protocol.ErrCodeDownloadNotBuilt)
		}
	}

	// Present artifacts are served from the injected StaticFS with the right
	// bytes, Content-Type, and Content-Length.
	full := testStaticFS()
	h2, _ := newTestHandler(t, full)
	cases := []struct {
		route       string
		asset       string
		contentType string
	}{
		{DownloadPathAgentAMD64, "downloads/fugare-agent-linux-amd64", "application/octet-stream"},
		{DownloadPathAgentARM64, "downloads/fugare-agent-linux-arm64", "application/octet-stream"},
		{InstallScriptPath, "install.sh", "text/x-shellscript; charset=utf-8"},
	}
	for _, tc := range cases {
		want, err := fs.ReadFile(full, tc.asset)
		if err != nil {
			t.Fatalf("read fixture %s: %v", tc.asset, err)
		}
		rec := doRequest(t, h2, http.MethodGet, tc.route, nil, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200; body = %s", tc.route, rec.Code, rec.Body.String())
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("GET %s body = %x, want %x", tc.route, rec.Body.Bytes(), want)
		}
		if got := rec.Header().Get("Content-Type"); got != tc.contentType {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.route, got, tc.contentType)
		}
		if got := rec.Header().Get("Content-Length"); got != fmt.Sprint(len(want)) {
			t.Fatalf("GET %s Content-Length = %q, want %d", tc.route, got, len(want))
		}
	}
}

func TestBootstrapAdminAPIFlow(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// An empty database is bootstrapped through the application service; the
	// generated password is printed once and can be used to log in through the
	// API.
	var generated bytes.Buffer
	svc := application.NewAdminBootstrapService(st, nil)
	res, err := svc.BootstrapAdminFromEnv(ctx, &generated)
	if err != nil {
		t.Fatalf("BootstrapAdminFromEnv: %v", err)
	}
	if !res.Created || res.GeneratedPassword == "" {
		t.Fatalf("bootstrap result = %+v, want created with generated password", res)
	}
	if !strings.Contains(generated.String(), res.GeneratedPassword) {
		t.Fatalf("generated password was not printed: %q", generated.String())
	}

	// Second call is a no-op and prints nothing.
	var second bytes.Buffer
	res2, err := svc.BootstrapAdmin(ctx, "", "", &second)
	if err != nil {
		t.Fatalf("BootstrapAdmin second: %v", err)
	}
	if res2.Created || res2.GeneratedPassword != "" {
		t.Fatalf("second bootstrap = %+v, want unchanged existing admin", res2)
	}
	if second.Len() != 0 {
		t.Fatalf("second bootstrap printed output: %q", second.String())
	}

	h, _ := newTestHandlerWithStore(t, st, testStaticFS())
	rec := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, res.GeneratedPassword), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login with generated password status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// FUGARE_ADMIN_PASSWORD seeds the password on first start.
	st2, err := store.Open(filepath.Join(t.TempDir(), "center2.db"))
	if err != nil {
		t.Fatalf("store.Open second: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	t.Setenv(application.AdminUsernameEnv, "")
	t.Setenv(application.AdminPasswordEnv, "from-env-password")
	var envOut bytes.Buffer
	envRes, err := application.NewAdminBootstrapService(st2, nil).BootstrapAdminFromEnv(ctx, &envOut)
	if err != nil {
		t.Fatalf("BootstrapAdminFromEnv env: %v", err)
	}
	if !envRes.Created || envRes.GeneratedPassword != "" {
		t.Fatalf("env bootstrap result = %+v, want created without generated password", envRes)
	}
	if strings.Contains(envOut.String(), "from-env-password") {
		t.Fatalf("env-provided password must not be printed: %q", envOut.String())
	}
	if _, err := st2.Authenticate(ctx, "admin", "from-env-password"); err != nil {
		t.Fatalf("Authenticate with env password: %v", err)
	}
}

func newTestHandlerWithStore(t *testing.T, st *store.Store, fsys fs.FS) (http.Handler, *store.Store) {
	t.Helper()
	srv, err := New(newTestServices(st, nil), testAPIConfig(fsys))
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	return srv.Handler(), st
}

func TestSessionCookieSetsSecureBehindHTTPSProxy(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())
	rec := doRequest(t, h, http.MethodPost, "/api/auth/login",
		loginRequestBody(t, h, testAdminUser, testAdminPass), nil,
		map[string]string{"X-Forwarded-Proto": "https"})
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			cookie = c
		}
	}
	if cookie == nil || !cookie.Secure {
		t.Fatalf("session cookie = %+v, want Secure behind https proxy", cookie)
	}
}

func TestLoginAndLogoutWriteAuditEntries(t *testing.T) {
	h, st := newTestHandler(t, testStaticFS())
	cookie, csrf, _ := loginForTest(t, h)
	rec := doRequest(t, h, http.MethodPost, "/api/auth/logout", nil, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf})
	if rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d, body = %s", rec.Code, rec.Body.String())
	}
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{Limit: store.MaxAuditLimit})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.Actor == testAdminUser && entry.RemoteIP != "" {
			seen[entry.Action] = true
		}
	}
	if !seen[audit.AuditActionLogin] || !seen[audit.AuditActionLogout] {
		t.Fatalf("auth audit entries = %+v, want login and logout", entries)
	}
}

func TestStaticNonGetReturnsMethodNotAllowedCode(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())
	rec := doRequest(t, h, http.MethodPost, "/index.html", nil, nil, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /index.html status = %d, want 405", rec.Code)
	}
	if resp := decodeError(t, rec); resp.Error.Code != protocol.ErrCodeMethodNotAllowed {
		t.Fatalf("POST /index.html error code = %q, want %q", resp.Error.Code, protocol.ErrCodeMethodNotAllowed)
	}
}

func TestAPIWrongMethodReturnsMethodNotAllowed(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())
	cookie, csrf, _ := loginForTest(t, h)
	rec := doRequest(t, h, http.MethodDelete, "/api/health", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /api/health status = %d, want 405; body = %s", rec.Code, rec.Body.String())
	}
	if resp := decodeError(t, rec); resp.Error.Code != protocol.ErrCodeMethodNotAllowed {
		t.Fatalf("DELETE /api/health error code = %q, want %q", resp.Error.Code, protocol.ErrCodeMethodNotAllowed)
	}
	if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "GET") {
		t.Fatalf("DELETE /api/health Allow = %q, want GET", allow)
	}
	unknown := doRequest(t, h, http.MethodGet, "/api/does-not-exist", nil, []*http.Cookie{cookie}, nil)
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("GET unknown API status = %d, want 404", unknown.Code)
	}
	if resp := decodeError(t, unknown); resp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("unknown API error code = %q, want %q", resp.Error.Code, protocol.ErrCodeNotFound)
	}
}

func TestEncodedPathTraversalDoesNotBypassAuth(t *testing.T) {
	h, _ := newTestHandler(t, testStaticFS())
	for _, p := range []string{
		"/api/agent/../servers",
		"/api/agent/%2e%2e/servers",
		"/api/rules/%2e%2e%2Fagent%2Ffoo",
		"/api/rules/%2e%2e%5cagent%5cfoo",
		"/api/rules/%2e%2e%2fagent%2ffoo",
	} {
		rec := doRequest(t, h, http.MethodGet, p, nil, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("encoded traversal %s status = %d, want 401; body = %s", p, rec.Code, rec.Body.String())
		}
	}
}

func TestLoginAuditFailureRollsBackSession(t *testing.T) {
	h, st, dbPath := newCoreTestHandlerWithConfigAndDB(t, nil)
	restore := hideAuditLog(t, dbPath)
	rec := doRequest(t, h, http.MethodPost, "/api/auth/login", loginRequestBody(t, h, testAdminUser, testAdminPass), nil, nil)
	restore()
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("login with audit failure status = %d, want 500; body = %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			t.Fatalf("login with audit failure still set session cookie: %+v", c)
		}
	}
	if _, err := st.GetFirstUser(context.Background()); err != nil {
		t.Fatalf("admin user missing after failed login: %v", err)
	}
}
