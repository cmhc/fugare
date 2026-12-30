package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"

	"github.com/fugare/fugare/internal/api"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/captcha"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const (
	mainTestAdminUser   = "admin"
	mainTestAdminPass   = "main-assembly-password"
	mainTestCaptchaCode = "K7M2P"
)

func mainTestCaptcha() *captcha.Manager {
	return captcha.New(captcha.Options{
		Code: func() (string, error) { return mainTestCaptchaCode, nil },
	})
}

func mainTestStaticFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                         &fstest.MapFile{Data: []byte("<!doctype html><html><body><div id=\"app\">fugare panel</div></body></html>")},
		"install.sh":                         &fstest.MapFile{Data: []byte("#!/bin/sh\necho fugare-install\n")},
		"downloads/fugare-agent-linux-amd64": &fstest.MapFile{Data: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}},
		"downloads/fugare-agent-linux-arm64": &fstest.MapFile{Data: []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}},
	}
}

func doMainRequest(t *testing.T, client *http.Client, method, url string, body any, cookie *http.Cookie, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s body: %v", method, url, err)
	}
	return resp, data
}

func decodeMainError(t *testing.T, body []byte) protocol.ErrorResponse {
	t.Helper()
	var env protocol.ErrorResponse
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error body %q: %v", string(body), err)
	}
	return env
}

func mainTestExecSQL(t *testing.T, dbPath, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		t.Fatalf("set busy_timeout: %v", err)
	}
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func TestMainStartupMaintenance(t *testing.T) {
	t.Setenv(application.AdminUsernameEnv, mainTestAdminUser)
	t.Setenv(application.AdminPasswordEnv, mainTestAdminPass)

	ctx := context.Background()
	now := time.Now().UnixMilli()
	const dayMS = int64(24 * time.Hour / time.Millisecond)
	dbPath := filepath.Join(t.TempDir(), "center.db")

	// Seed the database with data that only background maintenance cleans up:
	// data older than retention_days, an active decision whose expires_at has
	// passed with no agent online to report it, and an expired session.
	pre, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("pre store.Open: %v", err)
	}
	if _, err := application.NewAdminBootstrapService(pre, nil).BootstrapAdmin(ctx, mainTestAdminUser, mainTestAdminPass, io.Discard); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if err := pre.SetSetting(ctx, store.SettingRetentionDays, "1"); err != nil {
		t.Fatalf("set retention_days: %v", err)
	}
	if _, err := pre.InsertEvent(ctx, protocol.Event{
		ID: "ev-old", ServerID: "srv-offline", TS: now - 2*dayMS,
		Kind: protocol.KindBanApplied, IP: "203.0.113.7", Scope: protocol.ScopeLocal,
		Action: protocol.ActionBan, Reason: "old event",
	}); err != nil {
		t.Fatalf("insert old event: %v", err)
	}
	if _, err := pre.InsertEvent(ctx, protocol.Event{
		ID: "ev-recent", ServerID: "srv-offline", TS: now - 1000,
		Kind: protocol.KindBanApplied, IP: "203.0.113.7", Scope: protocol.ScopeLocal,
		Action: protocol.ActionBan, Reason: "recent event",
	}); err != nil {
		t.Fatalf("insert recent event: %v", err)
	}
	if _, err := pre.AppendAudit(ctx, store.AuditEntry{TS: now - 2*dayMS, Actor: "admin", Action: "old-audit"}); err != nil {
		t.Fatalf("append old audit: %v", err)
	}
	if _, err := pre.AppendAudit(ctx, store.AuditEntry{TS: now - 1000, Actor: "admin", Action: "recent-audit"}); err != nil {
		t.Fatalf("append recent audit: %v", err)
	}
	if _, _, err := pre.CreateDecision(ctx, protocol.Decision{
		ID: "dec-expired", Scope: protocol.ScopeLocal, ServerID: "srv-offline",
		IP: "203.0.113.8", Action: protocol.ActionBan, Reason: "manual ban",
		DurationSeconds: 3600, ExpiresAt: now - 10_000, Status: protocol.StatusActive,
		Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: now - 3_610_000,
	}); err != nil {
		t.Fatalf("create expired decision: %v", err)
	}
	if _, _, err := pre.CreateDecision(ctx, protocol.Decision{
		ID: "dec-active", Scope: protocol.ScopeLocal, ServerID: "srv-offline",
		IP: "203.0.113.9", Action: protocol.ActionBan, Reason: "manual ban",
		DurationSeconds: 3600, ExpiresAt: now + 3_600_000, Status: protocol.StatusActive,
		Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatalf("create active decision: %v", err)
	}
	admin, err := pre.GetUserByUsername(ctx, mainTestAdminUser)
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	_ = pre.Close()
	mainTestExecSQL(t, dbPath,
		`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		store.HashToken("expired-session-token"), admin.ID, "csrf", now-2*dayMS, now-1000)

	a, err := newApp(ctx, options{
		dbPath:   dbPath,
		stdout:   io.Discard,
		staticFS: mainTestStaticFS(),
	})
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Errorf("app.Close: %v", err)
		}
	})

	// Expired active decision is marked expired; still-valid decision stays active.
	expired, err := a.store.GetDecision(ctx, "dec-expired")
	if err != nil {
		t.Fatalf("GetDecision dec-expired: %v", err)
	}
	if expired.Status != protocol.StatusExpired {
		t.Fatalf("dec-expired status = %q, want %q", expired.Status, protocol.StatusExpired)
	}
	active, err := a.store.GetDecision(ctx, "dec-active")
	if err != nil {
		t.Fatalf("GetDecision dec-active: %v", err)
	}
	if active.Status != protocol.StatusActive {
		t.Fatalf("dec-active status = %q, want %q", active.Status, protocol.StatusActive)
	}
	activeDecisions, err := a.store.ListDecisions(ctx, store.DecisionFilter{Status: protocol.StatusActive, Limit: 100})
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	for _, d := range activeDecisions {
		if d.ID == "dec-expired" {
			t.Fatalf("expired decision still listed as active: %+v", d)
		}
	}

	// Data past retention_days is purged; recent rows are kept.
	events, err := a.store.ListEvents(ctx, store.EventFilter{Limit: 100})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	var hasOldEvent, hasRecentEvent bool
	for _, ev := range events {
		switch ev.ID {
		case "ev-old":
			hasOldEvent = true
		case "ev-recent":
			hasRecentEvent = true
		}
	}
	if hasOldEvent {
		t.Fatal("old event was not purged by startup maintenance")
	}
	if !hasRecentEvent {
		t.Fatal("recent event was removed by startup maintenance")
	}
	if n, err := a.store.CountAudit(ctx, store.AuditFilter{Action: "old-audit"}); err != nil || n != 0 {
		t.Fatalf("old audit count = %d, %v; want 0", n, err)
	}
	if n, err := a.store.CountAudit(ctx, store.AuditFilter{Action: "recent-audit"}); err != nil || n != 1 {
		t.Fatalf("recent audit count = %d, %v; want 1", n, err)
	}

	// Expired sessions are removed rather than lingering in the table.
	if _, err := a.store.GetSession(ctx, "expired-session-token"); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("GetSession removed session err = %v, want ErrSessionInvalid", err)
	}
}

func TestMainPeriodicMaintenance(t *testing.T) {
	t.Setenv(application.AdminUsernameEnv, mainTestAdminUser)
	t.Setenv(application.AdminPasswordEnv, mainTestAdminPass)

	ctx := context.Background()
	var clockMS atomic.Int64
	clockMS.Store(time.Now().UnixMilli())
	const dayMS = int64(24 * time.Hour / time.Millisecond)

	a, err := newApp(ctx, options{
		dbPath:              filepath.Join(t.TempDir(), "center.db"),
		stdout:              io.Discard,
		staticFS:            mainTestStaticFS(),
		now:                 clockMS.Load,
		maintenanceInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	closed := make(chan error, 1)
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Errorf("app.Close: %v", err)
		}
	})

	// Lower retention after startup, then add data the next periodic pass must
	// clean up. This proves the loop rereads settings and keeps running.
	if err := a.store.SetSetting(ctx, store.SettingRetentionDays, "1"); err != nil {
		t.Fatalf("set retention_days: %v", err)
	}
	now := clockMS.Load()
	if _, err := a.store.InsertEvent(ctx, protocol.Event{
		ID: "ev-periodic-old", ServerID: "srv-offline", TS: now - 2*dayMS,
		Kind: protocol.KindBanApplied, IP: "203.0.113.11", Scope: protocol.ScopeLocal,
		Action: protocol.ActionBan, Reason: "old event",
	}); err != nil {
		t.Fatalf("insert old event: %v", err)
	}
	if _, err := a.store.AppendAudit(ctx, store.AuditEntry{TS: now - 2*dayMS, Actor: "admin", Action: "periodic-old-audit"}); err != nil {
		t.Fatalf("append old audit: %v", err)
	}
	if _, _, err := a.store.CreateDecision(ctx, protocol.Decision{
		ID: "dec-periodic-expired", Scope: protocol.ScopeLocal, ServerID: "srv-offline",
		IP: "203.0.113.12", Action: protocol.ActionBan, Reason: "manual ban",
		DurationSeconds: 3600, ExpiresAt: now - 1000, Status: protocol.StatusActive,
		Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: now - 3_601_000,
	}); err != nil {
		t.Fatalf("create expired decision: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		d, decErr := a.store.GetDecision(ctx, "dec-periodic-expired")
		oldEvents, evErr := a.store.ListEvents(ctx, store.EventFilter{IP: "203.0.113.11", Limit: 10})
		oldAudit, auErr := a.store.CountAudit(ctx, store.AuditFilter{Action: "periodic-old-audit"})
		if decErr == nil && evErr == nil && auErr == nil &&
			d.Status == protocol.StatusExpired && len(oldEvents) == 0 && oldAudit == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("periodic maintenance did not clean up: decision=%+v (%v) oldEvents=%d (%v) oldAudit=%d (%v)",
				d, decErr, len(oldEvents), evErr, oldAudit, auErr)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Close cancels the loop and returns promptly.
	go func() { closed <- a.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("app.Close did not stop maintenance loop promptly")
	}
}

func TestMainAssemblyRoutes(t *testing.T) {
	t.Setenv(application.AdminUsernameEnv, mainTestAdminUser)
	t.Setenv(application.AdminPasswordEnv, mainTestAdminPass)

	a, err := newApp(context.Background(), options{
		dbPath:   filepath.Join(t.TempDir(), "center.db"),
		stdout:   io.Discard,
		staticFS: mainTestStaticFS(),
		captcha:  mainTestCaptcha(),
	})
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Errorf("app.Close: %v", err)
		}
	})

	ts := httptest.NewServer(a.Handler())
	t.Cleanup(ts.Close)
	client := &http.Client{Timeout: 5 * time.Second}

	// Public static panel, install script, and download routes.
	resp, body := doMainRequest(t, client, http.MethodGet, ts.URL+"/", nil, nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<div id=\"app\">") {
		t.Fatalf("GET / = %d %q, want embedded panel HTML", resp.StatusCode, string(body))
	}
	resp, body = doMainRequest(t, client, http.MethodGet, ts.URL+"/install.sh", nil, nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "#!/bin/sh") {
		t.Fatalf("GET /install.sh = %d %q", resp.StatusCode, string(body))
	}
	for _, p := range []string{api.DownloadPathAgentAMD64, api.DownloadPathAgentARM64} {
		resp, body = doMainRequest(t, client, http.MethodGet, ts.URL+p, nil, nil, nil)
		if resp.StatusCode != http.StatusOK || len(body) < 4 || !bytes.Equal(body[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			t.Fatalf("GET %s = %d body=%x, want ELF download", p, resp.StatusCode, body)
		}
	}

	// Login requires a captcha challenge obtained from the public endpoint.
	resp, body = doMainRequest(t, client, http.MethodGet, ts.URL+"/api/auth/captcha", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/auth/captcha = %d %s", resp.StatusCode, string(body))
	}
	var challenge struct {
		CaptchaID string `json:"captcha_id"`
		Image     string `json:"image"`
	}
	if err := json.Unmarshal(body, &challenge); err != nil || challenge.CaptchaID == "" || !strings.HasPrefix(challenge.Image, "data:image/png;base64,") {
		t.Fatalf("decode captcha %q: %v", string(body), err)
	}
	resp, body = doMainRequest(t, client, http.MethodPost, ts.URL+"/api/auth/login", map[string]string{
		"username":     mainTestAdminUser,
		"password":     mainTestAdminPass,
		"captcha_id":   challenge.CaptchaID,
		"captcha_code": mainTestCaptchaCode,
	}, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d %s", resp.StatusCode, string(body))
	}
	var login struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(body, &login); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	if login.CSRFToken == "" {
		t.Fatal("login response missing csrf_token")
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == api.SessionCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("login response missing %s cookie", api.SessionCookieName)
	}
	csrf := map[string]string{api.CSRFHeader: login.CSRFToken}

	// Core, business, and AI read routes are reachable after login.
	for _, p := range []string{
		"/api/auth/me",
		"/api/servers",
		"/api/enrollment-tokens",
		"/api/settings",
		"/api/audit",
		"/api/rules",
		"/api/decisions",
		"/api/events",
		"/api/overview",
		"/api/ai/drafts",
	} {
		resp, body = doMainRequest(t, client, http.MethodGet, ts.URL+p, nil, cookie, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d %s, want 200", p, resp.StatusCode, string(body))
		}
	}

	// Updating the global whitelist through the assembled app publishes a
	// policy snapshot (the hub bumps policy_revision).
	resp, body = doMainRequest(t, client, http.MethodPut, ts.URL+"/api/settings", map[string]any{
		"global_whitelist": []string{"203.0.113.10"},
	}, cookie, csrf)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d %s, want 200", resp.StatusCode, string(body))
	}
	settings, err := a.store.GetSettings(context.Background())
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if settings.PolicyRevision == 0 {
		t.Fatal("settings global_whitelist update did not publish a policy snapshot")
	}

	// AI chat is assembled but returns 503 LLM_NOT_CONFIGURED until an LLM is
	// configured.
	resp, body = doMainRequest(t, client, http.MethodPost, ts.URL+"/api/ai/chat", map[string]string{"message": "hello"}, cookie, csrf)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST /api/ai/chat = %d %s, want 503", resp.StatusCode, string(body))
	}
	if errResp := decodeMainError(t, body); errResp.Error.Code != protocol.ErrCodeLLMNotConfigured {
		t.Fatalf("POST /api/ai/chat code = %q, want %q", errResp.Error.Code, protocol.ErrCodeLLMNotConfigured)
	}

	// Admin can create a one-time enrollment token through the core API.
	resp, body = doMainRequest(t, client, http.MethodPost, ts.URL+"/api/enrollment-tokens", map[string]any{}, cookie, csrf)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/enrollment-tokens = %d %s", resp.StatusCode, string(body))
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.Token == "" {
		t.Fatalf("decode enrollment token %q: %v", string(body), err)
	}

	// Agent enrollment is public and consumes the one-time token.
	enrollBody := map[string]string{
		"token":    issued.Token,
		"hostname": "agent-main-test",
		"version":  "1.0.0-test",
		"os":       "linux",
		"arch":     "amd64",
	}
	resp, body = doMainRequest(t, client, http.MethodPost, ts.URL+"/api/agent/enroll", enrollBody, nil, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/agent/enroll = %d %s", resp.StatusCode, string(body))
	}
	var enrolled struct {
		ServerID   string `json:"server_id"`
		AgentToken string `json:"agent_token"`
	}
	if err := json.Unmarshal(body, &enrolled); err != nil {
		t.Fatalf("decode enroll response: %v", err)
	}
	if enrolled.ServerID == "" || enrolled.AgentToken == "" {
		t.Fatalf("enroll response = %+v, want server_id and agent_token", enrolled)
	}

	// Reusing the same enrollment token returns 409 ENROLL_TOKEN_USED.
	resp, body = doMainRequest(t, client, http.MethodPost, ts.URL+"/api/agent/enroll", enrollBody, nil, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("reused enroll = %d %s, want 409", resp.StatusCode, string(body))
	}
	if errResp := decodeMainError(t, body); errResp.Error.Code != protocol.ErrCodeEnrollTokenUsed {
		t.Fatalf("reused enroll code = %q, want %q", errResp.Error.Code, protocol.ErrCodeEnrollTokenUsed)
	}

	// The agent WebSocket route rejects unauthenticated requests with
	// AGENT_AUTH_FAILED, proving the route is wired rather than missing.
	resp, body = doMainRequest(t, client, http.MethodGet, ts.URL+"/api/agent/ws", nil, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/agent/ws without token = %d %s, want 401", resp.StatusCode, string(body))
	}
	if errResp := decodeMainError(t, body); errResp.Error.Code != protocol.ErrCodeAgentAuthFailed {
		t.Fatalf("ws without token code = %q, want %q", errResp.Error.Code, protocol.ErrCodeAgentAuthFailed)
	}

	// With the per-server bearer token the WebSocket upgrades, accepts hello,
	// and replies with the center hello.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/agent/ws"
	header := http.Header{}
	header.Set("Authorization", "Bearer "+enrolled.AgentToken)
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	_ = ws.SetWriteDeadline(time.Now().Add(3 * time.Second))
	helloEnv, err := protocol.NewEnvelope(protocol.TypeHello, protocol.NewID(), enrolled.ServerID, protocol.NowMS(), protocol.AgentHello{
		Hostname:     "agent-main-test",
		Version:      "1.0.0-test",
		OS:           "linux",
		Arch:         "amd64",
		EnforcerMode: protocol.EnforcerMemory,
	})
	if err != nil {
		t.Fatalf("build hello envelope: %v", err)
	}
	helloData, err := helloEnv.Marshal()
	if err != nil {
		t.Fatalf("marshal hello: %v", err)
	}
	if err := ws.WriteMessage(websocket.TextMessage, helloData); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, replyData, err := ws.ReadMessage()
	if err != nil {
		t.Fatalf("read center hello: %v", err)
	}
	replyEnv, err := protocol.ParseEnvelope(replyData)
	if err != nil {
		t.Fatalf("parse center hello envelope: %v", err)
	}
	if replyEnv.Type != protocol.TypeHello {
		t.Fatalf("center reply type = %q, want hello", replyEnv.Type)
	}
	var centerHello protocol.CenterHello
	if err := replyEnv.DecodePayload(&centerHello); err != nil {
		t.Fatalf("decode center hello: %v", err)
	}
	if centerHello.ServerID != enrolled.ServerID {
		t.Fatalf("center hello server_id = %q, want %q", centerHello.ServerID, enrolled.ServerID)
	}
}
