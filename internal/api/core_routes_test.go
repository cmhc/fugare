package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func newCoreTestHandler(t *testing.T) (http.Handler, *store.Store) {
	t.Helper()
	h, st, _ := newCoreTestHandlerWithConfigAndDB(t, nil)
	return h, st
}

func newCoreTestHandlerWithConfigAndDB(t *testing.T, configure func(*store.Store, *Services)) (http.Handler, *store.Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(dbPath)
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
	services := newTestServices(st, nil)
	if configure != nil {
		configure(st, &services)
	}
	srv, err := New(services, testAPIConfig(testStaticFS()))
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	srv.RegisterCoreAPI()
	return srv.Handler(), st, dbPath
}

func csrfHeaders(csrf string) map[string]string {
	return map[string]string{CSRFHeader: csrf}
}

type enrollmentTokenCreated struct {
	ID               string `json:"id"`
	Token            string `json:"token"`
	CreatedBy        string `json:"created_by"`
	CreatedAt        int64  `json:"created_at"`
	ExpiresAt        int64  `json:"expires_at"`
	Status           string `json:"status"`
	CenterURL        string `json:"center_url"`
	InstallScriptURL string `json:"install_script_url"`
}

func TestServersAPI(t *testing.T) {
	h, st := newCoreTestHandler(t)
	cookie, _, _ := loginForTest(t, h)
	ctx := context.Background()

	// Enroll two servers: one online with reported state, one never seen.
	issued1, err := st.CreateEnrollmentToken(ctx, testAdminUser, time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res1, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued1.Token, Hostname: "web-1", Version: "0.1.0", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	if err := st.UpdateServerHello(ctx, res1.Server.ID, protocol.AgentHello{
		Hostname: "web-1", Version: "0.2.0", OS: "linux", Arch: "amd64", EnforcerMode: protocol.EnforcerNftables,
	}); err != nil {
		t.Fatalf("UpdateServerHello: %v", err)
	}
	if err := st.UpdateServerState(ctx, res1.Server.ID, protocol.ReportState{
		Online: true, Version: "0.2.0", Hostname: "web-1", EnforcerMode: protocol.EnforcerNftables,
		ActiveBans: []string{"203.0.113.9"}, PausedRules: []string{"rule-1"}, QueueDepth: 2,
	}); err != nil {
		t.Fatalf("UpdateServerState: %v", err)
	}

	issued2, err := st.CreateEnrollmentToken(ctx, testAdminUser, time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken second: %v", err)
	}
	res2, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued2.Token, Hostname: "web-2", Version: "0.1.0", OS: "linux", Arch: "arm64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken second: %v", err)
	}

	// GET /api/servers lists status fields without leaking agent tokens.
	rec := doRequest(t, h, http.MethodGet, "/api/servers", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/servers status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), res1.AgentToken) || strings.Contains(rec.Body.String(), res2.AgentToken) {
		t.Fatalf("GET /api/servers leaked an agent token: %s", rec.Body.String())
	}
	var list struct {
		Servers []store.Server `json:"servers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode servers list: %v", err)
	}
	if len(list.Servers) != 2 {
		t.Fatalf("servers count = %d, want 2", len(list.Servers))
	}
	byID := make(map[string]store.Server, len(list.Servers))
	for _, srv := range list.Servers {
		byID[srv.ID] = srv
	}
	online := byID[res1.Server.ID]
	if !online.Online {
		t.Fatal("online server has online=false")
	}
	if online.LastSeenAt <= 0 {
		t.Fatalf("online server last_seen_at = %d, want > 0", online.LastSeenAt)
	}
	if online.Version != "0.2.0" {
		t.Fatalf("online server version = %q, want 0.2.0", online.Version)
	}
	if online.EnforcerMode != protocol.EnforcerNftables {
		t.Fatalf("online server enforcer_mode = %q, want %q", online.EnforcerMode, protocol.EnforcerNftables)
	}
	if len(online.ActiveBans) != 1 || online.ActiveBans[0] != "203.0.113.9" {
		t.Fatalf("online server active_bans = %v, want [203.0.113.9]", online.ActiveBans)
	}
	if len(online.PausedRules) != 1 || online.PausedRules[0] != "rule-1" {
		t.Fatalf("online server paused_rules = %v, want [rule-1]", online.PausedRules)
	}
	if online.QueueDepth != 2 {
		t.Fatalf("online server queue_depth = %d, want 2", online.QueueDepth)
	}
	offline := byID[res2.Server.ID]
	if offline.Online {
		t.Fatal("never-seen server has online=true")
	}
	if offline.LastSeenAt != 0 {
		t.Fatalf("never-seen server last_seen_at = %d, want 0", offline.LastSeenAt)
	}
	if offline.Hostname != "web-2" || offline.Arch != "arm64" {
		t.Fatalf("offline server = %+v, want hostname web-2 arch arm64", offline)
	}
	if offline.ActiveBans == nil || offline.PausedRules == nil {
		t.Fatalf("offline server slices must be non-nil: %+v", offline)
	}

	// GET /api/servers/{id} returns the full server status.
	detail := doRequest(t, h, http.MethodGet, "/api/servers/"+res1.Server.ID, nil, []*http.Cookie{cookie}, nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("GET server detail status = %d, body = %s", detail.Code, detail.Body.String())
	}
	var got store.Server
	if err := json.Unmarshal(detail.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode server detail: %v", err)
	}
	if got.ID != res1.Server.ID || !got.Online || got.Version != "0.2.0" || got.EnforcerMode != protocol.EnforcerNftables {
		t.Fatalf("server detail = %+v, unexpected fields", got)
	}
	if len(got.ActiveBans) != 1 || len(got.PausedRules) != 1 || got.LastSeenAt <= 0 {
		t.Fatalf("server detail missing status fields: %+v", got)
	}

	// Unknown server returns 404 NOT_FOUND.
	missing := doRequest(t, h, http.MethodGet, "/api/servers/does-not-exist", nil, []*http.Cookie{cookie}, nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing server status = %d, want 404", missing.Code)
	}
	if errResp := decodeError(t, missing); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("missing server error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}

	// Servers routes require authentication.
	unauth := doRequest(t, h, http.MethodGet, "/api/servers", nil, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated servers status = %d, want 401", unauth.Code)
	}
	if errResp := decodeError(t, unauth); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated servers error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
}

func TestEnrollmentTokensAPI(t *testing.T) {
	h, st := newCoreTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	// Create with an empty body uses the 24h default and returns plaintext
	// token, expiry, and install-command fields.
	rec := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST enrollment-tokens status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created enrollmentTokenCreated
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created token: %v", err)
	}
	if created.ID == "" || created.Token == "" {
		t.Fatalf("created token = %+v, want id and plaintext token", created)
	}
	if created.CreatedBy != testAdminUser {
		t.Fatalf("created_by = %q, want %q", created.CreatedBy, testAdminUser)
	}
	if created.Status != store.EnrollmentStatusActive {
		t.Fatalf("status = %q, want active", created.Status)
	}
	now := protocol.NowMS()
	wantMin := now + int64(23*time.Hour/time.Millisecond)
	wantMax := now + int64(25*time.Hour/time.Millisecond)
	if created.ExpiresAt < wantMin || created.ExpiresAt > wantMax {
		t.Fatalf("expires_at = %d, want ~24h from now (%d..%d)", created.ExpiresAt, wantMin, wantMax)
	}
	if created.CenterURL == "" || !strings.HasSuffix(created.CenterURL, "://example.com") {
		t.Fatalf("center_url = %q, want test host URL", created.CenterURL)
	}
	if created.InstallScriptURL != created.CenterURL+"/install.sh" {
		t.Fatalf("install_script_url = %q, want %q", created.InstallScriptURL, created.CenterURL+"/install.sh")
	}
	// The plaintext token appears exactly once (in the creation response).
	if strings.Count(rec.Body.String(), created.Token) != 1 {
		t.Fatalf("creation response must contain plaintext token exactly once: %s", rec.Body.String())
	}

	// The one-time plaintext never appears in list/detail/audit responses.
	list := doRequest(t, h, http.MethodGet, "/api/enrollment-tokens", nil, []*http.Cookie{cookie}, nil)
	if list.Code != http.StatusOK {
		t.Fatalf("GET enrollment-tokens status = %d, body = %s", list.Code, list.Body.String())
	}
	if strings.Contains(list.Body.String(), created.Token) {
		t.Fatalf("list leaked plaintext enrollment token: %s", list.Body.String())
	}
	var listed struct {
		Tokens []store.EnrollmentToken `json:"tokens"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode token list: %v", err)
	}
	if len(listed.Tokens) != 1 || listed.Tokens[0].ID != created.ID || listed.Tokens[0].Status != store.EnrollmentStatusActive {
		t.Fatalf("listed tokens = %+v, want active created token", listed.Tokens)
	}

	single := doRequest(t, h, http.MethodGet, "/api/enrollment-tokens/"+created.ID, nil, []*http.Cookie{cookie}, nil)
	if single.Code != http.StatusOK {
		t.Fatalf("GET enrollment token status = %d, body = %s", single.Code, single.Body.String())
	}
	if strings.Contains(single.Body.String(), created.Token) {
		t.Fatalf("detail leaked plaintext enrollment token: %s", single.Body.String())
	}

	// Token is usable exactly once.
	if _, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: created.Token, Hostname: "host-1", Version: "1.0.0", OS: "linux", Arch: "amd64",
	}); err != nil {
		t.Fatalf("first ConsumeEnrollmentToken: %v", err)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: created.Token, Hostname: "host-2", Version: "1.0.0", OS: "linux", Arch: "amd64",
	}); !errors.Is(err, store.ErrEnrollTokenUsed) {
		t.Fatalf("second ConsumeEnrollmentToken error = %v, want ErrEnrollTokenUsed", err)
	}

	// Create a second token with a custom TTL, then revoke it via DELETE.
	rec2 := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", map[string]int{"ttl_seconds": 60},
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec2.Code != http.StatusCreated {
		t.Fatalf("POST custom ttl status = %d, body = %s", rec2.Code, rec2.Body.String())
	}
	var created2 enrollmentTokenCreated
	if err := json.Unmarshal(rec2.Body.Bytes(), &created2); err != nil {
		t.Fatalf("decode second token: %v", err)
	}
	if created2.ExpiresAt-created2.CreatedAt != 60_000 {
		t.Fatalf("custom ttl expires_at-created_at = %d, want 60000", created2.ExpiresAt-created2.CreatedAt)
	}

	// Revoke requires CSRF.
	noCSRF := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/"+created2.ID, nil, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("DELETE without CSRF status = %d, want 403", noCSRF.Code)
	}
	if errResp := decodeError(t, noCSRF); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("DELETE without CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}

	revoked := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/"+created2.ID, nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if revoked.Code != http.StatusOK {
		t.Fatalf("DELETE enrollment token status = %d, body = %s", revoked.Code, revoked.Body.String())
	}
	if strings.Contains(revoked.Body.String(), created2.Token) {
		t.Fatalf("revoke response leaked plaintext token: %s", revoked.Body.String())
	}
	var revokedTok store.EnrollmentToken
	if err := json.Unmarshal(revoked.Body.Bytes(), &revokedTok); err != nil {
		t.Fatalf("decode revoked token: %v", err)
	}
	if revokedTok.Status != store.EnrollmentStatusRevoked || revokedTok.RevokedAt <= 0 {
		t.Fatalf("revoked token = %+v, want status revoked with revoked_at", revokedTok)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: created2.Token, Hostname: "host-3", Version: "1.0.0", OS: "linux", Arch: "amd64",
	}); !errors.Is(err, store.ErrEnrollTokenRevoked) {
		t.Fatalf("ConsumeEnrollmentToken revoked error = %v, want ErrEnrollTokenRevoked", err)
	}

	// Revoking an unknown token is 404; deleting the first token again is idempotent.
	missing := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/nope", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing token status = %d, want 404", missing.Code)
	}
	if errResp := decodeError(t, missing); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("DELETE missing token error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}
	revokeUsed := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/"+created.ID, nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if revokeUsed.Code != http.StatusOK {
		t.Fatalf("DELETE used token status = %d, body = %s", revokeUsed.Code, revokeUsed.Body.String())
	}

	// Invalid TTL and malformed bodies are validation errors.
	for _, body := range []any{
		map[string]int{"ttl_seconds": -5},
		map[string]int{"ttl_seconds": maxEnrollmentTokenTTLSeconds + 1},
		map[string]any{"ttl_seconds": "soon"},
	} {
		bad := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", body, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("POST invalid ttl %v status = %d, want 400; body = %s", body, bad.Code, bad.Body.String())
		}
		if errResp := decodeError(t, bad); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("POST invalid ttl error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}

	// Create/revoke writes audit entries and never stores the plaintext in them.
	auditLog := doRequest(t, h, http.MethodGet, "/api/audit?limit=100", nil, []*http.Cookie{cookie}, nil)
	if auditLog.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status = %d, body = %s", auditLog.Code, auditLog.Body.String())
	}
	if strings.Contains(auditLog.Body.String(), created.Token) || strings.Contains(auditLog.Body.String(), created2.Token) {
		t.Fatalf("audit log leaked plaintext enrollment token: %s", auditLog.Body.String())
	}
	var auditResp auditListResponse
	if err := json.Unmarshal(auditLog.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	actions := map[string]int{}
	for _, e := range auditResp.Entries {
		actions[e.Action]++
		if e.Actor != testAdminUser {
			t.Fatalf("audit actor = %q, want %q", e.Actor, testAdminUser)
		}
	}
	if actions[audit.AuditActionEnrollmentTokenCreate] != 2 {
		t.Fatalf("enrollment_token.create audit count = %d, want 2", actions[audit.AuditActionEnrollmentTokenCreate])
	}
	if actions[audit.AuditActionEnrollmentTokenRevoke] != 2 {
		t.Fatalf("enrollment_token.revoke audit count = %d, want 2", actions[audit.AuditActionEnrollmentTokenRevoke])
	}
}

func TestNeverExpiringEnrollmentTokenAPI(t *testing.T) {
	h, st := newCoreTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	// Explicit ttl_seconds: 0 creates a token that never expires.
	rec := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", map[string]int{"ttl_seconds": 0},
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST never-expiring enrollment token status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created enrollmentTokenCreated
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created never-expiring token: %v", err)
	}
	if created.ID == "" || created.Token == "" {
		t.Fatalf("created token = %+v, want id and plaintext token", created)
	}
	if created.ExpiresAt != 0 {
		t.Fatalf("never-expiring expires_at = %d, want 0", created.ExpiresAt)
	}
	if created.Status != store.EnrollmentStatusActive {
		t.Fatalf("never-expiring status = %q, want active", created.Status)
	}

	// List and detail report the token active with expires_at = 0.
	list := doRequest(t, h, http.MethodGet, "/api/enrollment-tokens", nil, []*http.Cookie{cookie}, nil)
	if list.Code != http.StatusOK {
		t.Fatalf("GET enrollment-tokens status = %d, body = %s", list.Code, list.Body.String())
	}
	var listed struct {
		Tokens []store.EnrollmentToken `json:"tokens"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode token list: %v", err)
	}
	if len(listed.Tokens) != 1 || listed.Tokens[0].ID != created.ID ||
		listed.Tokens[0].Status != store.EnrollmentStatusActive || listed.Tokens[0].ExpiresAt != 0 {
		t.Fatalf("listed never-expiring tokens = %+v, want active expires_at=0", listed.Tokens)
	}
	detail := doRequest(t, h, http.MethodGet, "/api/enrollment-tokens/"+created.ID, nil, []*http.Cookie{cookie}, nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("GET never-expiring token status = %d, body = %s", detail.Code, detail.Body.String())
	}
	var got store.EnrollmentToken
	if err := json.Unmarshal(detail.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode token detail: %v", err)
	}
	if got.Status != store.EnrollmentStatusActive || got.ExpiresAt != 0 {
		t.Fatalf("never-expiring token detail = %+v, want active expires_at=0", got)
	}

	// Audit records expires_at=0 and never leaks the plaintext token.
	auditLog := doRequest(t, h, http.MethodGet, "/api/audit?limit=100", nil, []*http.Cookie{cookie}, nil)
	if auditLog.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status = %d, body = %s", auditLog.Code, auditLog.Body.String())
	}
	if strings.Contains(auditLog.Body.String(), created.Token) {
		t.Fatalf("audit log leaked plaintext enrollment token: %s", auditLog.Body.String())
	}
	var auditResp auditListResponse
	if err := json.Unmarshal(auditLog.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit response: %v", err)
	}
	var createEntries []auditEntryView
	for _, entry := range auditResp.Entries {
		if entry.Action == audit.AuditActionEnrollmentTokenCreate {
			createEntries = append(createEntries, entry)
		}
	}
	if len(createEntries) != 1 || createEntries[0].Detail != "expires_at=0" {
		t.Fatalf("create audit entries = %+v, want one create entry with expires_at=0", createEntries)
	}

	// Consuming a never-expiring token succeeds and marks it used.
	if _, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: created.Token, Hostname: "host-never", Version: "1.0.0", OS: "linux", Arch: "amd64",
	}); err != nil {
		t.Fatalf("ConsumeEnrollmentToken never-expiring: %v", err)
	}
	usedResp := doRequest(t, h, http.MethodGet, "/api/enrollment-tokens/"+created.ID, nil, []*http.Cookie{cookie}, nil)
	if usedResp.Code != http.StatusOK {
		t.Fatalf("GET used never-expiring token status = %d, body = %s", usedResp.Code, usedResp.Body.String())
	}
	var usedTok store.EnrollmentToken
	if err := json.Unmarshal(usedResp.Body.Bytes(), &usedTok); err != nil {
		t.Fatalf("decode used token: %v", err)
	}
	if usedTok.Status != store.EnrollmentStatusUsed {
		t.Fatalf("used never-expiring token = %+v, want status used", usedTok)
	}

	// An unused never-expiring token can still be revoked via DELETE.
	rec2 := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", map[string]int{"ttl_seconds": 0},
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec2.Code != http.StatusCreated {
		t.Fatalf("POST second never-expiring token status = %d, body = %s", rec2.Code, rec2.Body.String())
	}
	var created2 enrollmentTokenCreated
	if err := json.Unmarshal(rec2.Body.Bytes(), &created2); err != nil {
		t.Fatalf("decode second never-expiring token: %v", err)
	}
	if created2.ExpiresAt != 0 {
		t.Fatalf("second never-expiring expires_at = %d, want 0", created2.ExpiresAt)
	}
	revokedResp := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/"+created2.ID, nil,
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	if revokedResp.Code != http.StatusOK {
		t.Fatalf("DELETE never-expiring token status = %d, body = %s", revokedResp.Code, revokedResp.Body.String())
	}
	var revokedTok store.EnrollmentToken
	if err := json.Unmarshal(revokedResp.Body.Bytes(), &revokedTok); err != nil {
		t.Fatalf("decode revoked never-expiring token: %v", err)
	}
	if revokedTok.Status != store.EnrollmentStatusRevoked || revokedTok.RevokedAt <= 0 {
		t.Fatalf("revoked never-expiring token = %+v, want revoked", revokedTok)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: created2.Token, Hostname: "host-revoked", Version: "1.0.0", OS: "linux", Arch: "amd64",
	}); !errors.Is(err, store.ErrEnrollTokenRevoked) {
		t.Fatalf("consume revoked never-expiring token error = %v, want ErrEnrollTokenRevoked", err)
	}
}

func TestEnrollmentTokensAPIAuditFailureRollback(t *testing.T) {
	h, st, dbPath := newCoreTestHandlerWithConfigAndDB(t, nil)
	ctx := context.Background()
	cookie, csrf, _ := loginForTest(t, h)

	// Seed one token successfully so the revoke path has a target and the
	// rollback checks have a stable baseline.
	seedRec := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", nil,
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	if seedRec.Code != http.StatusCreated {
		t.Fatalf("seed POST enrollment-tokens status = %d, body = %s", seedRec.Code, seedRec.Body.String())
	}
	var seed enrollmentTokenCreated
	if err := json.Unmarshal(seedRec.Body.Bytes(), &seed); err != nil {
		t.Fatalf("decode seed token: %v", err)
	}
	before, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens before failures: %v", err)
	}

	// Create audit failure returns 500 and rolls the token back.
	restore := hideAuditLog(t, dbPath)
	createRec := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", map[string]int{"ttl_seconds": 60},
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()
	if createRec.Code != http.StatusInternalServerError {
		t.Fatalf("POST enrollment-tokens with audit failure status = %d, want 500; body = %s", createRec.Code, createRec.Body.String())
	}
	if errResp := decodeError(t, createRec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("POST enrollment-tokens audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	afterCreate, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens after create failure: %v", err)
	}
	if len(afterCreate) != len(before) {
		t.Fatalf("enrollment tokens after failed create = %d, want %d", len(afterCreate), len(before))
	}
	createEntries, err := st.ListAudit(ctx, store.AuditFilter{
		Action: audit.AuditActionEnrollmentTokenCreate,
		Limit:  protocol.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit create actions: %v", err)
	}
	if len(createEntries) != 1 || createEntries[0].TargetID != seed.ID {
		t.Fatalf("enrollment_token.create audit after failure = %+v, want only seed %q", createEntries, seed.ID)
	}

	// Revoke audit failure returns 500 and leaves the token active.
	restore = hideAuditLog(t, dbPath)
	revokeRec := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/"+seed.ID, nil,
		[]*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()
	if revokeRec.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE enrollment-tokens with audit failure status = %d, want 500; body = %s", revokeRec.Code, revokeRec.Body.String())
	}
	if errResp := decodeError(t, revokeRec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("DELETE enrollment-tokens audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	stored, err := st.GetEnrollmentToken(ctx, seed.ID)
	if err != nil {
		t.Fatalf("GetEnrollmentToken after revoke failure: %v", err)
	}
	if stored.RevokedAt != 0 || stored.Status != store.EnrollmentStatusActive {
		t.Fatalf("token after failed revoke = %+v, want active and unrevoked", stored)
	}
	revokeEntries, err := st.ListAudit(ctx, store.AuditFilter{
		Action: audit.AuditActionEnrollmentTokenRevoke,
		Limit:  protocol.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit revoke actions: %v", err)
	}
	if len(revokeEntries) != 0 {
		t.Fatalf("enrollment_token.revoke audit after failure = %+v, want none", revokeEntries)
	}
}

func TestSettingsAPI(t *testing.T) {
	h, st := newCoreTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	// Defaults never include an api_key field value.
	rec := doRequest(t, h, http.MethodGet, "/api/settings", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"api_key"`) {
		t.Fatalf("GET /api/settings must not expose an api_key field: %s", rec.Body.String())
	}
	var got settingsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	if got.RetentionDays != store.DefaultRetentionDays {
		t.Fatalf("default retention_days = %d, want %d", got.RetentionDays, store.DefaultRetentionDays)
	}
	if got.GlobalWhitelist == nil || len(got.GlobalWhitelist) != 0 {
		t.Fatalf("default global_whitelist = %#v, want empty slice", got.GlobalWhitelist)
	}
	if got.LLM.TimeoutSeconds != store.DefaultLLMTimeoutSeconds || got.LLM.Configured || got.LLM.APIKeyConfigured || got.LLM.APIKeyMasked != "" {
		t.Fatalf("default llm settings = %+v", got.LLM)
	}

	const secretKey = "sk-super-secret-value-1234"
	updateBody := map[string]any{
		"retention_days":   14,
		"global_whitelist": []string{"203.0.113.0/24", "198.51.100.7"},
		"llm": map[string]any{
			"base_url":        "https://llm.example/v1",
			"model":           "test-model",
			"timeout_seconds": 45,
			"api_key":         secretKey,
		},
	}
	put := doRequest(t, h, http.MethodPut, "/api/settings", updateBody, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if put.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings status = %d, body = %s", put.Code, put.Body.String())
	}
	if strings.Contains(put.Body.String(), secretKey) || strings.Contains(put.Body.String(), `"api_key"`) {
		t.Fatalf("PUT /api/settings echoed api_key: %s", put.Body.String())
	}
	var updated settingsResponse
	if err := json.Unmarshal(put.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated settings: %v", err)
	}
	if updated.RetentionDays != 14 {
		t.Fatalf("updated retention_days = %d, want 14", updated.RetentionDays)
	}
	if len(updated.GlobalWhitelist) != 2 || updated.GlobalWhitelist[0] != "203.0.113.0/24" || updated.GlobalWhitelist[1] != "198.51.100.7" {
		t.Fatalf("updated global_whitelist = %v", updated.GlobalWhitelist)
	}
	if !updated.LLM.Configured || !updated.LLM.APIKeyConfigured {
		t.Fatalf("updated llm = %+v, want configured and api_key_configured", updated.LLM)
	}
	if updated.LLM.BaseURL != "https://llm.example/v1" || updated.LLM.Model != "test-model" || updated.LLM.TimeoutSeconds != 45 {
		t.Fatalf("updated llm = %+v", updated.LLM)
	}
	if updated.LLM.APIKeyMasked == "" || updated.LLM.APIKeyMasked == secretKey || strings.Contains(updated.LLM.APIKeyMasked, "super-secret") {
		t.Fatalf("api_key_masked = %q, want masked value without plaintext", updated.LLM.APIKeyMasked)
	}
	if !strings.HasSuffix(updated.LLM.APIKeyMasked, "1234") {
		t.Fatalf("api_key_masked = %q, want last-4 suffix", updated.LLM.APIKeyMasked)
	}

	// Stored api_key is persisted and GET round-trips the rest without echoing it.
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if stored.LLMAPIKey != secretKey {
		t.Fatalf("stored api key = %q, want persisted secret", stored.LLMAPIKey)
	}
	roundTrip := doRequest(t, h, http.MethodGet, "/api/settings", nil, []*http.Cookie{cookie}, nil)
	if roundTrip.Code != http.StatusOK || strings.Contains(roundTrip.Body.String(), secretKey) {
		t.Fatalf("GET settings round-trip status = %d, body = %s", roundTrip.Code, roundTrip.Body.String())
	}
	var got2 settingsResponse
	if err := json.Unmarshal(roundTrip.Body.Bytes(), &got2); err != nil {
		t.Fatalf("decode settings round-trip: %v", err)
	}
	if got2.RetentionDays != 14 || len(got2.GlobalWhitelist) != 2 || got2.LLM.Model != "test-model" || !got2.LLM.APIKeyConfigured {
		t.Fatalf("settings round-trip = %+v", got2)
	}

	// Omitting api_key leaves the stored key unchanged.
	put2 := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
		"retention_days": 21,
		"llm": map[string]any{
			"model":           "test-model-2",
			"timeout_seconds": 60,
		},
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if put2.Code != http.StatusOK {
		t.Fatalf("PUT settings without api_key status = %d, body = %s", put2.Code, put2.Body.String())
	}
	if strings.Contains(put2.Body.String(), secretKey) {
		t.Fatalf("PUT without api_key leaked stored secret: %s", put2.Body.String())
	}
	stored2, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings second: %v", err)
	}
	if stored2.LLMAPIKey != secretKey || stored2.LLMModel != "test-model-2" || stored2.RetentionDays != 21 {
		t.Fatalf("settings after partial update = %+v", stored2)
	}
	if stored2.GlobalWhitelist == nil || len(stored2.GlobalWhitelist) != 2 || stored2.LLMBaseURL != "https://llm.example/v1" {
		t.Fatalf("omitted fields must be preserved: %+v", stored2)
	}

	// clear_api_key clears the stored key and reports it as unconfigured.
	cleared := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
		"clear_api_key": true,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if cleared.Code != http.StatusOK {
		t.Fatalf("PUT clear_api_key status = %d, body = %s", cleared.Code, cleared.Body.String())
	}
	var clearedResp settingsResponse
	if err := json.Unmarshal(cleared.Body.Bytes(), &clearedResp); err != nil {
		t.Fatalf("decode cleared settings: %v", err)
	}
	if clearedResp.LLM.APIKeyConfigured || clearedResp.LLM.APIKeyMasked != "" {
		t.Fatalf("cleared llm = %+v, want api_key cleared", clearedResp.LLM)
	}
	stored3, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings third: %v", err)
	}
	if stored3.LLMAPIKey != "" {
		t.Fatalf("stored api key after clear = %q, want empty", stored3.LLMAPIKey)
	}

	// Invalid whitelist CIDR returns 400 VALIDATION_ERROR and leaves settings unchanged.
	for _, whitelist := range [][]string{
		{"not-a-cidr"},
		{"10.0.0.0/33"},
		{""},
	} {
		bad := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
			"global_whitelist": whitelist,
		}, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("PUT invalid whitelist %v status = %d, want 400; body = %s", whitelist, bad.Code, bad.Body.String())
		}
		if errResp := decodeError(t, bad); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("invalid whitelist error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}
	afterBad, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after invalid: %v", err)
	}
	if len(afterBad.GlobalWhitelist) != 2 {
		t.Fatalf("invalid whitelist modified settings: %v", afterBad.GlobalWhitelist)
	}

	// Retention days and LLM timeout bounds are validated.
	for _, body := range []map[string]any{
		{"retention_days": 0},
		{"retention_days": store.MaxRetentionDays + 1},
		{"llm": map[string]any{"timeout_seconds": 0}},
		{"llm": map[string]any{"timeout_seconds": store.MaxLLMTimeoutSeconds + 1}},
		{"clear_api_key": true, "llm": map[string]any{"api_key": "new-key-12345678"}},
	} {
		bad := doRequest(t, h, http.MethodPut, "/api/settings", body, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("PUT invalid %v status = %d, want 400; body = %s", body, bad.Code, bad.Body.String())
		}
		if errResp := decodeError(t, bad); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("PUT invalid %v error code = %q, want %q", body, errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}

	// CSRF and authentication are enforced.
	noCSRF := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{"retention_days": 10}, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("PUT settings without CSRF status = %d, want 403", noCSRF.Code)
	}
	unauth := doRequest(t, h, http.MethodGet, "/api/settings", nil, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("GET settings unauthenticated status = %d, want 401", unauth.Code)
	}

	// Settings writes are audited without leaking the API key.
	auditLog := doRequest(t, h, http.MethodGet, "/api/audit?action="+url.QueryEscape(audit.AuditActionSettingsUpdate), nil, []*http.Cookie{cookie}, nil)
	if auditLog.Code != http.StatusOK {
		t.Fatalf("GET settings audit status = %d, body = %s", auditLog.Code, auditLog.Body.String())
	}
	if strings.Contains(auditLog.Body.String(), secretKey) {
		t.Fatalf("audit log leaked api_key: %s", auditLog.Body.String())
	}
	var auditResp auditListResponse
	if err := json.Unmarshal(auditLog.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode settings audit: %v", err)
	}
	if auditResp.Total != 3 {
		t.Fatalf("settings.update audit total = %d, want 3; body = %s", auditResp.Total, auditLog.Body.String())
	}
	for _, e := range auditResp.Entries {
		if e.Actor != testAdminUser || e.RemoteIP != "192.0.2.1" || e.TargetType != audit.AuditTargetSettings {
			t.Fatalf("settings audit entry = %+v, want actor/remote_ip and settings target", e)
		}
	}
}

func TestSettingsAPIPublishFailureAndAuditRollback(t *testing.T) {
	publishCalls := 0
	h, st, dbPath := newCoreTestHandlerWithConfigAndDB(t, func(st *store.Store, services *Services) {
		publisher := application.PolicyPublisherFunc(func(context.Context) error {
			publishCalls++
			return errors.New("publish exploded")
		})
		services.Settings = application.NewSettingsService(st, publisher, nil)
	})
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	// A publish failure is logged and still returns success with settings and
	// audit persisted.
	put := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
		"retention_days":   14,
		"global_whitelist": []string{"203.0.113.0/24"},
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if put.Code != http.StatusOK {
		t.Fatalf("PUT settings with publish failure status = %d, want 200; body = %s", put.Code, put.Body.String())
	}
	if publishCalls != 1 {
		t.Fatalf("OnSettingsUpdated calls = %d, want 1", publishCalls)
	}
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after publish failure: %v", err)
	}
	if stored.RetentionDays != 14 || len(stored.GlobalWhitelist) != 1 || stored.GlobalWhitelist[0] != "203.0.113.0/24" {
		t.Fatalf("stored settings after publish failure = %+v", stored)
	}
	entries, err := st.ListAudit(ctx, store.AuditFilter{
		Action:   audit.AuditActionSettingsUpdate,
		TargetID: "",
		Limit:    protocol.MaxAuditLimit,
	})
	if err != nil || len(entries) != 1 {
		t.Fatalf("settings.update audit after publish failure = %+v, %v", entries, err)
	}
	if entries[0].Actor != testAdminUser || entries[0].RemoteIP != "192.0.2.1" ||
		entries[0].TargetType != audit.AuditTargetSettings ||
		entries[0].Detail != "changed=retention_days,global_whitelist" {
		t.Fatalf("settings.update audit entry = %+v", entries[0])
	}

	// An audit failure returns 500 and rolls the settings change back without
	// publishing.
	restore := hideAuditLog(t, dbPath)
	failRec := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
		"retention_days": 7,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()
	if failRec.Code != http.StatusInternalServerError {
		t.Fatalf("PUT settings with audit failure status = %d, want 500; body = %s", failRec.Code, failRec.Body.String())
	}
	if errResp := decodeError(t, failRec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("PUT settings audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	if publishCalls != 1 {
		t.Fatalf("OnSettingsUpdated calls after audit failure = %d, want 1", publishCalls)
	}
	storedAfter, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after audit failure: %v", err)
	}
	if storedAfter.RetentionDays != 14 || len(storedAfter.GlobalWhitelist) != 1 {
		t.Fatalf("stored settings after audit failure = %+v, want rollback to retention 14", storedAfter)
	}
	entriesAfter, err := st.ListAudit(ctx, store.AuditFilter{
		Action:   audit.AuditActionSettingsUpdate,
		TargetID: "",
		Limit:    protocol.MaxAuditLimit,
	})
	if err != nil || len(entriesAfter) != 1 {
		t.Fatalf("settings.update audit after failed audit = %+v, %v, want 1", entriesAfter, err)
	}
}

func TestLLMModelsAPI(t *testing.T) {
	h, st := newCoreTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	var mu sync.Mutex
	type upstreamRequest struct {
		Method string
		Path   string
		Auth   string
	}
	var upstreamRequests []upstreamRequest
	status := http.StatusOK
	responseBody := `{"object":"list","data":[{"id":"deepseek-chat"},{"id":"deepseek-reasoner"}]}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamRequests = append(upstreamRequests, upstreamRequest{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
		})
		code := status
		body := responseBody
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer upstream.Close()
	baseURL := upstream.URL + "/v1"

	// A second upstream stands in for a caller-controlled base_url. The saved
	// key must never be forwarded to it.
	var otherRequests []upstreamRequest
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		otherRequests = append(otherRequests, upstreamRequest{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"other-model"}]}`))
	}))
	defer other.Close()
	otherURL := other.URL + "/v1"

	setUpstream := func(code int, body string) {
		mu.Lock()
		status = code
		responseBody = body
		mu.Unlock()
	}
	snapshotRequests := func() []upstreamRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]upstreamRequest(nil), upstreamRequests...)
	}

	// Save the key against the upstream base URL (with a trailing slash) and
	// timeout. Fetching the same URL without api_key may reuse the stored key.
	put := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
		"llm": map[string]any{
			"base_url":        baseURL + "/",
			"model":           "saved-model",
			"timeout_seconds": 5,
			"api_key":         "sk-saved-key-1234",
		},
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if put.Code != http.StatusOK {
		t.Fatalf("PUT settings status = %d, body = %s", put.Code, put.Body.String())
	}

	fetched := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"provider": "deepseek",
		"base_url": baseURL,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if fetched.Code != http.StatusOK {
		t.Fatalf("POST llm models status = %d, body = %s", fetched.Code, fetched.Body.String())
	}
	var modelsResp llmModelsResponse
	if err := json.Unmarshal(fetched.Body.Bytes(), &modelsResp); err != nil {
		t.Fatalf("decode llm models response: %v", err)
	}
	if len(modelsResp.Models) != 2 || modelsResp.Models[0] != "deepseek-chat" || modelsResp.Models[1] != "deepseek-reasoner" {
		t.Fatalf("models = %+v, want deepseek-chat and deepseek-reasoner", modelsResp.Models)
	}
	reqs := snapshotRequests()
	if len(reqs) != 1 {
		t.Fatalf("upstream requests = %d, want 1", len(reqs))
	}
	if reqs[0].Method != http.MethodGet || reqs[0].Path != "/v1/models" {
		t.Fatalf("upstream request = %s %s, want GET /v1/models", reqs[0].Method, reqs[0].Path)
	}
	if reqs[0].Auth != "Bearer sk-saved-key-1234" {
		t.Fatalf("upstream Authorization = %q, want saved key", reqs[0].Auth)
	}

	// A different base_url must not inherit the saved key: without an explicit
	// api_key the request is rejected and the other upstream is never called.
	mismatch := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"provider": "custom",
		"base_url": otherURL,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if mismatch.Code != http.StatusBadRequest {
		t.Fatalf("POST llm models mismatched base_url status = %d, want 400; body = %s", mismatch.Code, mismatch.Body.String())
	}
	if errResp := decodeError(t, mismatch); errResp.Error.Code != protocol.ErrCodeValidationError {
		t.Fatalf("mismatched base_url error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
	}
	mu.Lock()
	otherCount := len(otherRequests)
	mu.Unlock()
	if otherCount != 0 {
		t.Fatalf("mismatched base_url forwarded %d request(s), want 0: %+v", otherCount, otherRequests)
	}

	// With an explicit api_key the different base_url is allowed and uses the
	// provided key rather than the saved one.
	explicit := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"provider": "custom",
		"base_url": " " + otherURL + "/ ",
		"api_key":  " sk-explicit-key ",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if explicit.Code != http.StatusOK {
		t.Fatalf("POST llm models explicit key status = %d, body = %s", explicit.Code, explicit.Body.String())
	}
	mu.Lock()
	if len(otherRequests) != 1 || otherRequests[0].Path != "/v1/models" || otherRequests[0].Auth != "Bearer sk-explicit-key" {
		mu.Unlock()
		t.Fatalf("explicit key other upstream requests = %+v", otherRequests)
	}
	mu.Unlock()

	// After clearing the saved key, a keyless request (for example Ollama)
	// sends no Authorization header.
	cleared := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{
		"clear_api_key": true,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if cleared.Code != http.StatusOK {
		t.Fatalf("PUT clear_api_key status = %d, body = %s", cleared.Code, cleared.Body.String())
	}
	keyless := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"provider": "ollama",
		"base_url": baseURL,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if keyless.Code != http.StatusOK {
		t.Fatalf("POST llm models keyless status = %d, body = %s", keyless.Code, keyless.Body.String())
	}
	reqs = snapshotRequests()
	if len(reqs) != 2 || reqs[1].Auth != "" {
		t.Fatalf("keyless upstream requests = %+v, want empty Authorization", reqs)
	}

	// Empty upstream model list returns an empty JSON array, not null.
	setUpstream(http.StatusOK, `{"data":[]}`)
	empty := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"provider": "deepseek",
		"base_url": baseURL,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if empty.Code != http.StatusOK {
		t.Fatalf("POST llm models empty status = %d, body = %s", empty.Code, empty.Body.String())
	}
	var emptyResp llmModelsResponse
	if err := json.Unmarshal(empty.Body.Bytes(), &emptyResp); err != nil {
		t.Fatalf("decode empty llm models response: %v", err)
	}
	if emptyResp.Models == nil || len(emptyResp.Models) != 0 {
		t.Fatalf("empty models = %#v, want non-nil empty slice", emptyResp.Models)
	}
	if strings.Contains(empty.Body.String(), `"models":null`) {
		t.Fatalf("empty models response encoded null: %s", empty.Body.String())
	}

	// Upstream failures return the standard 502 LLM_ERROR JSON envelope.
	setUpstream(http.StatusUnauthorized, `{"error":{"message":"invalid api key"}}`)
	failed := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"provider": "deepseek",
		"base_url": baseURL,
		"api_key":  "sk-wrong-key",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if failed.Code != http.StatusBadGateway {
		t.Fatalf("POST llm models upstream failure status = %d, want 502; body = %s", failed.Code, failed.Body.String())
	}
	errResp := decodeError(t, failed)
	if errResp.Error.Code != protocol.ErrCodeLLMError {
		t.Fatalf("upstream failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeLLMError)
	}
	if !strings.Contains(errResp.Error.Message, "HTTP 401") {
		t.Fatalf("upstream failure message = %q, want HTTP 401 detail", errResp.Error.Message)
	}
	if strings.Contains(failed.Body.String(), "sk-wrong-key") {
		t.Fatalf("upstream failure response leaked api key: %s", failed.Body.String())
	}

	// Invalid requests are validation errors.
	invalidBodies := []any{
		map[string]any{"provider": "custom"},
		map[string]any{"base_url": ""},
		map[string]any{"base_url": "ftp://example.com/v1"},
		map[string]any{"base_url": "not-a-url"},
		map[string]any{"base_url": "https://bad url/v1"},
	}
	for _, body := range invalidBodies {
		bad := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", body, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("POST llm models invalid %v status = %d, want 400; body = %s", body, bad.Code, bad.Body.String())
		}
		if errResp := decodeError(t, bad); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("invalid %v error code = %q, want %q", body, errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}

	// Malformed JSON is also rejected as a validation error.
	malformedReq := httptest.NewRequest(http.MethodPost, "/api/settings/llm/models", strings.NewReader("{"))
	malformedReq.Header.Set("Content-Type", "application/json")
	malformedReq.AddCookie(cookie)
	malformedReq.Header.Set(CSRFHeader, csrf)
	malformed := httptest.NewRecorder()
	h.ServeHTTP(malformed, malformedReq)
	if malformed.Code != http.StatusBadRequest {
		t.Fatalf("malformed llm models request status = %d, want 400; body = %s", malformed.Code, malformed.Body.String())
	}
	if errResp := decodeError(t, malformed); errResp.Error.Code != protocol.ErrCodeValidationError {
		t.Fatalf("malformed llm models error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
	}

	// Authentication and CSRF are enforced.
	unauth := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"base_url": baseURL,
	}, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated llm models status = %d, want 401", unauth.Code)
	}
	if errResp := decodeError(t, unauth); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated llm models error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
	noCSRF := doRequest(t, h, http.MethodPost, "/api/settings/llm/models", map[string]any{
		"base_url": baseURL,
	}, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("llm models without CSRF status = %d, want 403", noCSRF.Code)
	}
	if errResp := decodeError(t, noCSRF); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("llm models without CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}

	// Fetching models does not modify saved settings.
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if stored.LLMBaseURL != baseURL+"/" || stored.LLMModel != "saved-model" || stored.LLMAPIKey != "" {
		t.Fatalf("stored settings after model fetch = %+v, want saved base/model and cleared key", stored)
	}
}

func TestAuditAPI(t *testing.T) {
	h, st := newCoreTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	// Generate audit entries through core API writes.
	created := doRequest(t, h, http.MethodPost, "/api/enrollment-tokens", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if created.Code != http.StatusCreated {
		t.Fatalf("POST enrollment-tokens status = %d, body = %s", created.Code, created.Body.String())
	}
	var tok enrollmentTokenCreated
	if err := json.Unmarshal(created.Body.Bytes(), &tok); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	revoked := doRequest(t, h, http.MethodDelete, "/api/enrollment-tokens/"+tok.ID, nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if revoked.Code != http.StatusOK {
		t.Fatalf("DELETE enrollment-tokens status = %d, body = %s", revoked.Code, revoked.Body.String())
	}
	settings := doRequest(t, h, http.MethodPut, "/api/settings", map[string]any{"retention_days": 10}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if settings.Code != http.StatusOK {
		t.Fatalf("PUT settings status = %d, body = %s", settings.Code, settings.Body.String())
	}

	// Add an entry with fixed timestamps to test range filters.
	if _, err := st.AppendAudit(ctx, store.AuditEntry{
		TS: 123456789, Actor: "system", Action: "system.old", TargetType: "test", TargetID: "fixed", Detail: "direct",
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}

	// Full list: newest first, pagination metadata, no plaintext secrets.
	rec := doRequest(t, h, http.MethodGet, "/api/audit", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), tok.Token) {
		t.Fatalf("audit list leaked enrollment token: %s", rec.Body.String())
	}
	var resp auditListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode audit list: %v", err)
	}
	if resp.Total != 5 {
		t.Fatalf("audit total = %d, want 5; entries = %+v", resp.Total, resp.Entries)
	}
	if len(resp.Entries) != 5 {
		t.Fatalf("audit entries count = %d, want 5", len(resp.Entries))
	}
	if resp.Limit != protocol.DefaultAuditLimit || resp.Offset != 0 {
		t.Fatalf("audit pagination = limit %d offset %d, want defaults", resp.Limit, resp.Offset)
	}
	wantOrder := []string{audit.AuditActionSettingsUpdate, audit.AuditActionEnrollmentTokenRevoke, audit.AuditActionEnrollmentTokenCreate, audit.AuditActionLogin, "system.old"}
	for i, e := range resp.Entries {
		if e.Action != wantOrder[i] {
			t.Fatalf("audit entry %d action = %q, want %q (newest first)", i, e.Action, wantOrder[i])
		}
		if e.Actor == "" || e.RemoteIP == "" {
			// The direct fixed entry has no remote IP; API-generated entries do.
			if e.Action != "system.old" {
				t.Fatalf("audit entry missing actor/remote_ip: %+v", e)
			}
		}
	}
	if resp.Entries[2].TargetType != audit.AuditTargetEnrollmentToken || resp.Entries[2].TargetID != tok.ID {
		t.Fatalf("create audit target = %+v", resp.Entries[2])
	}
	if resp.Entries[2].RemoteIP != "192.0.2.1" {
		t.Fatalf("audit remote_ip = %q, want 192.0.2.1", resp.Entries[2].RemoteIP)
	}

	// Filter by action and actor.
	byAction := doRequest(t, h, http.MethodGet, "/api/audit?action="+url.QueryEscape(audit.AuditActionEnrollmentTokenCreate), nil, []*http.Cookie{cookie}, nil)
	if byAction.Code != http.StatusOK {
		t.Fatalf("GET audit by action status = %d, body = %s", byAction.Code, byAction.Body.String())
	}
	var actionResp auditListResponse
	if err := json.Unmarshal(byAction.Body.Bytes(), &actionResp); err != nil {
		t.Fatalf("decode filtered audit: %v", err)
	}
	if actionResp.Total != 1 || len(actionResp.Entries) != 1 || actionResp.Entries[0].Action != audit.AuditActionEnrollmentTokenCreate {
		t.Fatalf("audit action filter = %+v", actionResp)
	}

	byActor := doRequest(t, h, http.MethodGet, "/api/audit?actor=system", nil, []*http.Cookie{cookie}, nil)
	if byActor.Code != http.StatusOK {
		t.Fatalf("GET audit by actor status = %d, body = %s", byActor.Code, byActor.Body.String())
	}
	var actorResp auditListResponse
	if err := json.Unmarshal(byActor.Body.Bytes(), &actorResp); err != nil {
		t.Fatalf("decode actor-filtered audit: %v", err)
	}
	if actorResp.Total != 1 || len(actorResp.Entries) != 1 || actorResp.Entries[0].Actor != "system" {
		t.Fatalf("audit actor filter = %+v", actorResp)
	}

	// Time range and pagination.
	ranged := doRequest(t, h, http.MethodGet, "/api/audit?since=123456789&until=123456789", nil, []*http.Cookie{cookie}, nil)
	if ranged.Code != http.StatusOK {
		t.Fatalf("GET audit range status = %d, body = %s", ranged.Code, ranged.Body.String())
	}
	var rangeResp auditListResponse
	if err := json.Unmarshal(ranged.Body.Bytes(), &rangeResp); err != nil {
		t.Fatalf("decode ranged audit: %v", err)
	}
	if rangeResp.Total != 1 || len(rangeResp.Entries) != 1 || rangeResp.Entries[0].TargetID != "fixed" {
		t.Fatalf("audit time range = %+v", rangeResp)
	}

	paged := doRequest(t, h, http.MethodGet, "/api/audit?limit=1&offset=1", nil, []*http.Cookie{cookie}, nil)
	if paged.Code != http.StatusOK {
		t.Fatalf("GET audit paged status = %d, body = %s", paged.Code, paged.Body.String())
	}
	var pageResp auditListResponse
	if err := json.Unmarshal(paged.Body.Bytes(), &pageResp); err != nil {
		t.Fatalf("decode paged audit: %v", err)
	}
	if pageResp.Total != 5 || pageResp.Limit != 1 || pageResp.Offset != 1 || len(pageResp.Entries) != 1 {
		t.Fatalf("audit paging = %+v", pageResp)
	}
	if pageResp.Entries[0].Action != audit.AuditActionEnrollmentTokenRevoke {
		t.Fatalf("audit page entry = %+v, want second newest", pageResp.Entries[0])
	}

	// Invalid query parameters return 400 VALIDATION_ERROR.
	for query, message := range map[string]string{
		"limit=abc": "limit must be a positive integer",
		"limit=0":   "limit must be a positive integer",
		"limit=-1":  "limit must be a positive integer",
		"offset=-1": "offset must be a non-negative integer",
		"offset=x":  "offset must be a non-negative integer",
		"since=abc": "since must be a non-negative Unix millisecond timestamp",
		"until=-5":  "until must be a non-negative Unix millisecond timestamp",
	} {
		bad := doRequest(t, h, http.MethodGet, "/api/audit?"+query, nil, []*http.Cookie{cookie}, nil)
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("GET audit?%s status = %d, want 400; body = %s", query, bad.Code, bad.Body.String())
		}
		if errResp := decodeError(t, bad); errResp.Error.Code != protocol.ErrCodeValidationError || errResp.Error.Message != message {
			t.Fatalf("GET audit?%s error = %+v, want %q %q", query, errResp.Error, protocol.ErrCodeValidationError, message)
		}
	}

	// Audit route requires authentication.
	unauth := doRequest(t, h, http.MethodGet, "/api/audit", nil, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated audit status = %d, want 401", unauth.Code)
	}
	if errResp := decodeError(t, unauth); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated audit error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
}
