package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fugare/fugare/internal/agent"
	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/api"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/captcha"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/hub"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const (
	e2eAdminUser    = "admin"
	e2eAdminPass    = "e2e-admin-password"
	e2eCaptchaCode  = "K7M2P"
	e2eWaitTimeout  = 6 * time.Second
	e2ePollInterval = 10 * time.Millisecond
)

func e2eCaptcha() *captcha.Manager {
	return captcha.New(captcha.Options{
		Code: func() (string, error) { return e2eCaptchaCode, nil },
	})
}

func testLogger(t *testing.T) *log.Logger {
	t.Helper()
	return log.New(io.Discard, "", 0)
}

func e2eStaticFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<!doctype html><html><body><div id=\"app\">fugare</div></body></html>")},
		"install.sh": &fstest.MapFile{Data: []byte("#!/bin/sh\necho fugare-install\n")},
	}
}

func e2eStaticNetInfo() engine.StaticNetInfo {
	return engine.StaticNetInfo{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")},
		Gateways: []netip.Addr{netip.MustParseAddr("192.0.2.254")},
		DNS:      []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(ms int64) *fakeClock {
	return &fakeClock{now: time.UnixMilli(ms).UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) NowMS() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now.UnixMilli()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) AdvanceMS(ms int64) {
	c.Advance(time.Duration(ms) * time.Millisecond)
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(e2ePollInterval)
	}
}

// trackingListener remembers every accepted connection so stopping the center
// also terminates hijacked WebSocket connections, emulating a real outage.
type trackingListener struct {
	net.Listener
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

func newTrackingListener(ln net.Listener) *trackingListener {
	return &trackingListener{Listener: ln, conns: make(map[net.Conn]struct{})}
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	l.conns[c] = struct{}{}
	l.mu.Unlock()
	return c, nil
}

func (l *trackingListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	conns := make([]net.Conn, 0, len(l.conns))
	for c := range l.conns {
		conns = append(conns, c)
	}
	l.conns = nil
	l.mu.Unlock()
	err := l.Listener.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

type centerHarness struct {
	t         *testing.T
	ctx       context.Context
	clock     *fakeClock
	st        *store.Store
	decisions *application.DecisionService
	hub       *hub.Hub
	publisher *application.PolicyPublishService
	apiSrv    *api.Server
	handler   http.Handler
	client    *http.Client
	session   *http.Cookie
	csrf      string
	dbPath    string
	addr      string
	baseURL   string

	mu       sync.Mutex
	ln       *trackingListener
	httpSrv  *http.Server
	serveErr chan error
	running  bool
}

func newCenterHarness(t *testing.T) *centerHarness {
	t.Helper()
	ctx := context.Background()
	clock := newFakeClock(time.Now().UnixMilli())
	dbPath := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := application.NewAdminBootstrapService(st, nil).BootstrapAdmin(ctx, e2eAdminUser, e2eAdminPass, nil); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	logger := testLogger(t)
	coordinator := application.NewSyncCoordinator()
	decisions := application.NewDecisionService(st, clock.NowMS, logger, coordinator)
	serverSync := application.NewServerSyncService(st, logger)
	lifecycle := application.NewServerLifecycleService(st, logger)
	h, err := hub.New(hub.Config{
		Clock:             clock.NowMS,
		HeartbeatInterval: 150 * time.Millisecond,
		AckTimeout:        500 * time.Millisecond,
		RetryBackoff:      []time.Duration{20 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond},
		Logger:            logger,
	}, hub.Dependencies{
		Enrollment:  application.NewEnrollmentService(st, logger),
		Lifecycle:   lifecycle,
		Sync:        serverSync,
		Decisions:   decisions,
		Coordinator: coordinator,
	})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	decisionCommands := application.NewDecisionCommandService(decisions, h, coordinator)
	policyPublisher := application.NewPolicyPublishService(decisions, serverSync, h, coordinator, clock.NowMS, logger)
	logSourcePublisher := application.NewLogSourcePublishService(lifecycle, h, coordinator, clock.NowMS, logger)
	dryrunService := application.NewDryrunService(h)
	agentUpdateService := application.NewAgentUpdateService(lifecycle, h, application.NewAuditService(st, logger), logger)
	aiBackend := application.NewAIBackend(st, application.AIBackendOptions{
		Dryrun:        dryrunService,
		DryrunTimeout: 2 * time.Second,
		Now:           clock.NowMS,
	})
	aiService := application.NewAIService(
		application.NewAIChatService(st, application.AIChatServiceOptions{
			Backend:   aiBackend,
			LookupEnv: func(string) string { return "" },
		}),
		application.NewAIDraftService(st, application.AIDraftServiceOptions{
			Dryrun: aiBackend,
			Now:    clock.NowMS,
		}),
		application.NewAIReviewService(st, application.AIReviewServiceOptions{
			Publisher: policyPublisher,
			Now:       clock.NowMS,
		}),
	)
	ruleService := application.NewRuleService(st, policyPublisher, nil)
	logSourceService := application.NewLogSourceService(st, logSourcePublisher, nil)
	settingsPublisher := application.PolicyPublisherFunc(func(ctx context.Context) error {
		return policyPublisher.PublishPolicy(ctx)
	})
	apiSrv, err := api.New(api.Services{
		Queries:          application.NewQueryService(st),
		Auth:             application.NewAuthService(st, nil),
		Admin:            application.NewAdminService(st, nil),
		EnrollmentTokens: application.NewEnrollmentTokenService(st, nil),
		Settings:         application.NewSettingsService(st, settingsPublisher, nil),
	}, api.Config{
		StaticFS: e2eStaticFS(),
		Captcha:  e2eCaptcha(),
	})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	apiSrv.RegisterCoreAPI()
	apiSrv.RegisterAgentAPI(h)
	apiSrv.RegisterRulesAPI(ruleService)
	apiSrv.RegisterDecisionsAPI(decisionCommands)
	apiSrv.RegisterEventsAPI()
	apiSrv.RegisterLogSourcesAPI(logSourceService)
	apiSrv.RegisterServerOperationsAPI(agentUpdateService)
	apiSrv.RegisterAIAPI(aiService)

	c := &centerHarness{
		t:         t,
		ctx:       ctx,
		clock:     clock,
		st:        st,
		decisions: decisions,
		hub:       h,
		publisher: policyPublisher,
		apiSrv:    apiSrv,
		handler:   apiSrv.Handler(),
		client:    &http.Client{Timeout: 5 * time.Second},
		dbPath:    dbPath,
	}
	c.start()
	c.login()
	t.Cleanup(func() {
		c.stop()
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	return c
}

func (c *centerHarness) start() {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return
	}
	var (
		ln  net.Listener
		err error
	)
	if c.addr == "" {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			c.t.Fatalf("listen center: %v", err)
		}
		c.addr = ln.Addr().String()
		c.baseURL = "http://" + c.addr
	} else {
		for i := 0; i < 100; i++ {
			ln, err = net.Listen("tcp", c.addr)
			if err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			c.t.Fatalf("restart center on %s: %v", c.addr, err)
		}
	}
	tl := newTrackingListener(ln)
	srv := &http.Server{Handler: c.handler, ReadHeaderTimeout: 5 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(tl)
	}()
	c.ln = tl
	c.httpSrv = srv
	c.serveErr = errCh
	c.running = true
}

func (c *centerHarness) stop() {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	ln := c.ln
	srv := c.httpSrv
	errCh := c.serveErr
	c.running = false
	c.ln = nil
	c.httpSrv = nil
	c.serveErr = nil
	c.mu.Unlock()
	_ = ln.Close()
	_ = srv.Close()
	select {
	case <-errCh:
	case <-time.After(2 * time.Second):
	}
}

func (c *centerHarness) login() {
	c.t.Helper()
	status, body, _ := c.rawRequest(c.t, http.MethodGet, "/api/auth/captcha", nil, nil, nil)
	if status != http.StatusOK {
		c.t.Fatalf("GET /api/auth/captcha = %d %s", status, string(body))
	}
	var challenge struct {
		CaptchaID string `json:"captcha_id"`
		Image     string `json:"image"`
	}
	if err := json.Unmarshal(body, &challenge); err != nil || challenge.CaptchaID == "" || !strings.HasPrefix(challenge.Image, "data:image/png;base64,") {
		c.t.Fatalf("decode captcha %q: %v", string(body), err)
	}
	status, body, resp := c.rawRequest(c.t, http.MethodPost, "/api/auth/login", map[string]string{
		"username":     e2eAdminUser,
		"password":     e2eAdminPass,
		"captcha_id":   challenge.CaptchaID,
		"captcha_code": e2eCaptchaCode,
	}, nil, nil)
	if status != http.StatusOK {
		c.t.Fatalf("login = %d %s", status, string(body))
	}
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		c.t.Fatalf("decode login: %v", err)
	}
	if out.CSRFToken == "" {
		c.t.Fatal("login response missing csrf_token")
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == api.SessionCookieName {
			c.session = ck
		}
	}
	if c.session == nil {
		c.t.Fatal("login response missing session cookie")
	}
	c.csrf = out.CSRFToken
}

func (c *centerHarness) rawRequest(t *testing.T, method, path string, body any, cookie *http.Cookie, headers map[string]string) (int, []byte, *http.Response) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, path, err)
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
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s body: %v", method, path, err)
	}
	return resp.StatusCode, data, resp
}

func (c *centerHarness) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	headers := map[string]string{}
	if method != http.MethodGet && method != http.MethodHead {
		headers[api.CSRFHeader] = c.csrf
	}
	status, data, _ := c.rawRequest(t, method, path, body, c.session, headers)
	return status, data
}

func (c *centerHarness) post(t *testing.T, path string, body any) (int, []byte) {
	t.Helper()
	return c.do(t, http.MethodPost, path, body)
}

func (c *centerHarness) put(t *testing.T, path string, body any) (int, []byte) {
	t.Helper()
	return c.do(t, http.MethodPut, path, body)
}

func (c *centerHarness) get(t *testing.T, path string) (int, []byte) {
	t.Helper()
	return c.do(t, http.MethodGet, path, nil)
}

func (c *centerHarness) createEnrollmentToken(t *testing.T) (id, token string) {
	t.Helper()
	status, body := c.post(t, "/api/enrollment-tokens", map[string]any{})
	if status != http.StatusCreated {
		t.Fatalf("POST /api/enrollment-tokens = %d %s", status, string(body))
	}
	var out struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode enrollment token: %v", err)
	}
	if out.Token == "" || out.ID == "" {
		t.Fatalf("issued enrollment token response = %s", string(body))
	}
	return out.ID, out.Token
}

type agentCredentials struct {
	ServerID   string
	AgentToken string
	Hostname   string
	Version    string
}

func (c *centerHarness) enrollWithToken(t *testing.T, token, hostname, version string) (int, agentCredentials, []byte) {
	t.Helper()
	status, body, _ := c.rawRequest(t, http.MethodPost, "/api/agent/enroll", map[string]string{
		"token":    token,
		"hostname": hostname,
		"version":  version,
		"os":       "linux",
		"arch":     "amd64",
	}, nil, nil)
	creds := agentCredentials{Hostname: hostname, Version: version}
	if status == http.StatusCreated {
		var out struct {
			ServerID   string `json:"server_id"`
			AgentToken string `json:"agent_token"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode enroll response: %v", err)
		}
		creds.ServerID = out.ServerID
		creds.AgentToken = out.AgentToken
	}
	return status, creds, body
}

func (c *centerHarness) enrollAgent(t *testing.T, hostname, version string) agentCredentials {
	t.Helper()
	_, token := c.createEnrollmentToken(t)
	status, creds, body := c.enrollWithToken(t, token, hostname, version)
	if status != http.StatusCreated {
		t.Fatalf("POST /api/agent/enroll = %d %s", status, string(body))
	}
	if creds.ServerID == "" || creds.AgentToken == "" {
		t.Fatalf("enroll response = %s", string(body))
	}
	return creds
}

func (c *centerHarness) createRule(t *testing.T, rule protocol.Rule) protocol.Rule {
	t.Helper()
	status, body := c.post(t, "/api/rules", rule)
	if status != http.StatusCreated {
		t.Fatalf("POST /api/rules = %d %s", status, string(body))
	}
	var out protocol.Rule
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode created rule: %v", err)
	}
	return out
}

func (c *centerHarness) updateRule(t *testing.T, id string, patch map[string]any) protocol.Rule {
	t.Helper()
	status, body := c.put(t, "/api/rules/"+id, patch)
	if status != http.StatusOK {
		t.Fatalf("PUT /api/rules/%s = %d %s", id, status, string(body))
	}
	var out protocol.Rule
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode updated rule: %v", err)
	}
	return out
}

func (c *centerHarness) manualBan(t *testing.T, ip, scope, serverID string, durationSeconds int, reason string) (int, protocol.Decision, []byte) {
	t.Helper()
	payload := map[string]any{
		"ip":               ip,
		"scope":            scope,
		"duration_seconds": durationSeconds,
		"reason":           reason,
	}
	if serverID != "" {
		payload["server_id"] = serverID
	}
	status, body := c.post(t, "/api/decisions", payload)
	var d protocol.Decision
	if status == http.StatusCreated {
		if err := json.Unmarshal(body, &d); err != nil {
			t.Fatalf("decode manual ban response: %v", err)
		}
	}
	return status, d, body
}

func (c *centerHarness) unbanDecision(t *testing.T, id string) protocol.Decision {
	t.Helper()
	status, body := c.post(t, "/api/decisions/"+id+"/unban", nil)
	if status != http.StatusOK {
		t.Fatalf("POST /api/decisions/%s/unban = %d %s", id, status, string(body))
	}
	var d protocol.Decision
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatalf("decode unban response: %v", err)
	}
	return d
}

func (c *centerHarness) setGlobalWhitelist(t *testing.T, entries []string) {
	t.Helper()
	status, body := c.put(t, "/api/settings", map[string]any{"global_whitelist": entries})
	if status != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d %s", status, string(body))
	}
}

// setStoredGlobalWhitelistNoPublish updates the center settings directly
// without publishing a policy snapshot, simulating a whitelist change that an
// agent has not received yet.
func (c *centerHarness) setStoredGlobalWhitelistNoPublish(t *testing.T, entries []string) {
	t.Helper()
	settings, err := c.st.GetSettings(c.ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append([]string(nil), entries...)
	if err := c.st.PutSettings(c.ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
}

func (c *centerHarness) publishPolicy(t *testing.T) {
	t.Helper()
	if err := c.publisher.PublishPolicy(c.ctx); err != nil {
		t.Fatalf("PolicyPublishService.PublishPolicy: %v", err)
	}
}

func (c *centerHarness) server(t *testing.T, id string) store.Server {
	t.Helper()
	status, body := c.get(t, "/api/servers/"+id)
	if status != http.StatusOK {
		t.Fatalf("GET /api/servers/%s = %d %s", id, status, string(body))
	}
	var srv store.Server
	if err := json.Unmarshal(body, &srv); err != nil {
		t.Fatalf("decode server: %v", err)
	}
	return srv
}

func (c *centerHarness) waitServerOnline(t *testing.T, serverID string) store.Server {
	t.Helper()
	var srv store.Server
	waitFor(t, e2eWaitTimeout, "server "+serverID+" online", func() bool {
		s, err := c.st.GetServer(c.ctx, serverID)
		if err != nil {
			return false
		}
		srv = s
		return s.Online
	})
	return srv
}

func (c *centerHarness) waitServerOffline(t *testing.T, serverID string) {
	t.Helper()
	waitFor(t, e2eWaitTimeout, "server "+serverID+" offline", func() bool {
		s, err := c.st.GetServer(c.ctx, serverID)
		return err == nil && !s.Online
	})
}

type eventsResponse struct {
	Events []protocol.Event `json:"events"`
	Total  int64            `json:"total"`
	Limit  int              `json:"limit"`
	Offset int              `json:"offset"`
}

type decisionsResponse struct {
	Decisions []protocol.Decision `json:"decisions"`
	Total     int64               `json:"total"`
	Limit     int                 `json:"limit"`
	Offset    int                 `json:"offset"`
}

type auditResponse struct {
	Entries []store.AuditEntry `json:"entries"`
	Total   int64              `json:"total"`
	Limit   int                `json:"limit"`
	Offset  int                `json:"offset"`
}

func (c *centerHarness) listEventsAPI(t *testing.T, query string) eventsResponse {
	t.Helper()
	path := "/api/events"
	if query != "" {
		path += "?" + query
	}
	status, body := c.get(t, path)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, status, string(body))
	}
	var out eventsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode events: %v", err)
	}
	return out
}

func (c *centerHarness) listDecisionsAPI(t *testing.T, query string) decisionsResponse {
	t.Helper()
	path := "/api/decisions"
	if query != "" {
		path += "?" + query
	}
	status, body := c.get(t, path)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, status, string(body))
	}
	var out decisionsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode decisions: %v", err)
	}
	return out
}

func (c *centerHarness) listAuditAPI(t *testing.T, query string) auditResponse {
	t.Helper()
	path := "/api/audit"
	if query != "" {
		path += "?" + query
	}
	status, body := c.get(t, path)
	if status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, status, string(body))
	}
	var out auditResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	return out
}

func (c *centerHarness) findEvent(evID string) (protocol.Event, bool) {
	ev, err := c.st.GetEvent(c.ctx, evID)
	if err != nil {
		return protocol.Event{}, false
	}
	return ev, true
}

func (c *centerHarness) waitEvent(t *testing.T, kind, ip, decisionID string) protocol.Event {
	t.Helper()
	var found protocol.Event
	waitFor(t, e2eWaitTimeout, fmt.Sprintf("event kind=%s ip=%s decision=%s", kind, ip, decisionID), func() bool {
		events, err := c.st.ListEvents(c.ctx, store.EventFilter{
			Kind:  kind,
			IP:    ip,
			Limit: store.MaxEventLimit,
		})
		if err != nil {
			return false
		}
		for _, ev := range events {
			if decisionID == "" || ev.DecisionID == decisionID {
				found = ev
				return true
			}
		}
		return false
	})
	return found
}

func (c *centerHarness) waitAudit(t *testing.T, action, targetID, detailContains string) store.AuditEntry {
	t.Helper()
	var found store.AuditEntry
	waitFor(t, e2eWaitTimeout, fmt.Sprintf("audit action=%s target=%s", action, targetID), func() bool {
		entries, err := c.st.ListAudit(c.ctx, store.AuditFilter{Action: action, TargetID: targetID, Limit: store.MaxAuditLimit})
		if err != nil {
			return false
		}
		for _, e := range entries {
			if detailContains == "" || strings.Contains(e.Detail, detailContains) {
				found = e
				return true
			}
		}
		return false
	})
	return found
}

// --- Agent harness ---

type trackedEnforcer struct {
	*enforcer.Memory
	mu     sync.Mutex
	bans   map[string]int
	unbans map[string]int
}

func newTrackedEnforcer(mem *enforcer.Memory) *trackedEnforcer {
	return &trackedEnforcer{
		Memory: mem,
		bans:   make(map[string]int),
		unbans: make(map[string]int),
	}
}

func (e *trackedEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error {
	e.mu.Lock()
	e.bans[ip]++
	e.mu.Unlock()
	return e.Memory.Ban(ctx, ip, timeout)
}

func (e *trackedEnforcer) Unban(ctx context.Context, ip string) error {
	e.mu.Lock()
	e.unbans[ip]++
	e.mu.Unlock()
	return e.Memory.Unban(ctx, ip)
}

func (e *trackedEnforcer) unbanCount(ip string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.unbans[ip]
}

func (e *trackedEnforcer) banCount(ip string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bans[ip]
}

func (e *trackedEnforcer) isBanned(ip string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	list, err := e.Memory.List(ctx)
	if err != nil {
		return false
	}
	for _, x := range list {
		if x == ip {
			return true
		}
	}
	return false
}

type agentHarnessOptions struct {
	LocalWhitelist []string
	NetInfo        engine.NetInfo
	DryrunPaths    []string
}

type agentHarness struct {
	t              *testing.T
	center         *centerHarness
	creds          agentCredentials
	dbPath         string
	localWhitelist []string
	netInfo        engine.NetInfo
	dryrunPaths    []string

	mu      sync.Mutex
	st      *state.Store
	enf     *trackedEnforcer
	rt      *agent.Runtime
	cancel  context.CancelFunc
	done    chan error
	running bool
}

func newAgentHarness(t *testing.T, center *centerHarness, creds agentCredentials, opts agentHarnessOptions) *agentHarness {
	t.Helper()
	netInfo := opts.NetInfo
	if netInfo == nil {
		netInfo = e2eStaticNetInfo()
	}
	h := &agentHarness{
		t:              t,
		center:         center,
		creds:          creds,
		dbPath:         filepath.Join(t.TempDir(), "agent-"+sanitizeName(creds.Hostname)+".db"),
		localWhitelist: append([]string(nil), opts.LocalWhitelist...),
		netInfo:        netInfo,
		dryrunPaths:    append([]string(nil), opts.DryrunPaths...),
	}
	h.start()
	t.Cleanup(h.stop)
	return h
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "agent"
	}
	return b.String()
}

func (h *agentHarness) start() {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		return
	}
	st, err := state.Open(h.dbPath)
	if err != nil {
		h.t.Fatalf("state.Open: %v", err)
	}
	mem := enforcer.NewMemory(enforcer.WithClock(h.center.clock.Now))
	enf := newTrackedEnforcer(mem)
	ctx, cancel := context.WithCancel(context.Background())
	localSources := make([]agent.LocalLogSource, 0, len(h.dryrunPaths))
	for _, path := range h.dryrunPaths {
		localSources = append(localSources, agent.LocalLogSource{
			Descriptor: protocol.LogSource{
				Type:   protocol.LogSourceTypeFile,
				Path:   path,
				Format: "raw",
			},
		})
	}
	rt, err := agent.New(ctx, agent.Config{
		ServerID:          h.creds.ServerID,
		CenterURL:         h.center.baseURL,
		Token:             h.creds.AgentToken,
		Hostname:          h.creds.Hostname,
		Version:           h.creds.Version,
		OS:                "linux",
		Arch:              "amd64",
		State:             st,
		Enforcer:          enf,
		NetInfo:           h.netInfo,
		Clock:             h.center.clock,
		LocalWhitelist:    h.localWhitelist,
		LocalSources:      localSources,
		HeartbeatInterval: 100 * time.Millisecond,
		ReportInterval:    80 * time.Millisecond,
		SweepInterval:     20 * time.Millisecond,
		ReconnectMin:      20 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
		EventRetryMin:     20 * time.Millisecond,
		EventRetryMax:     100 * time.Millisecond,
		AckTimeout:        500 * time.Millisecond,
		WriteTimeout:      time.Second,
		Logger:            testLogger(h.t),
	})
	if err != nil {
		_ = st.Close()
		cancel()
		h.t.Fatalf("agent.New: %v", err)
	}
	done := make(chan error, 1)
	h.st = st
	h.enf = enf
	h.rt = rt
	h.cancel = cancel
	h.done = done
	h.running = true
	go func() {
		done <- rt.Run(ctx)
	}()
}

func (h *agentHarness) stop() {
	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return
	}
	cancel := h.cancel
	done := h.done
	st := h.st
	enf := h.enf
	h.running = false
	h.cancel = nil
	h.done = nil
	h.st = nil
	h.rt = nil
	h.enf = nil
	h.mu.Unlock()

	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		h.t.Errorf("agent %s did not stop in time", h.creds.Hostname)
	}
	if st != nil {
		_ = st.Close()
	}
	if enf != nil {
		_ = enf.Close()
	}
}

func (h *agentHarness) state() *state.Store {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.st
}

func (h *agentHarness) runtime() *agent.Runtime {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.rt
}

func (h *agentHarness) enforcer() *trackedEnforcer {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.enf
}

func (h *agentHarness) processLine(line string) {
	h.t.Helper()
	rt := h.runtime()
	if rt == nil {
		h.t.Fatalf("agent %s is not running", h.creds.Hostname)
	}
	if err := rt.ProcessLine(context.Background(), line); err != nil {
		h.t.Fatalf("ProcessLine(%q): %v", line, err)
	}
}

func (h *agentHarness) isBanned(ip string) bool {
	enf := h.enforcer()
	if enf == nil {
		return false
	}
	return enf.isBanned(ip)
}

func (h *agentHarness) queueDepth() int {
	st := h.state()
	if st == nil {
		return 0
	}
	depth, err := st.EventQueueDepth(context.Background())
	if err != nil {
		return 0
	}
	return depth
}

func (h *agentHarness) loadPolicy() (protocol.PolicySnapshot, error) {
	st := h.state()
	if st == nil {
		return protocol.PolicySnapshot{}, fmt.Errorf("agent %s is not running", h.creds.Hostname)
	}
	return st.LoadPolicySnapshot(context.Background())
}

func (h *agentHarness) waitPolicy(desc string, cond func(protocol.PolicySnapshot) bool) protocol.PolicySnapshot {
	h.t.Helper()
	var snap protocol.PolicySnapshot
	waitFor(h.t, e2eWaitTimeout, fmt.Sprintf("agent %s %s", h.creds.Hostname, desc), func() bool {
		s, err := h.loadPolicy()
		if err != nil {
			return false
		}
		if cond != nil && !cond(s) {
			return false
		}
		snap = s
		return true
	})
	return snap
}

func (h *agentHarness) waitRule(ruleID string) protocol.PolicySnapshot {
	h.t.Helper()
	return h.waitPolicy("policy rule "+ruleID, func(s protocol.PolicySnapshot) bool {
		for _, r := range s.Rules {
			if r.ID == ruleID {
				return true
			}
		}
		return false
	})
}

func (h *agentHarness) waitInitialSync() {
	h.t.Helper()
	h.center.waitServerOnline(h.t, h.creds.ServerID)
	h.waitPolicy("initial policy snapshot", nil)
}

func sshFailedLine(ip string) string {
	return fmt.Sprintf("Failed password for root from %s port 22 ssh2", ip)
}

func sshRule(id, name, scope string, threshold, banSeconds, maxBansPerMinute int) protocol.Rule {
	return protocol.Rule{
		ID:               id,
		Name:             name,
		Enabled:          true,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: "result", Operator: protocol.OperatorEq, Value: "failed"}},
		Threshold:        threshold,
		WindowSeconds:    60,
		BanSeconds:       banSeconds,
		Scope:            scope,
		MaxBansPerMinute: maxBansPerMinute,
	}
}
