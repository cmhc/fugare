package hub_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/hub"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
	"github.com/gorilla/websocket"
	_ "modernc.org/sqlite"
)

func fastConfig() hub.Config {
	return hub.Config{
		HeartbeatInterval: 15 * time.Second,
		AckTimeout:        500 * time.Millisecond,
		RetryBackoff:      []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond},
		Logger:            log.New(io.Discard, "", 0),
	}
}

type testEnv struct {
	t           *testing.T
	st          *store.Store
	h           *hub.Hub
	commands    *application.DecisionCommandService
	publisher   *application.PolicyPublishService
	logSources  *application.LogSourcePublishService
	dryrun      *application.DryrunService
	agentUpdate *application.AgentUpdateService
	httpSrv     *httptest.Server
	wsURL       string
	dbPath      string
	ctx         context.Context
}

func newTestEnv(t *testing.T, cfg hub.Config) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if cfg.Logger == nil {
		cfg.Logger = log.New(io.Discard, "", 0)
	}
	coordinator := application.NewSyncCoordinator()
	decisions := application.NewDecisionService(st, cfg.Clock, cfg.Logger, coordinator)
	serverSync := application.NewServerSyncService(st, cfg.Logger)
	lifecycle := application.NewServerLifecycleService(st, cfg.Logger)
	h, err := hub.New(cfg, hub.Dependencies{
		Enrollment:  application.NewEnrollmentService(st, cfg.Logger),
		Lifecycle:   lifecycle,
		Sync:        serverSync,
		Decisions:   decisions,
		Coordinator: coordinator,
	})
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	commands := application.NewDecisionCommandService(decisions, h, coordinator)
	publisher := application.NewPolicyPublishService(decisions, serverSync, h, coordinator, cfg.Clock, cfg.Logger)
	logSources := application.NewLogSourcePublishService(lifecycle, h, coordinator, cfg.Clock, cfg.Logger)
	dryrun := application.NewDryrunService(h)
	agentUpdate := application.NewAgentUpdateService(lifecycle, h, application.NewAuditService(st, cfg.Logger), cfg.Logger)
	httpSrv := newAgentTestServer(t, h)
	t.Cleanup(func() { httpSrv.Close() })
	return &testEnv{
		t:           t,
		st:          st,
		h:           h,
		commands:    commands,
		publisher:   publisher,
		logSources:  logSources,
		dryrun:      dryrun,
		agentUpdate: agentUpdate,
		httpSrv:     httpSrv,
		wsURL:       "ws" + strings.TrimPrefix(httpSrv.URL, "http"),
		dbPath:      dbPath,
		ctx:         context.Background(),
	}
}

// newAgentTestServer exposes the hub's agent enroll and WebSocket endpoints
// without importing the api package.
func newAgentTestServer(t *testing.T, h *hub.Hub) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req application.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeTestError(w, http.StatusBadRequest, protocol.ErrCodeValidationError, "invalid enroll request: "+err.Error())
			return
		}
		res, err := h.Enroll(r.Context(), req)
		if err != nil {
			code := apperr.Code(err)
			status := http.StatusInternalServerError
			message := "internal server error"
			switch code {
			case protocol.ErrCodeEnrollTokenUsed:
				status, message = http.StatusConflict, err.Error()
			case protocol.ErrCodeEnrollTokenInvalid:
				status, message = http.StatusUnauthorized, err.Error()
			case protocol.ErrCodeEnrollTokenExpired:
				status, message = http.StatusGone, err.Error()
			case protocol.ErrCodeValidationError:
				status, message = http.StatusBadRequest, err.Error()
			default:
				code = protocol.ErrCodeInternal
			}
			writeTestError(w, status, code, message)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("GET /api/agent/ws", h.ServeWS)
	return httptest.NewServer(mux)
}

func writeTestError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocol.ErrorResponse{
		Error: protocol.ErrorDetail{Code: code, Message: message},
	})
}

func (e *testEnv) enrollAgent(hostname string) (serverID, token string) {
	e.t.Helper()
	issued, err := e.st.CreateEnrollmentToken(e.ctx, "admin", time.Hour)
	if err != nil {
		e.t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res, err := e.h.Enroll(e.ctx, application.EnrollRequest{
		Token:    issued.Token,
		Hostname: hostname,
		Version:  "0.1.0",
		OS:       "linux",
		Arch:     "amd64",
	})
	if err != nil {
		e.t.Fatalf("hub.Enroll: %v", err)
	}
	return res.ServerID, res.AgentToken
}

func (e *testEnv) getServer(id string) store.Server {
	e.t.Helper()
	srv, err := e.st.GetServer(e.ctx, id)
	if err != nil {
		e.t.Fatalf("GetServer(%s): %v", id, err)
	}
	return srv
}

func (e *testEnv) getDecision(id string) protocol.Decision {
	e.t.Helper()
	d, err := e.st.GetDecision(e.ctx, id)
	if err != nil {
		e.t.Fatalf("GetDecision(%s): %v", id, err)
	}
	return d
}

func (e *testEnv) auditByAction(action string) []store.AuditEntry {
	e.t.Helper()
	entries, err := e.st.ListAudit(e.ctx, store.AuditFilter{Action: action, Limit: 200})
	if err != nil {
		e.t.Fatalf("ListAudit(%s): %v", action, err)
	}
	return entries
}

func testRule(id string) protocol.Rule {
	return protocol.Rule{
		ID:               id,
		Name:             "SSH brute force " + id,
		Enabled:          true,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: "user", Operator: protocol.OperatorEq, Value: "root"}},
		Threshold:        3,
		WindowSeconds:    60,
		BanSeconds:       300,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 10,
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

var errReadTimeout = errors.New("test client read timeout")

type wsClient struct {
	t        *testing.T
	conn     *websocket.Conn
	serverID string

	msgs chan protocol.Envelope
	mu   sync.Mutex
	err  error
}

func newWSClient(t *testing.T, conn *websocket.Conn, serverID string) *wsClient {
	t.Helper()
	c := &wsClient{
		t:        t,
		conn:     conn,
		serverID: serverID,
		msgs:     make(chan protocol.Envelope, 256),
	}
	conn.SetReadLimit(protocol.MaxMessageSize)
	go func() {
		defer close(c.msgs)
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				c.setErr(err)
				return
			}
			env, err := protocol.ParseEnvelope(data)
			if err != nil {
				c.setErr(fmt.Errorf("parse envelope: %w", err))
				return
			}
			c.msgs <- env
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return c
}

func (c *wsClient) setErr(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
}

func (c *wsClient) getErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		return io.EOF
	}
	return c.err
}

func (c *wsClient) read(timeout time.Duration) (protocol.Envelope, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case env, ok := <-c.msgs:
		if !ok {
			return protocol.Envelope{}, c.getErr()
		}
		return env, nil
	case <-timer.C:
		return protocol.Envelope{}, errReadTimeout
	}
}

func (c *wsClient) close() {
	_ = c.conn.Close()
}

func (c *wsClient) send(typ, id, serverID string, payload any) protocol.Envelope {
	c.t.Helper()
	env, err := protocol.NewEnvelope(typ, id, serverID, protocol.NowMS(), payload)
	if err != nil {
		c.t.Fatalf("NewEnvelope(%s): %v", typ, err)
	}
	data, err := env.Marshal()
	if err != nil {
		c.t.Fatalf("Marshal envelope %s: %v", typ, err)
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err := c.conn.WriteMessage(websocket.TextMessage, data); err != nil {
		c.t.Fatalf("write %s: %v", typ, err)
	}
	return env
}

func (c *wsClient) sendEvent(ev protocol.Event) protocol.Envelope {
	return c.send(protocol.TypeEvent, ev.ID, ev.ServerID, ev)
}

func (c *wsClient) ack(env protocol.Envelope, ok bool, code string) {
	c.send(protocol.TypeAck, protocol.NewID(), "", protocol.Ack{MessageID: env.ID, OK: ok, ErrorCode: code})
}

func (c *wsClient) readTyped(typ string) protocol.Envelope {
	c.t.Helper()
	env, err := c.read(3 * time.Second)
	if err != nil {
		c.t.Fatalf("read %s: %v", typ, err)
	}
	if env.Type != typ {
		c.t.Fatalf("got message type %q, want %q (payload=%s)", env.Type, typ, env.Payload)
	}
	return env
}

func (c *wsClient) expectNoMessage(t *testing.T, dur time.Duration) {
	t.Helper()
	env, err := c.read(dur)
	if err == nil {
		t.Fatalf("unexpected %s message payload=%s", env.Type, env.Payload)
	}
	if !errors.Is(err, errReadTimeout) {
		t.Fatalf("expected no message, got read error: %v", err)
	}
}

func decodePayload[T any](t *testing.T, env protocol.Envelope) T {
	t.Helper()
	var v T
	if err := env.DecodePayload(&v); err != nil {
		t.Fatalf("decode %s payload %s: %v", env.Type, env.Payload, err)
	}
	return v
}

func isReliableCenterType(typ string) bool {
	switch typ {
	case protocol.TypePolicySnapshot, protocol.TypeBan, protocol.TypeUnban:
		return true
	default:
		return false
	}
}

// readAckFor reads until the ack for eventID arrives. Reliable center messages
// encountered along the way are collected and acknowledged so they do not
// trigger retries.
func (c *wsClient) readAckFor(eventID string, extras *[]protocol.Envelope) protocol.Ack {
	c.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			c.t.Fatalf("timed out waiting for ack of event %s", eventID)
		}
		env, err := c.read(remaining)
		if err != nil {
			c.t.Fatalf("read while waiting for ack of %s: %v", eventID, err)
		}
		if env.Type == protocol.TypeAck {
			ack := decodePayload[protocol.Ack](c.t, env)
			if ack.MessageID == eventID {
				return ack
			}
			continue
		}
		if isReliableCenterType(env.Type) {
			c.ack(env, true, "")
		}
		if extras != nil {
			*extras = append(*extras, env)
		}
	}
}

func (c *wsClient) start(hostname string) protocol.CenterHello {
	c.t.Helper()
	c.send(protocol.TypeHello, protocol.NewID(), "", protocol.AgentHello{
		Hostname:     hostname,
		Version:      "0.1.0",
		OS:           "linux",
		Arch:         "amd64",
		EnforcerMode: protocol.EnforcerMemory,
	})
	helloEnv := c.readTyped(protocol.TypeHello)
	hello := decodePayload[protocol.CenterHello](c.t, helloEnv)
	if hello.ServerID != c.serverID {
		c.t.Fatalf("center hello server_id = %q, want %q", hello.ServerID, c.serverID)
	}
	c.send(protocol.TypeReportState, protocol.NewID(), "", protocol.ReportState{
		Online:               true,
		Version:              "0.1.0",
		Hostname:             hostname,
		EnforcerMode:         protocol.EnforcerMemory,
		ActiveBans:           []string{},
		PausedRules:          []string{},
		QueueDepth:           0,
		AgentUpdateSupported: true,
	})
	return hello
}

func (c *wsClient) sync() (protocol.Envelope, protocol.PolicySnapshot) {
	c.t.Helper()
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	snapEnv := c.readTyped(protocol.TypePolicySnapshot)
	snap := decodePayload[protocol.PolicySnapshot](c.t, snapEnv)
	return snapEnv, snap
}

func (e *testEnv) connect(token, serverID string) *wsClient {
	e.t.Helper()
	header := http.Header{}
	header.Set("Authorization", "Bearer "+token)
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
	conn, resp, err := dialer.Dial(e.wsURL+"/api/agent/ws", header)
	if err != nil {
		if resp != nil {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			e.t.Fatalf("dial agent ws: %v (status %d body %s)", err, resp.StatusCode, body)
		}
		e.t.Fatalf("dial agent ws: %v", err)
	}
	return newWSClient(e.t, conn, serverID)
}

func (e *testEnv) connectSynced(token, serverID, hostname string, activeBans int) *wsClient {
	e.t.Helper()
	c := e.connect(token, serverID)
	c.start(hostname)
	snapEnv, _ := c.sync()
	c.ack(snapEnv, true, "")
	for i := 0; i < activeBans; i++ {
		banEnv := c.readTyped(protocol.TypeBan)
		c.ack(banEnv, true, "")
	}
	return c
}

func httpPostJSON(t *testing.T, url string, body any) (*http.Response, []byte) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, respBody
}

func expectErrorCode(t *testing.T, status int, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("HTTP status = %d, want %d; body = %s", status, wantStatus, body)
	}
	var env protocol.ErrorResponse
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error response %s: %v", body, err)
	}
	if env.Error.Code != wantCode {
		t.Fatalf("error code = %q, want %q; body = %s", env.Error.Code, wantCode, body)
	}
}

func TestEnrollAuth(t *testing.T) {
	e := newTestEnv(t, fastConfig())

	// A valid one-time token enrolls without any session cookie or CSRF token.
	issued, err := e.st.CreateEnrollmentToken(e.ctx, "admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	resp, body := httpPostJSON(t, e.httpSrv.URL+"/api/agent/enroll", map[string]string{
		"token":    issued.Token,
		"hostname": "web-1",
		"version":  "0.1.0",
		"os":       "linux",
		"arch":     "amd64",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll status = %d, want 201; body = %s", resp.StatusCode, body)
	}
	var enrolled application.EnrollResponse
	if err := json.Unmarshal(body, &enrolled); err != nil {
		t.Fatalf("decode enroll response: %v", err)
	}
	if enrolled.ServerID == "" || enrolled.AgentToken == "" {
		t.Fatalf("enroll response = %+v, want server_id and agent_token", enrolled)
	}
	rawToken, err := base64.RawURLEncoding.DecodeString(enrolled.AgentToken)
	if err != nil || len(rawToken) != store.AgentTokenBytes {
		t.Fatalf("agent token decodes to %d bytes (err %v), want %d", len(rawToken), err, store.AgentTokenBytes)
	}
	srv := e.getServer(enrolled.ServerID)
	if srv.AgentTokenHash == "" || srv.AgentTokenHash == enrolled.AgentToken {
		t.Fatalf("agent_token_hash = %q, must be a non-plaintext hash", srv.AgentTokenHash)
	}
	if srv.Hostname != "web-1" || srv.Version != "0.1.0" || srv.OS != "linux" || srv.Arch != "amd64" {
		t.Fatalf("enrolled server = %+v", srv)
	}
	if got, err := e.st.GetServerByAgentToken(e.ctx, enrolled.AgentToken); err != nil || got.ID != enrolled.ServerID {
		t.Fatalf("GetServerByAgentToken = %+v, %v; want %s", got, err, enrolled.ServerID)
	}

	// The token is single-use: second enroll returns 409 ENROLL_TOKEN_USED.
	resp, body = httpPostJSON(t, e.httpSrv.URL+"/api/agent/enroll", map[string]string{
		"token":    issued.Token,
		"hostname": "web-2",
		"version":  "0.1.0",
		"os":       "linux",
		"arch":     "amd64",
	})
	expectErrorCode(t, resp.StatusCode, body, http.StatusConflict, protocol.ErrCodeEnrollTokenUsed)

	// Unknown token returns 401 ENROLL_TOKEN_INVALID.
	resp, body = httpPostJSON(t, e.httpSrv.URL+"/api/agent/enroll", map[string]string{
		"token":    "not-a-real-token",
		"hostname": "web-3",
		"version":  "0.1.0",
		"os":       "linux",
		"arch":     "amd64",
	})
	expectErrorCode(t, resp.StatusCode, body, http.StatusUnauthorized, protocol.ErrCodeEnrollTokenInvalid)

	// Expired token returns 410 ENROLL_TOKEN_EXPIRED.
	expired, err := e.st.CreateEnrollmentToken(e.ctx, "admin", time.Millisecond)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken expired: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	resp, body = httpPostJSON(t, e.httpSrv.URL+"/api/agent/enroll", map[string]string{
		"token":    expired.Token,
		"hostname": "web-expired",
		"version":  "0.1.0",
		"os":       "linux",
		"arch":     "amd64",
	})
	expectErrorCode(t, resp.StatusCode, body, http.StatusGone, protocol.ErrCodeEnrollTokenExpired)

	// Validation failures return 400 VALIDATION_ERROR and do not consume the
	// token.
	valid, err := e.st.CreateEnrollmentToken(e.ctx, "admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken valid: %v", err)
	}
	resp, body = httpPostJSON(t, e.httpSrv.URL+"/api/agent/enroll", map[string]string{
		"token":   valid.Token,
		"version": "0.1.0",
	})
	expectErrorCode(t, resp.StatusCode, body, http.StatusBadRequest, protocol.ErrCodeValidationError)
	resp, body = httpPostJSON(t, e.httpSrv.URL+"/api/agent/enroll", map[string]string{
		"token":    valid.Token,
		"hostname": "web-valid",
		"version":  "0.1.0",
		"os":       "linux",
		"arch":     "amd64",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("enroll after validation failure status = %d, body = %s", resp.StatusCode, body)
	}

	// WS without bearer or with an unknown bearer is 401 AGENT_AUTH_FAILED.
	for _, token := range []string{"", "wrong-agent-token"} {
		req, err := http.NewRequest(http.MethodGet, e.httpSrv.URL+"/api/agent/ws", nil)
		if err != nil {
			t.Fatalf("new ws request: %v", err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		wsResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET /api/agent/ws: %v", err)
		}
		wsBody, _ := io.ReadAll(wsResp.Body)
		_ = wsResp.Body.Close()
		expectErrorCode(t, wsResp.StatusCode, wsBody, http.StatusUnauthorized, protocol.ErrCodeAgentAuthFailed)
	}

	// A websocket dial with a bad bearer also fails with 401 AGENT_AUTH_FAILED.
	header := http.Header{}
	header.Set("Authorization", "Bearer wrong-agent-token")
	_, dialResp, dialErr := websocket.DefaultDialer.Dial(e.wsURL+"/api/agent/ws", header)
	if dialErr == nil {
		t.Fatal("dial with wrong agent token unexpectedly succeeded")
	}
	if dialResp == nil || dialResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("dial bad token status = %v, want 401", dialResp)
	}
	_ = dialResp.Body.Close()
}

func TestWSHandshake(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("host-1")

	c := e.connect(tok, sid)
	hello := c.start("host-1")
	if hello.CenterTime <= 0 {
		t.Fatalf("center hello center_time = %d, want > 0", hello.CenterTime)
	}
	if hello.HeartbeatIntervalSeconds != protocol.HeartbeatIntervalSeconds {
		t.Fatalf("heartbeat_interval_seconds = %d, want %d", hello.HeartbeatIntervalSeconds, protocol.HeartbeatIntervalSeconds)
	}

	srv := e.getServer(sid)
	if !srv.Online || srv.LastSeenAt <= 0 {
		t.Fatalf("server after hello online=%v last_seen_at=%d, want online with timestamp", srv.Online, srv.LastSeenAt)
	}

	// report_state is persisted; send it before sync_done so the snapshot read
	// happens after the server processed it in order.
	c.send(protocol.TypeReportState, protocol.NewID(), "", protocol.ReportState{
		Online:       true,
		Version:      "0.2.0",
		Hostname:     "host-1",
		EnforcerMode: protocol.EnforcerNftables,
		ActiveBans:   []string{"203.0.113.9"},
		PausedRules:  []string{"rule-1"},
		QueueDepth:   3,
	})
	snapEnv, snap := c.sync()
	if snap.Revision != 0 || len(snap.Rules) != 0 || len(snap.ActiveCenterDecisionIDs) != 0 || len(snap.GlobalWhitelist) != 0 {
		t.Fatalf("initial policy snapshot = %+v, want default empty policy", snap)
	}
	c.ack(snapEnv, true, "")

	srv = e.getServer(sid)
	if !srv.Online || srv.Version != "0.2.0" || srv.EnforcerMode != protocol.EnforcerNftables {
		t.Fatalf("server after report_state = %+v", srv)
	}
	if srv.QueueDepth != 3 || len(srv.ActiveBans) != 1 || srv.ActiveBans[0] != "203.0.113.9" || len(srv.PausedRules) != 1 || srv.PausedRules[0] != "rule-1" {
		t.Fatalf("server report_state fields not persisted: %+v", srv)
	}

	c.close()
	waitFor(t, 2*time.Second, "server offline after disconnect", func() bool {
		return !e.getServer(sid).Online
	})
}

func TestGlobalFanout(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-a")
	sidB, tokB := e.enrollAgent("agent-b")
	a := e.connectSynced(tokA, sidA, "agent-a", 0)
	b := e.connectSynced(tokB, sidB, "agent-b", 0)

	now := protocol.NowMS()
	ip := "203.0.113.10"
	decisionID := protocol.NewID()
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         now,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-global",
		IP:         ip,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "ssh brute force",
		DecisionID: decisionID,
		BanSeconds: 300,
		ExpiresAt:  now + 300_000,
		Evidence:   []protocol.Evidence{{TS: now, Line: "Failed password for root from " + ip, Fields: map[string]string{"ip": ip}}},
	}
	a.sendEvent(ev)
	var aExtras []protocol.Envelope
	ack := a.readAckFor(ev.ID, &aExtras)
	if !ack.OK || ack.MessageID != ev.ID {
		t.Fatalf("source ack = %+v, want ok for %s", ack, ev.ID)
	}
	bBanEnv := b.readTyped(protocol.TypeBan)
	bBan := decodePayload[protocol.Ban](t, bBanEnv)
	b.ack(bBanEnv, true, "")

	var sourceBan *protocol.Ban
	for i := range aExtras {
		if aExtras[i].Type == protocol.TypeBan {
			p := decodePayload[protocol.Ban](t, aExtras[i])
			sourceBan = &p
		}
	}
	if sourceBan == nil {
		be := a.readTyped(protocol.TypeBan)
		p := decodePayload[protocol.Ban](t, be)
		a.ack(be, true, "")
		sourceBan = &p
	}

	for name, ban := range map[string]protocol.Ban{"source": *sourceBan, "other": bBan} {
		if ban.DecisionID != decisionID || ban.IP != ip || ban.Scope != protocol.ScopeGlobal || ban.Reason != ev.Reason ||
			ban.DurationSeconds != ev.BanSeconds || ban.ExpiresAt != ev.ExpiresAt || ban.RuleID != ev.RuleID {
			t.Fatalf("%s ban payload = %+v, unexpected", name, ban)
		}
	}

	d := e.getDecision(decisionID)
	if d.Scope != protocol.ScopeGlobal || d.Source != protocol.SourceCenter || d.Action != protocol.ActionBan ||
		d.Status != protocol.StatusActive || d.IP != ip || d.DurationSeconds != ev.BanSeconds ||
		d.ExpiresAt != ev.ExpiresAt || d.RuleID != ev.RuleID || d.CreatedAt <= 0 || d.CreatedBy == "" {
		t.Fatalf("global decision = %+v", d)
	}
	storedEv, err := e.st.GetEvent(e.ctx, ev.ID)
	if err != nil || storedEv.IP != ip || storedEv.Kind != protocol.KindRuleMatch || storedEv.DecisionID != decisionID {
		t.Fatalf("stored event = %+v, err %v", storedEv, err)
	}
	audits := e.auditByAction(audit.AuditActionRuleMatchBan)
	foundAudit := false
	for _, entry := range audits {
		if entry.TargetID == decisionID && entry.Actor == "agent:"+sidA {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("missing rule_match ban audit for %s: %+v", decisionID, audits)
	}

	// Duplicate event id is acked idempotently without creating or broadcasting
	// another decision.
	a.sendEvent(ev)
	var dupExtras []protocol.Envelope
	dupAck := a.readAckFor(ev.ID, &dupExtras)
	if !dupAck.OK {
		t.Fatalf("duplicate event ack = %+v, want ok", dupAck)
	}
	if len(dupExtras) != 0 {
		t.Fatalf("duplicate event broadcast messages: %+v", dupExtras)
	}
	b.expectNoMessage(t, 150*time.Millisecond)

	// Same decision_id from a different event id is also idempotent.
	ev2 := ev
	ev2.ID = protocol.NewID()
	a.sendEvent(ev2)
	var sameDecisionExtras []protocol.Envelope
	sameAck := a.readAckFor(ev2.ID, &sameDecisionExtras)
	if !sameAck.OK || len(sameDecisionExtras) != 0 {
		t.Fatalf("same decision_id ack=%+v extras=%+v, want ok and no broadcast", sameAck, sameDecisionExtras)
	}
	b.expectNoMessage(t, 150*time.Millisecond)
	count, err := e.st.CountDecisions(e.ctx, store.DecisionFilter{IP: ip, Limit: 1})
	if err != nil || count != 1 {
		t.Fatalf("decision count for %s = %d (err %v), want 1", ip, count, err)
	}

	// Whitelisted and loopback addresses are rejected: event and audit only,
	// no decision and no broadcast.
	settings, err := e.st.GetSettings(e.ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append(settings.GlobalWhitelist, "198.51.100.0/24")
	if err := e.st.PutSettings(e.ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	for _, protectedIP := range []string{"198.51.100.7", "127.0.0.1"} {
		protectedEv := protocol.Event{
			ID:         protocol.NewID(),
			ServerID:   sidA,
			TS:         protocol.NowMS(),
			Kind:       protocol.KindRuleMatch,
			RuleID:     "rule-global",
			IP:         protectedIP,
			Scope:      protocol.ScopeGlobal,
			Action:     protocol.ActionBan,
			Reason:     "attack from protected ip",
			DecisionID: protocol.NewID(),
			BanSeconds: 300,
			ExpiresAt:  protocol.NowMS() + 300_000,
		}
		// Keep expires_at == ts + ban_seconds*1000.
		protectedEv.ExpiresAt = protectedEv.TS + 300_000
		a.sendEvent(protectedEv)
		var extras []protocol.Envelope
		pAck := a.readAckFor(protectedEv.ID, &extras)
		if !pAck.OK || len(extras) != 0 {
			t.Fatalf("protected event %s ack=%+v extras=%+v, want ok and no broadcast", protectedIP, pAck, extras)
		}
		if _, err := e.st.GetDecision(e.ctx, protectedEv.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
			t.Fatalf("protected event %s created decision: %v", protectedIP, err)
		}
		if _, err := e.st.GetEvent(e.ctx, protectedEv.ID); err != nil {
			t.Fatalf("protected event %s not stored: %v", protectedIP, err)
		}
		b.expectNoMessage(t, 120*time.Millisecond)
	}
	if rejected := e.auditByAction(audit.AuditActionRuleMatchRejected); len(rejected) != 2 {
		t.Fatalf("rejected audit count = %d, want 2", len(rejected))
	}
}

func TestManualBanDelivery(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-a")
	sidB, tokB := e.enrollAgent("agent-b")
	a := e.connectSynced(tokA, sidA, "agent-a", 0)
	b := e.connectSynced(tokB, sidB, "agent-b", 0)
	ctx := e.ctx

	// Global manual ban defaults to 3600 seconds and reaches both online agents.
	g, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.20", Scope: protocol.ScopeGlobal, Reason: "manual global", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban global: %v", err)
	}
	if g.DurationSeconds != protocol.DefaultManualBanSeconds || g.ExpiresAt-g.CreatedAt != int64(protocol.DefaultManualBanSeconds)*1000 {
		t.Fatalf("manual ban duration = %d expires_at-created_at = %d", g.DurationSeconds, g.ExpiresAt-g.CreatedAt)
	}
	if g.Scope != protocol.ScopeGlobal || g.Source != protocol.SourceCenter || g.Status != protocol.StatusActive || g.CreatedBy != "admin" || g.ServerID != "" {
		t.Fatalf("global manual decision = %+v", g)
	}
	for name, c := range map[string]*wsClient{"a": a, "b": b} {
		env := c.readTyped(protocol.TypeBan)
		ban := decodePayload[protocol.Ban](t, env)
		if ban.DecisionID != g.ID || ban.IP != g.IP || ban.Scope != protocol.ScopeGlobal || ban.Reason != g.Reason ||
			ban.DurationSeconds != g.DurationSeconds || ban.ExpiresAt != g.ExpiresAt {
			t.Fatalf("%s manual ban payload = %+v, want decision %+v", name, ban, g)
		}
		c.ack(env, true, "")
	}

	// Local manual ban is delivered only to its target server.
	l, err := e.commands.Ban(ctx, application.ManualBanInput{
		IP: "203.0.113.21", Scope: protocol.ScopeLocal, ServerID: sidA,
		DurationSeconds: 600, Reason: "manual local", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("Ban local: %v", err)
	}
	if l.Scope != protocol.ScopeLocal || l.ServerID != sidA || l.DurationSeconds != 600 {
		t.Fatalf("local manual decision = %+v", l)
	}
	lEnv := a.readTyped(protocol.TypeBan)
	lBan := decodePayload[protocol.Ban](t, lEnv)
	if lBan.DecisionID != l.ID || lBan.Scope != protocol.ScopeLocal || lBan.IP != l.IP {
		t.Fatalf("local ban payload = %+v", lBan)
	}
	a.ack(lEnv, true, "")
	b.expectNoMessage(t, 150*time.Millisecond)

	// Loopback, global whitelist, invalid duration, and unknown server are
	// rejected without creating a decision.
	settings, err := e.st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = append(settings.GlobalWhitelist, "203.0.113.22")
	if err := e.st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	for _, req := range []application.ManualBanInput{
		{IP: "203.0.113.22", Scope: protocol.ScopeGlobal, Reason: "whitelisted", Actor: "admin"},
		{IP: "127.0.0.1", Scope: protocol.ScopeGlobal, Reason: "loopback", Actor: "admin"},
	} {
		_, err := e.commands.Ban(ctx, req)
		if !errors.Is(err, application.ErrWhitelistProtected) || apperr.Code(err) != protocol.ErrCodeWhitelistProtected {
			t.Fatalf("Ban(%s) error = %v code=%q, want WHITELIST_PROTECTED", req.IP, err, apperr.Code(err))
		}
	}
	if _, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.23", Scope: protocol.ScopeGlobal, DurationSeconds: 10, Reason: "bad duration", Actor: "admin"}); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("Ban invalid duration error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}
	if _, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.23", Scope: protocol.ScopeLocal, ServerID: "missing-server", Reason: "missing", Actor: "admin"}); apperr.Code(err) != protocol.ErrCodeNotFound {
		t.Fatalf("Ban unknown server error = %v code=%q, want NOT_FOUND", err, apperr.Code(err))
	}

	// Local unban reaches only the target server.
	removedLocal, err := e.commands.Unban(ctx, l.ID, "admin")
	if err != nil || removedLocal.Status != protocol.StatusRemoved {
		t.Fatalf("Unban local = %+v, %v", removedLocal, err)
	}
	lUnbanEnv := a.readTyped(protocol.TypeUnban)
	lUnban := decodePayload[protocol.Unban](t, lUnbanEnv)
	if lUnban.DecisionID != l.ID || lUnban.IP != l.IP || !strings.Contains(lUnban.Reason, "admin") {
		t.Fatalf("local unban payload = %+v", lUnban)
	}
	a.ack(lUnbanEnv, true, "")
	b.expectNoMessage(t, 150*time.Millisecond)

	// Global unban reaches both agents; repeated unban is idempotent and does
	// not rebroadcast.
	if removed, err := e.commands.Unban(ctx, g.ID, "admin"); err != nil || removed.Status != protocol.StatusRemoved {
		t.Fatalf("Unban global = %+v, %v", removed, err)
	} else {
		if dd := e.getDecision(g.ID); dd.Status != protocol.StatusRemoved {
			t.Fatalf("decision %s status = %q, want removed", g.ID, dd.Status)
		}
	}
	for name, c := range map[string]*wsClient{"a": a, "b": b} {
		env := c.readTyped(protocol.TypeUnban)
		unban := decodePayload[protocol.Unban](t, env)
		if unban.DecisionID != g.ID || unban.IP != g.IP {
			t.Fatalf("%s unban payload = %+v", name, unban)
		}
		c.ack(env, true, "")
	}
	if again, err := e.commands.Unban(ctx, g.ID, "admin"); err != nil || again.Status != protocol.StatusRemoved {
		t.Fatalf("repeat Unban = %+v, %v", again, err)
	}
	a.expectNoMessage(t, 150*time.Millisecond)
	b.expectNoMessage(t, 150*time.Millisecond)
	if _, err := e.commands.Unban(ctx, "missing-decision", "admin"); !errors.Is(err, application.ErrNotFound) {
		t.Fatalf("Unban missing error = %v, want ErrDecisionNotFound", err)
	}

	// Audit entries record the manual ban/unban writes.
	banAudits := e.auditByAction(audit.AuditActionBanCreate)
	if len(banAudits) != 2 {
		t.Fatalf("ban.create audit count = %d, want 2", len(banAudits))
	}
	unbanAudits := e.auditByAction(audit.AuditActionUnban)
	if len(unbanAudits) != 2 {
		t.Fatalf("unban audit count = %d, want 2", len(unbanAudits))
	}
	for _, entry := range append(banAudits, unbanAudits...) {
		if entry.Actor != "admin" {
			t.Fatalf("audit actor = %q, want admin: %+v", entry.Actor, entry)
		}
	}
}

func TestOfflineReconnect(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-a")
	sidB, tokB := e.enrollAgent("agent-b")
	a := e.connectSynced(tokA, sidA, "agent-a", 0)
	b := e.connectSynced(tokB, sidB, "agent-b", 0)
	ctx := e.ctx

	// B goes offline; a global ban reaches A and is replayed to B through the
	// reconnect snapshot and active ban list.
	b.close()
	waitFor(t, 2*time.Second, "agent B offline", func() bool {
		return !e.getServer(sidB).Online
	})

	g1, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.30", Scope: protocol.ScopeGlobal, DurationSeconds: 300, Reason: "global offline", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban g1: %v", err)
	}
	g1Env := a.readTyped(protocol.TypeBan)
	if ban := decodePayload[protocol.Ban](t, g1Env); ban.DecisionID != g1.ID {
		t.Fatalf("A received ban %+v, want %s", ban, g1.ID)
	}
	a.ack(g1Env, true, "")

	// A local ban for offline B is not sent to A.
	l1, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.31", Scope: protocol.ScopeLocal, ServerID: sidB, DurationSeconds: 200, Reason: "local offline", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban l1: %v", err)
	}
	a.expectNoMessage(t, 150*time.Millisecond)

	b2 := e.connect(tokB, sidB)
	b2.start("agent-b")
	snapEnv, snap := b2.sync()
	assertStringSet(t, snap.ActiveCenterDecisionIDs, g1.ID, l1.ID)
	b2.ack(snapEnv, true, "")

	replayed := make(map[string]protocol.Ban)
	for i := 0; i < 2; i++ {
		env := b2.readTyped(protocol.TypeBan)
		ban := decodePayload[protocol.Ban](t, env)
		b2.ack(env, true, "")
		replayed[ban.DecisionID] = ban
	}
	if len(replayed) != 2 || replayed[g1.ID].IP != g1.IP || replayed[l1.ID].IP != l1.IP {
		t.Fatalf("replayed bans = %+v, want %s and %s", replayed, g1.ID, l1.ID)
	}
	b2.expectNoMessage(t, 150*time.Millisecond)

	// B goes offline again. g1 and l1 are unbanned while B is away, and g2 is
	// created. On reconnect the snapshot must contain only g2.
	b2.close()
	waitFor(t, 2*time.Second, "agent B offline again", func() bool {
		return !e.getServer(sidB).Online
	})
	if _, err := e.commands.Unban(ctx, g1.ID, "admin"); err != nil {
		t.Fatalf("Unban g1: %v", err)
	}
	g1UnbanEnv := a.readTyped(protocol.TypeUnban)
	if unban := decodePayload[protocol.Unban](t, g1UnbanEnv); unban.DecisionID != g1.ID {
		t.Fatalf("A received unban %+v, want %s", unban, g1.ID)
	}
	a.ack(g1UnbanEnv, true, "")
	if _, err := e.commands.Unban(ctx, l1.ID, "admin"); err != nil {
		t.Fatalf("Unban l1: %v", err)
	}
	a.expectNoMessage(t, 150*time.Millisecond)

	g2, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.32", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "global after unban", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban g2: %v", err)
	}
	g2Env := a.readTyped(protocol.TypeBan)
	if ban := decodePayload[protocol.Ban](t, g2Env); ban.DecisionID != g2.ID {
		t.Fatalf("A received ban %+v, want %s", ban, g2.ID)
	}
	a.ack(g2Env, true, "")

	b3 := e.connect(tokB, sidB)
	b3.start("agent-b")
	snapEnv3, snap3 := b3.sync()
	assertStringSet(t, snap3.ActiveCenterDecisionIDs, g2.ID)
	if snap3.ActiveCenterDecisionIDs[0] == g1.ID || snap3.ActiveCenterDecisionIDs[0] == l1.ID {
		t.Fatalf("reconnect snapshot contains removed decision ids: %v", snap3.ActiveCenterDecisionIDs)
	}
	b3.ack(snapEnv3, true, "")

	banEnv3 := b3.readTyped(protocol.TypeBan)
	if ban := decodePayload[protocol.Ban](t, banEnv3); ban.DecisionID != g2.ID || ban.IP != g2.IP {
		t.Fatalf("B3 replay ban = %+v, want %s", ban, g2.ID)
	}
	b3.ack(banEnv3, true, "")
	b3.expectNoMessage(t, 150*time.Millisecond)

	if e.getDecision(g1.ID).Status != protocol.StatusRemoved || e.getDecision(l1.ID).Status != protocol.StatusRemoved || e.getDecision(g2.ID).Status != protocol.StatusActive {
		t.Fatalf("decision statuses g1=%q l1=%q g2=%q", e.getDecision(g1.ID).Status, e.getDecision(l1.ID).Status, e.getDecision(g2.ID).Status)
	}
}

func assertStringSet(t *testing.T, got []string, want ...string) {
	t.Helper()
	g := append([]string(nil), got...)
	w := append([]string(nil), want...)
	sort.Strings(g)
	sort.Strings(w)
	if len(g) != len(w) {
		t.Fatalf("set = %v, want %v", got, want)
	}
	for i := range g {
		if g[i] != w[i] {
			t.Fatalf("set = %v, want %v", got, want)
		}
	}
}

func TestDryrunRelay(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-dryrun")
	rule := testRule("rule-dryrun")

	// Invalid rule is rejected before checking connectivity.
	if _, err := e.dryrun.RequestDryrun(e.ctx, sid, "draft-1", protocol.Rule{}, time.Second); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("RequestDryrun invalid rule error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}
	// Offline agent returns AGENT_OFFLINE.
	if _, err := e.dryrun.RequestDryrun(e.ctx, sid, "draft-1", rule, 150*time.Millisecond); !errors.Is(err, apperr.ErrAgentOffline) || apperr.Code(err) != protocol.ErrCodeAgentOffline {
		t.Fatalf("RequestDryrun offline error = %v code=%q, want AGENT_OFFLINE", err, apperr.Code(err))
	}

	c := e.connectSynced(tok, sid, "agent-dryrun", 0)

	type outcome struct {
		res protocol.DryrunResult
		err error
	}
	resultCh := make(chan outcome, 1)
	go func() {
		res, err := e.dryrun.RequestDryrun(e.ctx, sid, "draft-1", rule, 3*time.Second)
		resultCh <- outcome{res, err}
	}()

	reqEnv := c.readTyped(protocol.TypeDryrun)
	req := decodePayload[protocol.DryrunRequest](t, reqEnv)
	if req.RequestID == "" || req.DraftID != "draft-1" || req.MaxLines != protocol.MaxDryrunLines || req.Rule.ID != rule.ID {
		t.Fatalf("dryrun request payload = %+v", req)
	}
	c.ack(reqEnv, true, "")

	now := protocol.NowMS()
	resultPayload := protocol.DryrunResult{
		RequestID:    req.RequestID,
		DraftID:      "draft-1",
		ScannedLines: 120,
		MatchCount:   2,
		SampleIPs:    []string{"203.0.113.50"},
		Samples: []protocol.Evidence{{
			TS:     now,
			Line:   "Failed password for root from 203.0.113.50",
			Fields: map[string]string{"ip": "203.0.113.50"},
		}},
	}
	c.send(protocol.TypeDryrunResult, protocol.NewID(), "", resultPayload)

	select {
	case out := <-resultCh:
		if out.err != nil {
			t.Fatalf("RequestDryrun online error: %v", out.err)
		}
		if out.res.RequestID != req.RequestID || out.res.DraftID != "draft-1" || out.res.ScannedLines != 120 ||
			out.res.MatchCount != 2 || len(out.res.SampleIPs) != 1 || out.res.SampleIPs[0] != "203.0.113.50" || len(out.res.Samples) != 1 {
			t.Fatalf("dryrun result = %+v", out.res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dryrun result")
	}

	// A request that gets no result times out, and a late result is ignored.
	timeoutCh := make(chan outcome, 1)
	go func() {
		res, err := e.dryrun.RequestDryrun(e.ctx, sid, "draft-2", rule, 200*time.Millisecond)
		timeoutCh <- outcome{res, err}
	}()
	reqEnv2 := c.readTyped(protocol.TypeDryrun)
	req2 := decodePayload[protocol.DryrunRequest](t, reqEnv2)
	c.ack(reqEnv2, true, "")
	select {
	case out := <-timeoutCh:
		if !errors.Is(out.err, application.ErrDryrunTimeout) {
			t.Fatalf("RequestDryrun timeout error = %v, want application.ErrDryrunTimeout", out.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dryrun timeout")
	}
	c.send(protocol.TypeDryrunResult, protocol.NewID(), "", protocol.DryrunResult{
		RequestID:    req2.RequestID,
		DraftID:      "draft-2",
		ScannedLines: 1,
		MatchCount:   0,
		SampleIPs:    []string{},
		Samples:      []protocol.Evidence{},
	})
	time.Sleep(30 * time.Millisecond)

	// Disconnecting makes the next dryrun fail as offline.
	c.close()
	waitFor(t, 2*time.Second, "agent offline after dryrun", func() bool {
		return !e.getServer(sid).Online
	})
	if _, err := e.dryrun.RequestDryrun(e.ctx, sid, "draft-3", rule, 150*time.Millisecond); !errors.Is(err, apperr.ErrAgentOffline) {
		t.Fatalf("RequestDryrun after disconnect error = %v, want ErrAgentOffline", err)
	}
}

func TestDryrunTimeoutErrorIsDistinct(t *testing.T) {
	generic := &apperr.Error{Code: protocol.ErrCodeInternal, Message: "generic internal"}
	if errors.Is(generic, application.ErrDryrunTimeout) {
		t.Fatal("generic INTERNAL *apperr.Error must not match application.ErrDryrunTimeout")
	}
	if errors.Is(application.ErrDryrunTimeout, generic) {
		t.Fatal("application.ErrDryrunTimeout must not match generic INTERNAL *apperr.Error")
	}
	if !errors.Is(application.ErrDryrunTimeout, application.ErrDryrunTimeout) {
		t.Fatal("application.ErrDryrunTimeout must match itself")
	}
	if got := apperr.Code(application.ErrDryrunTimeout); got != protocol.ErrCodeInternal {
		t.Fatalf("apperr.Code(application.ErrDryrunTimeout) = %q, want %q", got, protocol.ErrCodeInternal)
	}
}

func TestSnapshotReconcile(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-a")
	sidC, _ := e.enrollAgent("agent-c")
	ctx := e.ctx

	if _, err := e.st.CreateRule(ctx, testRule("rule-1"), "admin"); err != nil {
		t.Fatalf("CreateRule rule-1: %v", err)
	}
	settings, err := e.st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = []string{"198.51.100.0/24"}
	if err := e.st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}

	g, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.40", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "global", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban g: %v", err)
	}
	l, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.41", Scope: protocol.ScopeLocal, ServerID: sidA, DurationSeconds: 300, Reason: "local A", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban l: %v", err)
	}
	other, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.42", Scope: protocol.ScopeLocal, ServerID: sidC, DurationSeconds: 300, Reason: "local C", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban other: %v", err)
	}
	removed, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.43", Scope: protocol.ScopeGlobal, DurationSeconds: 300, Reason: "removed", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban removed: %v", err)
	}
	if _, err := e.commands.Unban(ctx, removed.ID, "admin"); err != nil {
		t.Fatalf("Unban removed: %v", err)
	}

	a := e.connect(tokA, sidA)
	a.start("agent-a")
	snapEnv, snap := a.sync()
	if snap.Revision != 1 {
		t.Fatalf("snapshot revision = %d, want 1", snap.Revision)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].ID != "rule-1" || snap.Rules[0].Version != 1 {
		t.Fatalf("snapshot rules = %+v, want rule-1 v1", snap.Rules)
	}
	if len(snap.GlobalWhitelist) != 1 || snap.GlobalWhitelist[0] != "198.51.100.0/24" {
		t.Fatalf("snapshot global_whitelist = %v", snap.GlobalWhitelist)
	}
	assertStringSet(t, snap.ActiveCenterDecisionIDs, g.ID, l.ID)
	a.ack(snapEnv, true, "")

	gotBans := make(map[string]protocol.Ban)
	for i := 0; i < 2; i++ {
		banEnv := a.readTyped(protocol.TypeBan)
		ban := decodePayload[protocol.Ban](t, banEnv)
		a.ack(banEnv, true, "")
		gotBans[ban.DecisionID] = ban
	}
	if len(gotBans) != 2 || gotBans[g.ID].IP != g.IP || gotBans[l.ID].IP != l.IP {
		t.Fatalf("snapshot active bans = %+v, want %s and %s", gotBans, g.ID, l.ID)
	}
	if _, ok := gotBans[other.ID]; ok {
		t.Fatalf("snapshot leaked decision for another server: %s", other.ID)
	}
	a.expectNoMessage(t, 150*time.Millisecond)

	// Creating another rule bumps revision, and PublishPolicy bumps again and
	// broadcasts a new snapshot to the online agent.
	if _, err := e.st.CreateRule(ctx, testRule("rule-2"), "admin"); err != nil {
		t.Fatalf("CreateRule rule-2: %v", err)
	}
	if err := e.publisher.PublishPolicy(ctx); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	snapEnv2 := a.readTyped(protocol.TypePolicySnapshot)
	snap2 := decodePayload[protocol.PolicySnapshot](t, snapEnv2)
	if snap2.Revision != 3 {
		t.Fatalf("published snapshot revision = %d, want 3", snap2.Revision)
	}
	if len(snap2.Rules) != 2 {
		t.Fatalf("published snapshot rules = %+v, want 2 rules", snap2.Rules)
	}
	assertStringSet(t, snap2.ActiveCenterDecisionIDs, g.ID, l.ID)
	a.ack(snapEnv2, true, "")

	// Unban a decision while the agent is online, then publish again: the new
	// snapshot's active id set must no longer contain the removed decision.
	if _, err := e.commands.Unban(ctx, g.ID, "admin"); err != nil {
		t.Fatalf("Unban g: %v", err)
	}
	unbanEnv := a.readTyped(protocol.TypeUnban)
	if unban := decodePayload[protocol.Unban](t, unbanEnv); unban.DecisionID != g.ID {
		t.Fatalf("unban payload = %+v, want %s", unban, g.ID)
	}
	a.ack(unbanEnv, true, "")

	if err := e.publisher.PublishPolicy(ctx); err != nil {
		t.Fatalf("PublishPolicy after unban: %v", err)
	}
	snapEnv3 := a.readTyped(protocol.TypePolicySnapshot)
	snap3 := decodePayload[protocol.PolicySnapshot](t, snapEnv3)
	if snap3.Revision != 4 {
		t.Fatalf("published snapshot revision after unban = %d, want 4", snap3.Revision)
	}
	assertStringSet(t, snap3.ActiveCenterDecisionIDs, l.ID)
	a.ack(snapEnv3, true, "")
	a.expectNoMessage(t, 150*time.Millisecond)
}

func TestExpiredRuleMatchNoResurrect(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-a")
	sidB, tokB := e.enrollAgent("agent-b")
	a := e.connectSynced(tokA, sidA, "agent-a", 0)
	ctx := e.ctx

	// An already-expired rule_match event produced while B was offline is
	// stored and audited, but creates no decision and broadcasts no ban.
	now := protocol.NowMS()
	expiredEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         now - 600_000,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-global",
		IP:         "203.0.113.70",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "stale brute force",
		DecisionID: protocol.NewID(),
		BanSeconds: 60,
		ExpiresAt:  now - 540_000,
	}
	a.sendEvent(expiredEv)
	var expiredExtras []protocol.Envelope
	expiredAck := a.readAckFor(expiredEv.ID, &expiredExtras)
	if !expiredAck.OK || len(expiredExtras) != 0 {
		t.Fatalf("expired event ack=%+v extras=%+v, want ok and no broadcast", expiredAck, expiredExtras)
	}
	if _, err := e.st.GetDecision(ctx, expiredEv.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("expired event created decision: %v", err)
	}
	if _, err := e.st.GetEvent(ctx, expiredEv.ID); err != nil {
		t.Fatalf("expired event not stored: %v", err)
	}
	if audits := e.auditByAction(audit.AuditActionRuleMatchExpired); len(audits) == 0 || audits[0].TargetID != expiredEv.ID {
		t.Fatalf("expired event audit = %+v", audits)
	}
	a.expectNoMessage(t, 150*time.Millisecond)

	// Create an active global decision via a fresh rule_match event, then
	// remove it. A later rule_match event reusing the same decision_id with a
	// future expiry must not resurrect it or rebroadcast.
	activeTs := protocol.NowMS()
	activeEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         activeTs,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-global",
		IP:         "203.0.113.71",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "fresh brute force",
		DecisionID: protocol.NewID(),
		BanSeconds: 300,
		ExpiresAt:  activeTs + 300_000,
	}
	a.sendEvent(activeEv)
	var activeExtras []protocol.Envelope
	activeAck := a.readAckFor(activeEv.ID, &activeExtras)
	if !activeAck.OK {
		t.Fatalf("active event ack = %+v, want ok", activeAck)
	}
	foundBan := false
	for _, env := range activeExtras {
		if env.Type == protocol.TypeBan {
			ban := decodePayload[protocol.Ban](t, env)
			if ban.DecisionID == activeEv.DecisionID {
				foundBan = true
			}
		}
	}
	if !foundBan {
		t.Fatalf("active event did not broadcast ban to source agent: %+v", activeExtras)
	}
	activeDecision := e.getDecision(activeEv.DecisionID)
	if activeDecision.Status != protocol.StatusActive || activeDecision.ExpiresAt != activeEv.ExpiresAt {
		t.Fatalf("active decision = %+v", activeDecision)
	}

	if _, err := e.commands.Unban(ctx, activeEv.DecisionID, "admin"); err != nil {
		t.Fatalf("Unban active decision: %v", err)
	}
	unbanEnv := a.readTyped(protocol.TypeUnban)
	if unban := decodePayload[protocol.Unban](t, unbanEnv); unban.DecisionID != activeEv.DecisionID {
		t.Fatalf("unban payload = %+v", unban)
	}
	a.ack(unbanEnv, true, "")

	resurrectTs := protocol.NowMS()
	resurrectEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         resurrectTs,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-global",
		IP:         "203.0.113.71",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "resurrect attempt",
		DecisionID: activeEv.DecisionID,
		BanSeconds: 600,
		ExpiresAt:  resurrectTs + 600_000,
	}
	a.sendEvent(resurrectEv)
	var resurrectExtras []protocol.Envelope
	resurrectAck := a.readAckFor(resurrectEv.ID, &resurrectExtras)
	if !resurrectAck.OK || len(resurrectExtras) != 0 {
		t.Fatalf("resurrect event ack=%+v extras=%+v, want ok and no broadcast", resurrectAck, resurrectExtras)
	}
	after := e.getDecision(activeEv.DecisionID)
	if after.Status != protocol.StatusRemoved || after.ExpiresAt != activeDecision.ExpiresAt {
		t.Fatalf("decision after resurrect attempt = %+v, want removed with original expiry", after)
	}
	if _, err := e.st.GetEvent(ctx, resurrectEv.ID); err != nil {
		t.Fatalf("resurrect event not stored: %v", err)
	}
	expiredAudits := e.auditByAction(audit.AuditActionRuleMatchExpired)
	foundRemovedAudit := false
	for _, entry := range expiredAudits {
		if entry.TargetID == activeEv.DecisionID && entry.TargetType == audit.AuditTargetDecision {
			foundRemovedAudit = true
		}
	}
	if !foundRemovedAudit {
		t.Fatalf("missing audit for removed-decision rule_match: %+v", expiredAudits)
	}
	count, err := e.st.CountDecisions(ctx, store.DecisionFilter{IP: "203.0.113.71", Limit: 1})
	if err != nil || count != 1 {
		t.Fatalf("decision count for resurrect IP = %d (err %v), want 1", count, err)
	}
	a.expectNoMessage(t, 150*time.Millisecond)

	// On reconnect B sees neither the stale expired event's decision nor the
	// removed decision in the active id set, and receives no ban replay.
	b := e.connect(tokB, sidB)
	b.start("agent-b")
	bSnapEnv, bSnap := b.sync()
	if len(bSnap.ActiveCenterDecisionIDs) != 0 {
		t.Fatalf("reconnect snapshot active ids = %v, want empty", bSnap.ActiveCenterDecisionIDs)
	}
	b.ack(bSnapEnv, true, "")
	b.expectNoMessage(t, 150*time.Millisecond)
}

func TestEventAck(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-ack")
	a := e.connectSynced(tok, sid, "agent-ack", 0)
	ctx := e.ctx

	now := protocol.NowMS()
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now,
		Kind:       protocol.KindBanApplied,
		RuleID:     "rule-local",
		IP:         "203.0.113.60",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "local rule applied",
		DecisionID: "local-decision-1",
		BanSeconds: 300,
		ExpiresAt:  now + 300_000,
		Evidence:   []protocol.Evidence{{TS: now, Line: "Failed password for root", Fields: map[string]string{"user": "root"}}},
	}
	a.sendEvent(ev)
	ack := a.readAckFor(ev.ID, nil)
	if !ack.OK || ack.MessageID != ev.ID || ack.ErrorCode != "" {
		t.Fatalf("event success ack = %+v", ack)
	}
	stored, err := e.st.GetEvent(ctx, ev.ID)
	if err != nil || stored.IP != ev.IP || stored.Kind != ev.Kind || stored.DecisionID != ev.DecisionID || len(stored.Evidence) != 1 {
		t.Fatalf("stored event = %+v, err %v", stored, err)
	}

	// Same event id is acknowledged ok=true again and stored once.
	a.sendEvent(ev)
	dupAck := a.readAckFor(ev.ID, nil)
	if !dupAck.OK {
		t.Fatalf("duplicate event ack = %+v, want ok", dupAck)
	}
	events, err := e.st.ListEvents(ctx, store.EventFilter{ServerID: sid, IP: ev.IP, Limit: 10})
	if err != nil || len(events) != 1 {
		t.Fatalf("events for %s = %+v (err %v), want 1", ev.IP, events, err)
	}

	// Validation failures return ok=false VALIDATION_ERROR and are not stored.
	badEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now,
		Kind:       protocol.KindBanApplied,
		IP:         "203.0.113.61",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "",
		DecisionID: "bad-decision",
	}
	a.sendEvent(badEv)
	badAck := a.readAckFor(badEv.ID, nil)
	if badAck.OK || badAck.ErrorCode != protocol.ErrCodeValidationError || badAck.MessageID != badEv.ID {
		t.Fatalf("invalid event ack = %+v, want ok=false VALIDATION_ERROR", badAck)
	}
	if _, err := e.st.GetEvent(ctx, badEv.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("invalid event was stored: %v", err)
	}

	// A server_id mismatch is also a validation failure.
	wrongServerEv := ev
	wrongServerEv.ID = protocol.NewID()
	wrongServerEv.ServerID = "some-other-server"
	wrongServerEv.IP = "203.0.113.62"
	a.sendEvent(wrongServerEv)
	wrongServerAck := a.readAckFor(wrongServerEv.ID, nil)
	if wrongServerAck.OK || wrongServerAck.ErrorCode != protocol.ErrCodeValidationError {
		t.Fatalf("server mismatch ack = %+v, want ok=false VALIDATION_ERROR", wrongServerAck)
	}
	if _, err := e.st.GetEvent(ctx, wrongServerEv.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("server-mismatched event was stored: %v", err)
	}

	// Envelope.id must equal event.id.
	mismatchEv := ev
	mismatchEv.ID = protocol.NewID()
	mismatchEv.IP = "203.0.113.63"
	env := a.send(protocol.TypeEvent, protocol.NewID(), sid, mismatchEv)
	mismatchAck := a.readAckFor(env.ID, nil)
	if mismatchAck.OK || mismatchAck.ErrorCode != protocol.ErrCodeValidationError {
		t.Fatalf("envelope id mismatch ack = %+v, want ok=false VALIDATION_ERROR", mismatchAck)
	}
	if _, err := e.st.GetEvent(ctx, mismatchEv.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("mismatched envelope event was stored: %v", err)
	}

	// Transient DB failure returns ok=false INTERNAL; retrying the same event
	// after the DB recovers succeeds and stores it.
	transientEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now,
		Kind:       protocol.KindBanApplied,
		IP:         "203.0.113.64",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "transient retry",
		DecisionID: "transient-decision",
		BanSeconds: 60,
		ExpiresAt:  now + 60_000,
	}
	rawDB, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer rawDB.Close()
	if _, err := rawDB.ExecContext(ctx, `ALTER TABLE events RENAME TO events_ack_tmp`); err != nil {
		t.Fatalf("rename events table: %v", err)
	}
	a.sendEvent(transientEv)
	transientAck := a.readAckFor(transientEv.ID, nil)
	if transientAck.OK || (transientAck.ErrorCode != protocol.ErrCodeInternal && transientAck.ErrorCode != protocol.ErrCodeSQLiteBusy) {
		t.Fatalf("transient failure ack = %+v, want ok=false INTERNAL/SQLITE_BUSY", transientAck)
	}
	if _, err := rawDB.ExecContext(ctx, `ALTER TABLE events_ack_tmp RENAME TO events`); err != nil {
		t.Fatalf("restore events table: %v", err)
	}
	a.sendEvent(transientEv)
	retryAck := a.readAckFor(transientEv.ID, nil)
	if !retryAck.OK {
		t.Fatalf("retry ack = %+v, want ok", retryAck)
	}
	if stored, err := e.st.GetEvent(ctx, transientEv.ID); err != nil || stored.IP != transientEv.IP {
		t.Fatalf("retried event = %+v, err %v", stored, err)
	}
}

func TestDecisionReportAndBanRemoved(t *testing.T) {
	var clock atomic.Int64
	clock.Store(time.Now().UnixMilli())
	cfg := fastConfig()
	cfg.Clock = func() int64 { return clock.Load() }
	e := newTestEnv(t, cfg)
	sidA, tokA := e.enrollAgent("agent-a")
	sidB, tokB := e.enrollAgent("agent-b")
	a := e.connectSynced(tokA, sidA, "agent-a", 0)
	b := e.connectSynced(tokB, sidB, "agent-b", 0)
	ctx := e.ctx

	rejectedCount := func(targetID, substr string) int {
		t.Helper()
		n := 0
		for _, entry := range e.auditByAction(audit.AuditActionDecisionRejected) {
			if entry.TargetID == targetID && strings.Contains(entry.Detail, substr) {
				n++
			}
		}
		return n
	}
	waitRejected := func(targetID, substr string, want int) {
		t.Helper()
		waitFor(t, 2*time.Second, fmt.Sprintf("%d rejected audit(s) for %s (%s)", want, targetID, substr), func() bool {
			return rejectedCount(targetID, substr) >= want
		})
	}
	banGlobal := func(ip, reason string) protocol.Decision {
		t.Helper()
		d, err := e.commands.Ban(ctx, application.ManualBanInput{IP: ip, Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: reason, Actor: "admin"})
		if err != nil {
			t.Fatalf("Ban %s: %v", ip, err)
		}
		for _, c := range []*wsClient{a, b} {
			env := c.readTyped(protocol.TypeBan)
			ban := decodePayload[protocol.Ban](t, env)
			if ban.DecisionID != d.ID {
				t.Fatalf("ban decision_id = %s, want %s", ban.DecisionID, d.ID)
			}
			c.ack(env, true, "")
		}
		return d
	}
	banLocal := func(serverID, ip, reason string) protocol.Decision {
		t.Helper()
		d, err := e.commands.Ban(ctx, application.ManualBanInput{IP: ip, Scope: protocol.ScopeLocal, ServerID: serverID, DurationSeconds: 600, Reason: reason, Actor: "admin"})
		if err != nil {
			t.Fatalf("Ban local %s: %v", ip, err)
		}
		env := a.readTyped(protocol.TypeBan)
		a.ack(env, true, "")
		return d
	}

	// An agent report cannot revoke an active global decision; it is ignored
	// and recorded as an audit warning.
	d1 := banGlobal("203.0.113.80", "active global")
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d1.ID,
		IP:         d1.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateRemoved,
		Reason:     "removed by agent",
		TS:         clock.Load(),
	})
	waitRejected(d1.ID, "global_active_decision_requires_center_unban", 1)
	if got := e.getDecision(d1.ID).Status; got != protocol.StatusActive {
		t.Fatalf("global decision status after agent removed report = %q, want active", got)
	}
	if reports := e.auditByAction(audit.AuditActionDecisionReport); len(reports) != 0 {
		t.Fatalf("unexpected decision.report audit for rejected report: %+v", reports)
	}

	// A ban_removed event likewise cannot remove an active global decision.
	removedEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         clock.Load(),
		Kind:       protocol.KindBanRemoved,
		IP:         d1.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionUnban,
		Reason:     "removed during reconcile",
		DecisionID: d1.ID,
	}
	a.sendEvent(removedEv)
	if ack := a.readAckFor(removedEv.ID, nil); !ack.OK {
		t.Fatalf("ban_removed event ack = %+v, want ok", ack)
	}
	waitRejected(d1.ID, "global_active_decision_requires_center_unban", 2)
	if got := e.getDecision(d1.ID).Status; got != protocol.StatusActive {
		t.Fatalf("global decision status after ban_removed = %q, want active", got)
	}
	if audits := e.auditByAction(audit.AuditActionDecisionRemoved); len(audits) != 0 {
		t.Fatalf("unexpected decision.removed audit for rejected event: %+v", audits)
	}

	// Mismatched IP, action and premature expiry reports are rejected.
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d1.ID,
		IP:         "203.0.113.200",
		Action:     protocol.ActionUnban,
		State:      protocol.StateRemoved,
		Reason:     "wrong ip",
		TS:         clock.Load(),
	})
	waitRejected(d1.ID, "ip_mismatch", 1)
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d1.ID,
		IP:         d1.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRemoved,
		Reason:     "wrong action",
		TS:         clock.Load(),
	})
	waitRejected(d1.ID, "action_mismatch", 1)
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d1.ID,
		IP:         d1.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateExpired,
		Reason:     "premature",
		TS:         d1.ExpiresAt + 1,
	})
	waitRejected(d1.ID, "not_yet_expired", 1)
	if got := e.getDecision(d1.ID).Status; got != protocol.StatusActive {
		t.Fatalf("global decision status after mismatched reports = %q, want active", got)
	}

	// Once the center clock reaches expires_at, the expiry is accepted.
	clock.Store(d1.ExpiresAt)
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d1.ID,
		IP:         d1.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateExpired,
		Reason:     "expired locally",
		TS:         d1.ExpiresAt,
	})
	waitFor(t, 2*time.Second, "decision d1 expired by report", func() bool {
		return e.getDecision(d1.ID).Status == protocol.StatusExpired
	})
	reportAudits := e.auditByAction(audit.AuditActionDecisionReport)
	if len(reportAudits) == 0 || reportAudits[0].TargetID != d1.ID || reportAudits[0].Actor != "agent:"+sidA ||
		!strings.Contains(reportAudits[0].Detail, "status=expired") {
		t.Fatalf("decision.report audit = %+v", reportAudits)
	}

	// Center Unban is the authority for removing a global decision; a later
	// agent report/event for the already-removed decision is an idempotent
	// confirmation.
	d2 := banGlobal("203.0.113.81", "unbanned by admin")
	if _, err := e.commands.Unban(ctx, d2.ID, "admin"); err != nil {
		t.Fatalf("Unban d2: %v", err)
	}
	for _, c := range []*wsClient{a, b} {
		env := c.readTyped(protocol.TypeUnban)
		c.ack(env, true, "")
	}
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d2.ID,
		IP:         d2.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateRemoved,
		Reason:     "unbanned by admin",
		TS:         clock.Load(),
	})
	waitFor(t, 2*time.Second, "decision d2 report audited", func() bool {
		for _, entry := range e.auditByAction(audit.AuditActionDecisionReport) {
			if entry.TargetID == d2.ID && strings.Contains(entry.Detail, "status=removed") {
				return true
			}
		}
		return false
	})
	removedEv2 := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         clock.Load(),
		Kind:       protocol.KindBanRemoved,
		IP:         d2.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionUnban,
		Reason:     "unbanned by admin",
		DecisionID: d2.ID,
	}
	a.sendEvent(removedEv2)
	if ack := a.readAckFor(removedEv2.ID, nil); !ack.OK {
		t.Fatalf("ban_removed event ack = %+v, want ok", ack)
	}
	waitFor(t, 2*time.Second, "decision.removed audit for d2", func() bool {
		for _, entry := range e.auditByAction(audit.AuditActionDecisionRemoved) {
			if entry.TargetID == d2.ID {
				return true
			}
		}
		return false
	})

	// A server cannot mutate another server's local decision, but the owning
	// server may report its local decision removed.
	d3 := banLocal(sidA, "203.0.113.82", "local decision")
	b.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d3.ID,
		IP:         d3.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateRemoved,
		Reason:     "spoofed by other server",
		TS:         clock.Load(),
	})
	waitRejected(d3.ID, "not_visible_to_server", 1)
	if got := e.getDecision(d3.ID).Status; got != protocol.StatusActive {
		t.Fatalf("local decision status after cross-server report = %q, want active", got)
	}
	otherEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidB,
		TS:         clock.Load(),
		Kind:       protocol.KindBanRemoved,
		IP:         d3.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionUnban,
		Reason:     "spoofed event",
		DecisionID: d3.ID,
	}
	b.sendEvent(otherEv)
	if ack := b.readAckFor(otherEv.ID, nil); !ack.OK {
		t.Fatalf("cross-server ban_removed ack = %+v, want ok", ack)
	}
	waitRejected(d3.ID, "not_visible_to_server", 2)
	if got := e.getDecision(d3.ID).Status; got != protocol.StatusActive {
		t.Fatalf("local decision status after cross-server event = %q, want active", got)
	}
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d3.ID,
		IP:         d3.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateRemoved,
		Reason:     "removed by owner",
		TS:         clock.Load(),
	})
	waitFor(t, 2*time.Second, "local decision d3 removed by owner report", func() bool {
		return e.getDecision(d3.ID).Status == protocol.StatusRemoved
	})

	// A ban_expired event must match IP/scope/action and wait for expires_at.
	d4 := banLocal(sidA, "203.0.113.83", "local expiry")
	expiredEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         clock.Load(),
		Kind:       protocol.KindBanExpired,
		IP:         d4.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "expired",
		DecisionID: d4.ID,
	}
	a.sendEvent(expiredEv)
	if ack := a.readAckFor(expiredEv.ID, nil); !ack.OK {
		t.Fatalf("wrong-action ban_expired ack = %+v, want ok", ack)
	}
	waitRejected(d4.ID, "action_mismatch", 1)
	expiredEv2 := expiredEv
	expiredEv2.ID = protocol.NewID()
	expiredEv2.Action = protocol.ActionUnban
	expiredEv2.TS = clock.Load()
	a.sendEvent(expiredEv2)
	if ack := a.readAckFor(expiredEv2.ID, nil); !ack.OK {
		t.Fatalf("premature ban_expired ack = %+v, want ok", ack)
	}
	waitRejected(d4.ID, "not_yet_expired", 1)
	if got := e.getDecision(d4.ID).Status; got != protocol.StatusActive {
		t.Fatalf("local decision status after premature ban_expired = %q, want active", got)
	}
	clock.Store(d4.ExpiresAt)
	expiredEv3 := expiredEv2
	expiredEv3.ID = protocol.NewID()
	expiredEv3.TS = d4.ExpiresAt
	a.sendEvent(expiredEv3)
	if ack := a.readAckFor(expiredEv3.ID, nil); !ack.OK {
		t.Fatalf("ban_expired ack = %+v, want ok", ack)
	}
	waitFor(t, 2*time.Second, "local decision d4 expired by event", func() bool {
		return e.getDecision(d4.ID).Status == protocol.StatusExpired
	})
}

func TestDecisionReportRejectedWhitelist(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-rej-a")
	sidB, tokB := e.enrollAgent("agent-rej-b")
	a := e.connectSynced(tokA, sidA, "agent-rej-a", 0)
	b := e.connectSynced(tokB, sidB, "agent-rej-b", 0)
	ctx := e.ctx

	// A global manual ban rejected by A transitions to removed and broadcasts
	// an unban to B; the rejecting agent receives no redundant unban.
	d1, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.110", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "global rejected", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban d1: %v", err)
	}
	a.ack(a.readTyped(protocol.TypeBan), true, "")
	b.ack(b.readTyped(protocol.TypeBan), true, "")
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d1.ID,
		IP:         d1.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         protocol.NowMS(),
	})
	waitFor(t, 2*time.Second, "decision d1 removed by rejected report", func() bool {
		return e.getDecision(d1.ID).Status == protocol.StatusRemoved
	})
	unbanEnv := b.readTyped(protocol.TypeUnban)
	unban := decodePayload[protocol.Unban](t, unbanEnv)
	if unban.DecisionID != d1.ID || unban.IP != d1.IP || unban.Reason == "" {
		t.Fatalf("broadcast unban = %+v, want decision %s ip %s", unban, d1.ID, d1.IP)
	}
	b.ack(unbanEnv, true, "")
	a.expectNoMessage(t, 120*time.Millisecond)
	foundReport := false
	for _, entry := range e.auditByAction(audit.AuditActionDecisionReport) {
		if entry.TargetID == d1.ID && strings.Contains(entry.Detail, "state=rejected_whitelist") && strings.Contains(entry.Detail, "status=removed") {
			foundReport = true
		}
	}
	if !foundReport {
		t.Fatalf("missing decision.report audit with status=removed for %s", d1.ID)
	}

	// A local manual ban rejected by A transitions to removed without any
	// broadcast.
	d2, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.111", Scope: protocol.ScopeLocal, ServerID: sidA, DurationSeconds: 600, Reason: "local rejected", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban d2: %v", err)
	}
	a.ack(a.readTyped(protocol.TypeBan), true, "")
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d2.ID,
		IP:         d2.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         protocol.NowMS(),
	})
	waitFor(t, 2*time.Second, "decision d2 removed by rejected report", func() bool {
		return e.getDecision(d2.ID).Status == protocol.StatusRemoved
	})
	a.expectNoMessage(t, 120*time.Millisecond)
	b.expectNoMessage(t, 120*time.Millisecond)

	// A ban_rejected_whitelist event also marks the referenced global decision
	// removed and broadcasts an unban, covering report loss or reordering.
	d3, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.112", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "global event rejected", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban d3: %v", err)
	}
	a.ack(a.readTyped(protocol.TypeBan), true, "")
	b.ack(b.readTyped(protocol.TypeBan), true, "")
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidA,
		TS:         protocol.NowMS(),
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         d3.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "whitelist:local_whitelist",
		DecisionID: d3.ID,
	}
	a.sendEvent(ev)
	if ack := a.readAckFor(ev.ID, nil); !ack.OK {
		t.Fatalf("ban_rejected_whitelist event ack = %+v, want ok", ack)
	}
	waitFor(t, 2*time.Second, "decision d3 removed by rejected event", func() bool {
		return e.getDecision(d3.ID).Status == protocol.StatusRemoved
	})
	unban3 := b.readTyped(protocol.TypeUnban)
	if payload := decodePayload[protocol.Unban](t, unban3); payload.DecisionID != d3.ID {
		t.Fatalf("event broadcast unban = %+v, want decision %s", payload, d3.ID)
	}
	b.ack(unban3, true, "")
	a.expectNoMessage(t, 120*time.Millisecond)
}

func TestDecisionRejectedWhitelistValidation(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sidA, tokA := e.enrollAgent("agent-rejv-a")
	sidB, tokB := e.enrollAgent("agent-rejv-b")
	a := e.connectSynced(tokA, sidA, "agent-rejv-a", 0)
	b := e.connectSynced(tokB, sidB, "agent-rejv-b", 0)
	ctx := e.ctx

	rejectedCount := func(targetID, substr string) int {
		t.Helper()
		n := 0
		for _, entry := range e.auditByAction(audit.AuditActionDecisionRejected) {
			if entry.TargetID == targetID && strings.Contains(entry.Detail, substr) {
				n++
			}
		}
		return n
	}

	d, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.120", Scope: protocol.ScopeLocal, ServerID: sidA, DurationSeconds: 600, Reason: "local rejected validation", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban: %v", err)
	}
	a.ack(a.readTyped(protocol.TypeBan), true, "")

	// Another server cannot remove A's local decision through a rejected_whitelist report or event.
	b.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d.ID,
		IP:         d.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         protocol.NowMS(),
	})
	waitFor(t, 2*time.Second, "cross-server rejected report audited", func() bool {
		return rejectedCount(d.ID, "not_visible_to_server") >= 1
	})
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sidB,
		TS:         protocol.NowMS(),
		Kind:       protocol.KindBanRejectedWhitelist,
		IP:         d.IP,
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "whitelist:local_whitelist",
		DecisionID: d.ID,
	}
	b.sendEvent(ev)
	if ack := b.readAckFor(ev.ID, nil); !ack.OK {
		t.Fatalf("cross-server rejected event ack = %+v, want ok", ack)
	}
	waitFor(t, 2*time.Second, "cross-server rejected event audited", func() bool {
		return rejectedCount(d.ID, "not_visible_to_server") >= 2
	})

	// Mismatched IP and action are rejected for the owning server too.
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d.ID,
		IP:         "203.0.113.200",
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         protocol.NowMS(),
	})
	waitFor(t, 2*time.Second, "wrong-ip rejected report audited", func() bool {
		return rejectedCount(d.ID, "ip_mismatch") >= 1
	})
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d.ID,
		IP:         d.IP,
		Action:     protocol.ActionUnban,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         protocol.NowMS(),
	})
	waitFor(t, 2*time.Second, "wrong-action rejected report audited", func() bool {
		return rejectedCount(d.ID, "action_mismatch") >= 1
	})
	if got := e.getDecision(d.ID).Status; got != protocol.StatusActive {
		t.Fatalf("decision status after rejected invalid reports = %q, want active", got)
	}

	// The owning server with matching fields can still mark it removed.
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: d.ID,
		IP:         d.IP,
		Action:     protocol.ActionBan,
		State:      protocol.StateRejectedWhitelist,
		Reason:     "whitelist:local_whitelist",
		TS:         protocol.NowMS(),
	})
	waitFor(t, 2*time.Second, "legitimate rejected report removes decision", func() bool {
		return e.getDecision(d.ID).Status == protocol.StatusRemoved
	})
}

func TestUnsyncedConnectionGate(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-gate")
	c := e.connect(tok, sid)
	c.start("agent-gate") // hello done, report_state sent, sync_done NOT sent yet
	ctx := e.ctx

	// A global ban, policy publish, unban, and another ban must not be
	// delivered while the connection has not completed sync_done.
	d1, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.90", Scope: protocol.ScopeGlobal, DurationSeconds: 300, Reason: "before sync", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban d1: %v", err)
	}
	if err := e.publisher.PublishPolicy(ctx); err != nil {
		t.Fatalf("PublishPolicy: %v", err)
	}
	start := time.Now()
	if _, err := e.dryrun.RequestDryrun(ctx, sid, "draft-unsynced", testRule("rule-unsynced"), 2*time.Second); !errors.Is(err, apperr.ErrAgentOffline) {
		t.Fatalf("RequestDryrun before sync error = %v, want ErrAgentOffline", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("RequestDryrun before sync waited %v instead of returning offline immediately", elapsed)
	}
	if _, err := e.commands.Unban(ctx, d1.ID, "admin"); err != nil {
		t.Fatalf("Unban d1: %v", err)
	}
	d2, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.91", Scope: protocol.ScopeGlobal, DurationSeconds: 600, Reason: "active for sync", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban d2: %v", err)
	}

	// Nothing may have been enqueued to the still-unsynced connection.
	c.expectNoMessage(t, 150*time.Millisecond)
	if !e.getServer(sid).Online {
		t.Fatal("unsynced connection was closed unexpectedly")
	}

	// After sync_done the agent receives the latest snapshot and exactly the
	// active decision ban in the fixed order.
	snapEnv, snap := c.sync()
	if snap.Revision != 1 {
		t.Fatalf("snapshot revision after sync = %d, want 1", snap.Revision)
	}
	assertStringSet(t, snap.ActiveCenterDecisionIDs, d2.ID)
	c.ack(snapEnv, true, "")
	banEnv := c.readTyped(protocol.TypeBan)
	ban := decodePayload[protocol.Ban](t, banEnv)
	if ban.DecisionID != d2.ID || ban.IP != d2.IP {
		t.Fatalf("replayed active ban = %+v, want %s", ban, d2.ID)
	}
	c.ack(banEnv, true, "")
	c.expectNoMessage(t, 150*time.Millisecond)
}

func TestConcurrentSyncBanConsistency(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	for i := 0; i < 8; i++ {
		sid, tok := e.enrollAgent(fmt.Sprintf("agent-race-%d", i))
		c := e.connect(tok, sid)
		c.start(fmt.Sprintf("agent-race-%d", i))

		var (
			banDec protocol.Decision
			banErr error
		)
		done := make(chan struct{})
		go func() {
			defer close(done)
			banDec, banErr = e.commands.Ban(e.ctx, application.ManualBanInput{
				IP:              fmt.Sprintf("203.0.113.%d", 100+i),
				Scope:           protocol.ScopeLocal,
				ServerID:        sid,
				DurationSeconds: 300,
				Reason:          "race ban",
				Actor:           "admin",
			})
		}()
		c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
		<-done
		if banErr != nil {
			t.Fatalf("iteration %d Ban: %v", i, banErr)
		}

		// The snapshot must always be the first message after sync_done.
		snapEnv := c.readTyped(protocol.TypePolicySnapshot)
		snap := decodePayload[protocol.PolicySnapshot](t, snapEnv)
		if snap.Revision != 0 {
			t.Fatalf("iteration %d snapshot revision = %d, want 0", i, snap.Revision)
		}
		c.ack(snapEnv, true, "")
		banEnv := c.readTyped(protocol.TypeBan)
		ban := decodePayload[protocol.Ban](t, banEnv)
		if ban.DecisionID != banDec.ID {
			t.Fatalf("iteration %d ban decision = %s, want %s", i, ban.DecisionID, banDec.ID)
		}
		c.ack(banEnv, true, "")
		// Exactly one ban for the decision: either replayed from the snapshot
		// (when the ban committed before the snapshot) or the live broadcast
		// right after it, never both and never before the snapshot.
		c.expectNoMessage(t, 100*time.Millisecond)
		c.close()
	}
}

func TestAuditFailureRollback(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-audit-fail")
	a := e.connectSynced(tok, sid, "agent-audit-fail", 0)
	ctx := e.ctx

	rawDB, err := sql.Open("sqlite", e.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer rawDB.Close()
	renameAudit := func(target string) {
		t.Helper()
		if _, err := rawDB.ExecContext(ctx, `ALTER TABLE `+target+` RENAME TO audit_tmp`); err != nil {
			t.Fatalf("rename audit table to tmp: %v", err)
		}
	}
	restoreAudit := func() {
		t.Helper()
		if _, err := rawDB.ExecContext(ctx, `ALTER TABLE audit_tmp RENAME TO audit_log`); err != nil {
			t.Fatalf("restore audit table: %v", err)
		}
	}

	// Agent global rule_match event when audit_log is unavailable: the whole
	// event/decision/audit transaction rolls back, ack is ok=false retryable,
	// and no ban is broadcast.
	now := protocol.NowMS()
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-global-audit",
		IP:         "203.0.113.92",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "audit failure event",
		DecisionID: protocol.NewID(),
		BanSeconds: 300,
		ExpiresAt:  now + 300_000,
	}
	renameAudit("audit_log")
	a.sendEvent(ev)
	failedAck := a.readAckFor(ev.ID, nil)
	if failedAck.OK || (failedAck.ErrorCode != protocol.ErrCodeInternal && failedAck.ErrorCode != protocol.ErrCodeSQLiteBusy) {
		t.Fatalf("event ack without audit = %+v, want ok=false retryable", failedAck)
	}
	if _, err := e.st.GetEvent(ctx, ev.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("event persisted despite audit failure: %v", err)
	}
	if _, err := e.st.GetDecision(ctx, ev.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("decision persisted despite audit failure: %v", err)
	}
	a.expectNoMessage(t, 120*time.Millisecond)
	restoreAudit()

	// Retrying the same event after audit recovers succeeds completely.
	a.sendEvent(ev)
	var retryExtras []protocol.Envelope
	retryAck := a.readAckFor(ev.ID, &retryExtras)
	if !retryAck.OK {
		t.Fatalf("retry event ack = %+v, want ok", retryAck)
	}
	if d := e.getDecision(ev.DecisionID); d.Status != protocol.StatusActive {
		t.Fatalf("decision after retry = %+v, want active", d)
	}
	if _, err := e.st.GetEvent(ctx, ev.ID); err != nil {
		t.Fatalf("event after retry not stored: %v", err)
	}
	if audits := e.auditByAction(audit.AuditActionRuleMatchBan); len(audits) == 0 {
		t.Fatal("missing rule_match.ban audit after retry")
	}

	// Manual Ban while audit_log is unavailable returns an error, rolls back
	// the decision, and broadcasts nothing.
	beforeCount, err := e.st.CountDecisions(ctx, store.DecisionFilter{IP: "203.0.113.93", Limit: 1})
	if err != nil {
		t.Fatalf("CountDecisions: %v", err)
	}
	renameAudit("audit_log")
	if _, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.93", Scope: protocol.ScopeGlobal, DurationSeconds: 300, Reason: "no audit", Actor: "admin"}); err == nil {
		t.Fatal("Ban succeeded despite audit failure")
	}
	if after, err := e.st.CountDecisions(ctx, store.DecisionFilter{IP: "203.0.113.93", Limit: 1}); err != nil || after != beforeCount {
		t.Fatalf("decision count after failed Ban = %d (err %v), want %d", after, err, beforeCount)
	}
	a.expectNoMessage(t, 120*time.Millisecond)
	restoreAudit()

	manual, err := e.commands.Ban(ctx, application.ManualBanInput{IP: "203.0.113.93", Scope: protocol.ScopeGlobal, DurationSeconds: 300, Reason: "with audit", Actor: "admin"})
	if err != nil {
		t.Fatalf("Ban after audit restore: %v", err)
	}
	banEnv := a.readTyped(protocol.TypeBan)
	if ban := decodePayload[protocol.Ban](t, banEnv); ban.DecisionID != manual.ID {
		t.Fatalf("ban payload = %+v, want %s", ban, manual.ID)
	}
	a.ack(banEnv, true, "")

	// Unban while audit_log is unavailable returns an error and leaves the
	// decision active without broadcasting.
	renameAudit("audit_log")
	if _, err := e.commands.Unban(ctx, manual.ID, "admin"); err == nil {
		t.Fatal("Unban succeeded despite audit failure")
	}
	if d := e.getDecision(manual.ID); d.Status != protocol.StatusActive {
		t.Fatalf("decision status after failed Unban = %q, want active", d.Status)
	}
	a.expectNoMessage(t, 120*time.Millisecond)
	restoreAudit()

	if removed, err := e.commands.Unban(ctx, manual.ID, "admin"); err != nil || removed.Status != protocol.StatusRemoved {
		t.Fatalf("Unban after audit restore = %+v, %v", removed, err)
	}
	unbanEnv := a.readTyped(protocol.TypeUnban)
	if unban := decodePayload[protocol.Unban](t, unbanEnv); unban.DecisionID != manual.ID {
		t.Fatalf("unban payload = %+v, want %s", unban, manual.ID)
	}
	a.ack(unbanEnv, true, "")
}

func TestAuditRetryCompletes(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-audit-retry")
	a := e.connectSynced(tok, sid, "agent-audit-retry", 0)
	ctx := e.ctx

	// Event already stored but decision and audit missing: resending the same
	// event completes decision creation, audit, and broadcast.
	now := protocol.NowMS()
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-global-retry",
		IP:         "203.0.113.94",
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "stored event without decision",
		DecisionID: protocol.NewID(),
		BanSeconds: 300,
		ExpiresAt:  now + 300_000,
	}
	if _, err := e.st.InsertEvent(ctx, ev); err != nil {
		t.Fatalf("pre-insert event: %v", err)
	}
	a.sendEvent(ev)
	var extras []protocol.Envelope
	ack := a.readAckFor(ev.ID, &extras)
	if !ack.OK {
		t.Fatalf("retry ack = %+v, want ok", ack)
	}
	foundBan := false
	for _, env := range extras {
		if env.Type == protocol.TypeBan {
			ban := decodePayload[protocol.Ban](t, env)
			if ban.DecisionID == ev.DecisionID {
				foundBan = true
			}
		}
	}
	if !foundBan {
		t.Fatalf("retry did not broadcast ban: %+v", extras)
	}
	if d := e.getDecision(ev.DecisionID); d.Status != protocol.StatusActive {
		t.Fatalf("decision after retry = %+v", d)
	}
	if audits := e.auditByAction(audit.AuditActionRuleMatchBan); len(audits) != 1 {
		t.Fatalf("rule_match.ban audit after retry = %+v, want 1 entry", audits)
	}

	// Active decision already exists for a new event id: no duplicate decision
	// or broadcast, but the event's audit entry is still completed.
	existingID := protocol.NewID()
	existingDecision := protocol.Decision{
		ID:              existingID,
		Scope:           protocol.ScopeGlobal,
		IP:              "203.0.113.95",
		Action:          protocol.ActionBan,
		RuleID:          "rule-existing",
		Reason:          "existing active decision",
		DurationSeconds: 600,
		ExpiresAt:       now + 600_000,
		Status:          protocol.StatusActive,
		Source:          protocol.SourceCenter,
		CreatedBy:       "admin",
		CreatedAt:       now,
	}
	if _, created, err := e.st.CreateDecision(ctx, existingDecision); err != nil || !created {
		t.Fatalf("pre-create decision: created=%v err=%v", created, err)
	}
	ev2Ts := protocol.NowMS()
	ev2 := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         ev2Ts,
		Kind:       protocol.KindRuleMatch,
		RuleID:     existingDecision.RuleID,
		IP:         existingDecision.IP,
		Scope:      protocol.ScopeGlobal,
		Action:     protocol.ActionBan,
		Reason:     "duplicate decision id",
		DecisionID: existingID,
		BanSeconds: 900,
		ExpiresAt:  ev2Ts + 900_000,
	}
	a.sendEvent(ev2)
	var extras2 []protocol.Envelope
	ack2 := a.readAckFor(ev2.ID, &extras2)
	if !ack2.OK || len(extras2) != 0 {
		t.Fatalf("existing decision ack=%+v extras=%+v, want ok and no broadcast", ack2, extras2)
	}
	if d := e.getDecision(existingID); d.ExpiresAt != existingDecision.ExpiresAt || d.Status != protocol.StatusActive {
		t.Fatalf("existing decision mutated = %+v, want original active expiry %d", d, existingDecision.ExpiresAt)
	}
	if count, err := e.st.CountDecisions(ctx, store.DecisionFilter{IP: existingDecision.IP, Limit: 1}); err != nil || count != 1 {
		t.Fatalf("decision count = %d (err %v), want 1", count, err)
	}
	audits := e.auditByAction(audit.AuditActionRuleMatchBan)
	foundExistingAudit := false
	for _, entry := range audits {
		if entry.TargetID == existingID && strings.Contains(entry.Detail, ev2.ID) {
			foundExistingAudit = true
		}
	}
	if !foundExistingAudit {
		t.Fatalf("missing audit for existing active decision retry: %+v", audits)
	}
}

func TestAckRetry(t *testing.T) {
	cfg := fastConfig()
	cfg.HeartbeatInterval = time.Hour
	cfg.AckTimeout = 60 * time.Millisecond
	cfg.RetryBackoff = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}
	e := newTestEnv(t, cfg)

	// Without any ack the snapshot is resent at most 3 times (4 sends total,
	// same envelope id), then the connection is closed.
	sidA, tokA := e.enrollAgent("agent-noack")
	c := e.connect(tokA, sidA)
	c.start("agent-noack")
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	first := c.readTyped(protocol.TypePolicySnapshot)
	for i := 0; i < len(cfg.RetryBackoff); i++ {
		next := c.readTyped(protocol.TypePolicySnapshot)
		if next.ID != first.ID {
			t.Fatalf("resend %d envelope id = %s, want same id %s", i+1, next.ID, first.ID)
		}
	}
	_, err := c.read(2 * time.Second)
	if err == nil || errors.Is(err, errReadTimeout) {
		t.Fatalf("after retry exhaustion expected connection close, got %v", err)
	}

	// An explicit ok=false ack triggers a resend; ok=true stops retrying.
	sidB, tokB := e.enrollAgent("agent-nack")
	d := e.connect(tokB, sidB)
	d.start("agent-nack")
	d.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	snap1 := d.readTyped(protocol.TypePolicySnapshot)
	d.ack(snap1, false, protocol.ErrCodeInternal)
	snap2 := d.readTyped(protocol.TypePolicySnapshot)
	if snap2.ID != snap1.ID {
		t.Fatalf("resend after nack envelope id = %s, want %s", snap2.ID, snap1.ID)
	}
	d.ack(snap2, true, "")
	d.expectNoMessage(t, 200*time.Millisecond)
}

func TestHeartbeatPing(t *testing.T) {
	cfg := fastConfig()
	cfg.HeartbeatInterval = 150 * time.Millisecond
	e := newTestEnv(t, cfg)
	sid, tok := e.enrollAgent("agent-ping")
	c := e.connect(tok, sid)
	c.start("agent-ping")
	snapEnv, _ := c.sync()
	c.ack(snapEnv, true, "")

	deadline := time.Now().Add(2 * time.Second)
	for {
		env, err := c.read(time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for ping: %v", err)
		}
		if env.Type == protocol.TypePing {
			_ = decodePayload[protocol.Ping](t, env)
			c.ack(env, true, "")
			return
		}
	}
}

func TestLocalRuleMatchDecisionAndBanNormalization(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-local-rule")
	a := e.connectSynced(tok, sid, "agent-local-rule", 0)
	ctx := e.ctx

	now := protocol.NowMS()
	ev := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-local-manage",
		IP:         "::ffff:203.0.113.120",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "rule:rule-local-manage",
		DecisionID: "local-rule-manage-dec",
		BanSeconds: 300,
		ExpiresAt:  now + 300_000,
	}
	a.sendEvent(ev)
	var extras []protocol.Envelope
	ack := a.readAckFor(ev.ID, &extras)
	if !ack.OK || len(extras) != 0 {
		t.Fatalf("local rule_match ack=%+v extras=%+v, want ok and no broadcast", ack, extras)
	}
	d := e.getDecision(ev.DecisionID)
	if d.Scope != protocol.ScopeLocal || d.ServerID != sid || d.IP != "203.0.113.120" ||
		d.RuleID != ev.RuleID || d.Source != protocol.SourceAgentRule || d.Status != protocol.StatusActive ||
		d.Action != protocol.ActionBan || d.ExpiresAt != ev.ExpiresAt || d.DurationSeconds != ev.BanSeconds {
		t.Fatalf("local rule decision = %+v, want active canonical agent_rule decision", d)
	}
	foundAudit := false
	for _, entry := range e.auditByAction(audit.AuditActionRuleMatchBan) {
		if entry.TargetID == ev.DecisionID && strings.Contains(entry.Detail, "event_id="+ev.ID) {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatal("missing rule_match.ban audit for local rule decision")
	}

	// Retrying the same event is idempotent: one decision row, one audit.
	a.sendEvent(ev)
	var dupExtras []protocol.Envelope
	dupAck := a.readAckFor(ev.ID, &dupExtras)
	if !dupAck.OK || len(dupExtras) != 0 {
		t.Fatalf("duplicate local rule_match ack=%+v extras=%+v", dupAck, dupExtras)
	}
	if count, err := e.st.CountDecisions(ctx, store.DecisionFilter{IP: "203.0.113.120", Limit: 1}); err != nil || count != 1 {
		t.Fatalf("decision count for local rule IP = %d (err %v), want 1", count, err)
	}

	// Unbanning the center row broadcasts an unban to the owning server.
	removed, err := e.commands.Unban(ctx, ev.DecisionID, "admin")
	if err != nil || removed.Status != protocol.StatusRemoved {
		t.Fatalf("Unban local rule decision = %+v, %v", removed, err)
	}
	unbanEnv := a.readTyped(protocol.TypeUnban)
	unban := decodePayload[protocol.Unban](t, unbanEnv)
	if unban.DecisionID != ev.DecisionID || unban.IP != "203.0.113.120" {
		t.Fatalf("local unban payload = %+v", unban)
	}
	a.ack(unbanEnv, true, "")
	a.expectNoMessage(t, 100*time.Millisecond)

	// An already expired local rule_match event is stored and audited but does
	// not create or revive a decision.
	expiredEv := protocol.Event{
		ID:         protocol.NewID(),
		ServerID:   sid,
		TS:         now - 600_000,
		Kind:       protocol.KindRuleMatch,
		RuleID:     "rule-local-manage",
		IP:         "203.0.113.121",
		Scope:      protocol.ScopeLocal,
		Action:     protocol.ActionBan,
		Reason:     "rule:rule-local-manage",
		DecisionID: "local-rule-expired-dec",
		BanSeconds: 60,
		ExpiresAt:  now - 540_000,
	}
	a.sendEvent(expiredEv)
	var expiredExtras []protocol.Envelope
	expiredAck := a.readAckFor(expiredEv.ID, &expiredExtras)
	if !expiredAck.OK || len(expiredExtras) != 0 {
		t.Fatalf("expired local rule_match ack=%+v extras=%+v", expiredAck, expiredExtras)
	}
	if _, err := e.st.GetDecision(ctx, expiredEv.DecisionID); !errors.Is(err, store.ErrDecisionNotFound) {
		t.Fatalf("expired local event created decision: %v", err)
	}
	expiredAudit := false
	for _, entry := range e.auditByAction(audit.AuditActionRuleMatchExpired) {
		if entry.TargetID == expiredEv.ID {
			expiredAudit = true
		}
	}
	if !expiredAudit {
		t.Fatal("missing rule_match.expired audit for expired local rule event")
	}

	// Replaying an event for the removed decision neither revives it nor
	// creates a new active row.
	a.sendEvent(ev)
	var againExtras []protocol.Envelope
	againAck := a.readAckFor(ev.ID, &againExtras)
	if !againAck.OK || len(againExtras) != 0 {
		t.Fatalf("replay removed local rule_match ack=%+v extras=%+v", againAck, againExtras)
	}
	if got := e.getDecision(ev.DecisionID); got.Status != protocol.StatusRemoved {
		t.Fatalf("replayed local rule decision status = %q, want removed", got.Status)
	}

	// Manual bans store normalized canonical IP strings.
	cases := []struct {
		input string
		want  string
	}{
		{"2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"::ffff:203.0.113.122", "203.0.113.122"},
	}
	for _, tc := range cases {
		manual, err := e.commands.Ban(ctx, application.ManualBanInput{
			IP: tc.input, Scope: protocol.ScopeLocal, ServerID: sid,
			DurationSeconds: 300, Reason: "canonical ip", Actor: "admin",
		})
		if err != nil {
			t.Fatalf("Ban(%s): %v", tc.input, err)
		}
		banEnv := a.readTyped(protocol.TypeBan)
		a.ack(banEnv, true, "")
		if manual.IP != tc.want {
			t.Fatalf("Ban(%s) stored IP = %q, want %q", tc.input, manual.IP, tc.want)
		}
		if stored := e.getDecision(manual.ID); stored.IP != tc.want {
			t.Fatalf("stored decision IP = %q, want %q", stored.IP, tc.want)
		}
	}
}

func TestNonCanonicalIPReportsTransitionCanonicalDecisions(t *testing.T) {
	clockNow := protocol.NowMS()
	cfg := fastConfig()
	cfg.Clock = func() int64 { return clockNow }
	e := newTestEnv(t, cfg)
	sid, tok := e.enrollAgent("agent-canonical-reports")
	a := e.connectSynced(tok, sid, "agent-canonical-reports", 0)
	ctx := e.ctx

	sendLocalRuleBan := func(decisionID, rawIP string) {
		t.Helper()
		ev := protocol.Event{
			ID:         protocol.NewID(),
			ServerID:   sid,
			TS:         clockNow,
			Kind:       protocol.KindRuleMatch,
			RuleID:     "rule-local-canonical",
			IP:         rawIP,
			Scope:      protocol.ScopeLocal,
			Action:     protocol.ActionBan,
			Reason:     "rule:rule-local-canonical",
			DecisionID: decisionID,
			BanSeconds: 60,
			ExpiresAt:  clockNow + 60_000,
		}
		a.sendEvent(ev)
		var extras []protocol.Envelope
		if ack := a.readAckFor(ev.ID, &extras); !ack.OK || len(extras) != 0 {
			t.Fatalf("local rule_match %s ack=%+v extras=%+v", decisionID, ack, extras)
		}
	}

	// ban_expired with non-canonical IPv6 after the decision expires.
	expID := "canon-exp"
	expRaw := "2001:0DB8:0000:0000:0000:0000:0000:0005"
	sendLocalRuleBan(expID, expRaw)
	if d := e.getDecision(expID); d.IP != "2001:db8::5" || d.Status != protocol.StatusActive {
		t.Fatalf("expired case decision = %+v", d)
	}
	clockNow += 61_000
	expEv := protocol.Event{
		ID: protocol.NewID(), ServerID: sid, TS: clockNow, Kind: protocol.KindBanExpired,
		IP: expRaw, Scope: protocol.ScopeLocal, Action: protocol.ActionUnban,
		Reason: "expired", DecisionID: expID,
	}
	a.sendEvent(expEv)
	if ack := a.readAckFor(expEv.ID, nil); !ack.OK {
		t.Fatalf("ban_expired ack = %+v", ack)
	}
	if d := e.getDecision(expID); d.Status != protocol.StatusExpired {
		t.Fatalf("decision after ban_expired = %+v, want expired", d)
	}

	// ban_removed with an IPv4-mapped non-canonical IP.
	remID := "canon-removed"
	remRaw := "::ffff:203.0.113.131"
	sendLocalRuleBan(remID, remRaw)
	if d := e.getDecision(remID); d.IP != "203.0.113.131" || d.Status != protocol.StatusActive {
		t.Fatalf("removed case decision = %+v", d)
	}
	remEv := protocol.Event{
		ID: protocol.NewID(), ServerID: sid, TS: clockNow, Kind: protocol.KindBanRemoved,
		IP: remRaw, Scope: protocol.ScopeLocal, Action: protocol.ActionUnban,
		Reason: "reconcile_removed", DecisionID: remID,
	}
	a.sendEvent(remEv)
	if ack := a.readAckFor(remEv.ID, nil); !ack.OK {
		t.Fatalf("ban_removed ack = %+v", ack)
	}
	if d := e.getDecision(remID); d.Status != protocol.StatusRemoved {
		t.Fatalf("decision after ban_removed = %+v, want removed", d)
	}

	// ban_rejected_whitelist event with a non-canonical IPv6.
	rejID := "canon-rejected"
	rejRaw := "2001:0db8::0006"
	sendLocalRuleBan(rejID, rejRaw)
	if d := e.getDecision(rejID); d.IP != "2001:db8::6" || d.Status != protocol.StatusActive {
		t.Fatalf("rejected case decision = %+v", d)
	}
	rejEv := protocol.Event{
		ID: protocol.NewID(), ServerID: sid, TS: clockNow, Kind: protocol.KindBanRejectedWhitelist,
		IP: rejRaw, Scope: protocol.ScopeLocal, Action: protocol.ActionBan,
		Reason: "whitelist:local_whitelist", DecisionID: rejID,
	}
	a.sendEvent(rejEv)
	if ack := a.readAckFor(rejEv.ID, nil); !ack.OK {
		t.Fatalf("ban_rejected_whitelist ack = %+v", ack)
	}
	if d := e.getDecision(rejID); d.Status != protocol.StatusRemoved {
		t.Fatalf("decision after ban_rejected_whitelist = %+v, want removed", d)
	}

	// decision report state=removed with a non-canonical IPv4-mapped IP.
	repID := "canon-report"
	repRaw := "::ffff:203.0.113.132"
	sendLocalRuleBan(repID, repRaw)
	if d := e.getDecision(repID); d.IP != "203.0.113.132" || d.Status != protocol.StatusActive {
		t.Fatalf("report case decision = %+v", d)
	}
	a.send(protocol.TypeDecision, protocol.NewID(), "", protocol.DecisionReport{
		DecisionID: repID, IP: repRaw, Action: protocol.ActionUnban,
		State: protocol.StateRemoved, Reason: "unbanned by admin", TS: clockNow,
	})
	waitFor(t, 2*time.Second, "decision report transition to removed", func() bool {
		return e.getDecision(repID).Status == protocol.StatusRemoved
	})

	// None of these canonical-equivalent reports may be rejected as ip_mismatch.
	for _, entry := range e.auditByAction(audit.AuditActionDecisionRejected) {
		if strings.Contains(entry.Detail, "rejected=ip_mismatch") {
			t.Fatalf("canonical-equivalent report was rejected as ip_mismatch: %+v", entry)
		}
	}
	for _, tc := range []struct {
		decisionID string
		action     string
	}{
		{expID, audit.AuditActionDecisionExpired},
		{remID, audit.AuditActionDecisionRemoved},
		{rejID, audit.AuditActionDecisionRemoved},
	} {
		found := false
		for _, entry := range e.auditByAction(tc.action) {
			if entry.TargetID == tc.decisionID {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %s audit for decision %s", tc.action, tc.decisionID)
		}
	}
	foundReport := false
	for _, entry := range e.auditByAction(audit.AuditActionDecisionReport) {
		if entry.TargetID == repID && strings.Contains(entry.Detail, "status=removed") {
			foundReport = true
		}
	}
	if !foundReport {
		t.Fatalf("missing decision.report audit with status=removed for %s", repID)
	}

	// IP filters normalize the same way as stored decision IPs.
	listed, err := e.st.ListDecisions(ctx, store.DecisionFilter{
		IP: "2001:0DB8:0000:0000:0000:0000:0000:0005", Limit: 10,
	})
	if err != nil || len(listed) != 1 || listed[0].ID != expID || listed[0].IP != "2001:db8::5" {
		t.Fatalf("ListDecisions non-canonical IPv6 filter = %+v, err=%v; want %s", listed, err, expID)
	}
	if count, err := e.st.CountDecisions(ctx, store.DecisionFilter{IP: "::ffff:203.0.113.131", Limit: 1}); err != nil || count != 1 {
		t.Fatalf("CountDecisions non-canonical IPv4-mapped filter = %d, err=%v; want 1", count, err)
	}
}

func TestHubCloseShutsDownActiveConnections(t *testing.T) {
	env := newTestEnv(t, fastConfig())
	sid, tok := env.enrollAgent("close-agent")
	c := env.connect(tok, sid)

	done := make(chan error, 1)
	go func() { done <- env.h.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Hub.Close did not return promptly")
	}
	// The active connection must be closed by Close.
	timeout := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-c.msgs:
			if !ok {
				// Calling Close again is idempotent.
				if err := env.h.Close(); err != nil {
					t.Fatalf("second Close: %v", err)
				}
				return
			}
		case <-timeout:
			t.Fatal("agent websocket was not closed by Hub.Close")
		}
	}
}
