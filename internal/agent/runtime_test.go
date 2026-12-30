package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

const (
	testBaseMS   = int64(1_800_000_000_000)
	waitTimeout  = 3 * time.Second
	testServerID = "srv-1"
	testAgentTok = "agent-token"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(ms int64) *testClock {
	return &testClock{now: time.UnixMilli(ms).UTC()}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type seqIDs struct {
	mu     sync.Mutex
	prefix string
	n      int
}

func newSeqIDs(prefix string) *seqIDs {
	return &seqIDs{prefix: prefix}
}

func (s *seqIDs) next() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	return fmt.Sprintf("%s-%d", s.prefix, s.n)
}

type fakeSource struct {
	lines   chan string
	once    sync.Once
	started chan struct{}
}

func newFakeSource() *fakeSource {
	return &fakeSource{lines: make(chan string, 64), started: make(chan struct{})}
}

func (f *fakeSource) Start(ctx context.Context, emit func(string)) error {
	f.once.Do(func() { close(f.started) })
	for {
		select {
		case <-ctx.Done():
			return nil
		case line := <-f.lines:
			emit(line)
		}
	}
}

func (f *fakeSource) send(t *testing.T, line string) {
	t.Helper()
	select {
	case f.lines <- line:
	case <-time.After(time.Second):
		t.Fatal("timed out sending line to fake source")
	}
}

type receivedMsg struct {
	ConnID int
	Env    protocol.Envelope
}

type centerConn struct {
	id int
	ws *websocket.Conn
	mu sync.Mutex
}

func (cc *centerConn) writeEnvelope(env protocol.Envelope) error {
	data, err := env.Marshal()
	if err != nil {
		return err
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	_ = cc.ws.SetWriteDeadline(time.Now().Add(2 * time.Second))
	return cc.ws.WriteMessage(websocket.TextMessage, data)
}

type testCenter struct {
	t        *testing.T
	token    string
	serverID string
	srv      *httptest.Server
	offline  atomic.Bool

	mu               sync.Mutex
	notify           chan struct{}
	received         []receivedMsg
	consumed         []bool
	conns            map[int]*centerConn
	nextConnID       int
	authHeaders      []string
	lastHelloReplyID string
	eventAck         func(protocol.Envelope) (bool, string)
}

func newTestCenter(t *testing.T) *testCenter {
	t.Helper()
	c := &testCenter{
		t:        t,
		token:    testAgentTok,
		serverID: testServerID,
		notify:   make(chan struct{}),
		conns:    make(map[int]*centerConn),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/ws", c.handleWS)
	c.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		c.offline.Store(true)
		c.closeAllConns()
		c.srv.Close()
	})
	return c
}

func (c *testCenter) handleWS(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	c.mu.Lock()
	c.authHeaders = append(c.authHeaders, auth)
	offline := c.offline.Load()
	c.mu.Unlock()
	if offline {
		http.Error(w, "offline", http.StatusServiceUnavailable)
		return
	}
	if auth != "Bearer "+c.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	cc := &centerConn{ws: ws}
	c.mu.Lock()
	c.nextConnID++
	cc.id = c.nextConnID
	c.conns[cc.id] = cc
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.conns, cc.id)
		c.mu.Unlock()
		_ = ws.Close()
	}()

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		env, err := protocol.ParseEnvelope(data)
		if err != nil {
			c.t.Logf("test center: invalid agent envelope: %v", err)
			continue
		}
		c.record(cc.id, env)
		switch env.Type {
		case protocol.TypeHello:
			reply := protocol.CenterHello{
				ServerID:                 c.serverID,
				CenterTime:               time.Now().UnixMilli(),
				HeartbeatIntervalSeconds: protocol.HeartbeatIntervalSeconds,
			}
			out, err := protocol.NewEnvelope(protocol.TypeHello, protocol.NewID(), c.serverID, time.Now().UnixMilli(), reply)
			if err != nil {
				c.t.Logf("test center: build hello: %v", err)
				continue
			}
			c.mu.Lock()
			c.lastHelloReplyID = out.ID
			c.mu.Unlock()
			if err := cc.writeEnvelope(out); err != nil {
				return
			}
		case protocol.TypeEvent:
			ok, code := true, ""
			c.mu.Lock()
			cb := c.eventAck
			c.mu.Unlock()
			if cb != nil {
				ok, code = cb(env)
			}
			ack, err := protocol.NewEnvelope(protocol.TypeAck, protocol.NewID(), c.serverID, time.Now().UnixMilli(), protocol.Ack{
				MessageID: env.ID,
				OK:        ok,
				ErrorCode: code,
			})
			if err != nil {
				c.t.Logf("test center: build ack: %v", err)
				continue
			}
			if err := cc.writeEnvelope(ack); err != nil {
				return
			}
		}
	}
}

func (c *testCenter) record(connID int, env protocol.Envelope) {
	c.mu.Lock()
	c.received = append(c.received, receivedMsg{ConnID: connID, Env: env})
	c.consumed = append(c.consumed, false)
	close(c.notify)
	c.notify = make(chan struct{})
	c.mu.Unlock()
}

func (c *testCenter) setEventAck(fn func(protocol.Envelope) (bool, string)) {
	c.mu.Lock()
	c.eventAck = fn
	c.mu.Unlock()
}

func (c *testCenter) snapshotReceived() []receivedMsg {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]receivedMsg(nil), c.received...)
}

func (c *testCenter) countReceived(pred func(receivedMsg) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, m := range c.received {
		if pred(m) {
			n++
		}
	}
	return n
}

func (c *testCenter) summary() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for i, m := range c.received {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "c%d:%s%s", m.ConnID, m.Env.Type, map[bool]string{true: "(used)", false: ""}[c.consumed[i]])
	}
	if len(c.authHeaders) > 0 {
		fmt.Fprintf(&b, " auth=%v", c.authHeaders)
	}
	return b.String()
}

func (c *testCenter) waitFor(t *testing.T, timeout time.Duration, desc string, pred func(receivedMsg) bool) receivedMsg {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		c.mu.Lock()
		for i, m := range c.received {
			if c.consumed[i] {
				continue
			}
			if pred(m) {
				c.consumed[i] = true
				c.mu.Unlock()
				return m
			}
		}
		ch := c.notify
		c.mu.Unlock()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("timed out waiting for %s; received: %s", desc, c.summary())
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ch:
			timer.Stop()
		case <-timer.C:
			t.Fatalf("timed out waiting for %s; received: %s", desc, c.summary())
		}
	}
}

func (c *testCenter) waitType(t *testing.T, typ string, timeout time.Duration) receivedMsg {
	t.Helper()
	return c.waitFor(t, timeout, "message type "+typ, func(m receivedMsg) bool {
		return m.Env.Type == typ
	})
}

func (c *testCenter) waitAck(t *testing.T, messageID string, wantOK bool, timeout time.Duration) protocol.Ack {
	t.Helper()
	msg := c.waitFor(t, timeout, fmt.Sprintf("ack for %s ok=%v", messageID, wantOK), func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeAck {
			return false
		}
		var ack protocol.Ack
		if err := m.Env.DecodePayload(&ack); err != nil {
			return false
		}
		return ack.MessageID == messageID && ack.OK == wantOK
	})
	return decodeAck(t, msg.Env)
}

func (c *testCenter) sendToConn(t *testing.T, connID int, typ string, payload any) protocol.Envelope {
	t.Helper()
	env, err := protocol.NewEnvelope(typ, protocol.NewID(), c.serverID, time.Now().UnixMilli(), payload)
	if err != nil {
		t.Fatalf("build center %s envelope: %v", typ, err)
	}
	c.mu.Lock()
	cc := c.conns[connID]
	c.mu.Unlock()
	if cc == nil {
		t.Fatalf("center connection %d is not active", connID)
	}
	if err := cc.writeEnvelope(env); err != nil {
		t.Fatalf("write center %s: %v", typ, err)
	}
	return env
}

func (c *testCenter) setOffline(offline bool) {
	c.offline.Store(offline)
	if offline {
		c.closeAllConns()
	}
}

func (c *testCenter) closeAllConns() {
	c.mu.Lock()
	conns := make([]*centerConn, 0, len(c.conns))
	for _, cc := range c.conns {
		conns = append(conns, cc)
	}
	c.mu.Unlock()
	for _, cc := range conns {
		cc.mu.Lock()
		_ = cc.ws.Close()
		cc.mu.Unlock()
	}
}

func (c *testCenter) connCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns)
}

func (c *testCenter) messageIndex(connID int, pred func(protocol.Envelope) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, m := range c.received {
		if m.ConnID == connID && pred(m.Env) {
			return i
		}
	}
	return -1
}

func decodeAck(t *testing.T, env protocol.Envelope) protocol.Ack {
	t.Helper()
	var ack protocol.Ack
	if err := env.DecodePayload(&ack); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	if err := ack.Validate(); err != nil {
		t.Fatalf("invalid ack: %v", err)
	}
	return ack
}

func decodeEvent(t *testing.T, env protocol.Envelope) protocol.Event {
	t.Helper()
	var ev protocol.Event
	if err := env.DecodePayload(&ev); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	if err := ev.Validate(); err != nil {
		t.Fatalf("invalid event: %v", err)
	}
	return ev
}

func decodeDecisionReport(t *testing.T, env protocol.Envelope) protocol.DecisionReport {
	t.Helper()
	var report protocol.DecisionReport
	if err := env.DecodePayload(&report); err != nil {
		t.Fatalf("decode decision report: %v", err)
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("invalid decision report: %v", err)
	}
	return report
}

func decodeReportState(t *testing.T, env protocol.Envelope) protocol.ReportState {
	t.Helper()
	var rs protocol.ReportState
	if err := env.DecodePayload(&rs); err != nil {
		t.Fatalf("decode report_state: %v", err)
	}
	if err := rs.Validate(); err != nil {
		t.Fatalf("invalid report_state: %v", err)
	}
	return rs
}

func waitEvent(t *testing.T, c *testCenter, timeout time.Duration, pred func(protocol.Event) bool) (receivedMsg, protocol.Event) {
	t.Helper()
	msg := c.waitFor(t, timeout, "matching event", func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeEvent {
			return false
		}
		var ev protocol.Event
		if err := m.Env.DecodePayload(&ev); err != nil {
			return false
		}
		return pred(ev)
	})
	return msg, decodeEvent(t, msg.Env)
}

func waitDecisionReport(t *testing.T, c *testCenter, timeout time.Duration, pred func(protocol.DecisionReport) bool) protocol.DecisionReport {
	t.Helper()
	msg := c.waitFor(t, timeout, "matching decision report", func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeDecision {
			return false
		}
		var report protocol.DecisionReport
		if err := m.Env.DecodePayload(&report); err != nil {
			return false
		}
		return pred(report)
	})
	return decodeDecisionReport(t, msg.Env)
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type testHarness struct {
	rt       *Runtime
	store    *state.Store
	enforcer *enforcer.Memory
	clock    *testClock
	src      *fakeSource
	cfg      Config
	dbPath   string
	cancel   context.CancelFunc
	done     chan error
}

func newTestHarness(t *testing.T, center *testCenter, opts ...func(*Config)) *testHarness {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "agent.db")
	st, err := state.Open(dbPath)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	clock := newTestClock(testBaseMS)
	enf := enforcer.NewMemory(enforcer.WithClock(clock.Now))
	src := newFakeSource()
	cfg := Config{
		ServerID:          testServerID,
		Token:             testAgentTok,
		Hostname:          "host-1",
		Version:           "test-1.0",
		OS:                "linux",
		Arch:              "amd64",
		State:             st,
		Enforcer:          enf,
		NetInfo:           engine.StaticNetInfo{},
		Clock:             clock,
		NewID:             newSeqIDs("id").next,
		LocalSources:      []LocalLogSource{{Descriptor: protocol.LogSource{}, Source: src}},
		SweepInterval:     5 * time.Millisecond,
		ReportInterval:    time.Hour,
		HeartbeatInterval: time.Hour,
		ReconnectMin:      10 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
		EventRetryMin:     10 * time.Millisecond,
		EventRetryMax:     80 * time.Millisecond,
		AckTimeout:        2 * time.Second,
		Logger:            log.New(io.Discard, "", 0),
	}
	if center != nil {
		cfg.CenterURL = center.srv.URL
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	rt, err := New(context.Background(), cfg)
	if err != nil {
		_ = st.Close()
		_ = enf.Close()
		t.Fatalf("create runtime: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	h := &testHarness{
		rt:       rt,
		store:    st,
		enforcer: enf,
		clock:    clock,
		src:      src,
		cfg:      cfg,
		dbPath:   dbPath,
		cancel:   cancel,
		done:     done,
	}
	go func() { done <- rt.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("runtime did not stop")
		}
		_ = st.Close()
		_ = enf.Close()
	})
	return h
}

func sshRule(scope string) protocol.Rule {
	return protocol.Rule{
		ID:               "rule-ssh",
		Name:             "SSH brute force",
		Enabled:          true,
		Version:          1,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: parser.FieldResult, Operator: protocol.OperatorEq, Value: parser.ResultFailed}},
		Threshold:        1,
		WindowSeconds:    60,
		BanSeconds:       120,
		Scope:            scope,
		MaxBansPerMinute: 10,
	}
}

func testSnapshot(revision int64, rules []protocol.Rule, globalWhitelist, activeIDs []string) protocol.PolicySnapshot {
	if rules == nil {
		rules = []protocol.Rule{}
	}
	if globalWhitelist == nil {
		globalWhitelist = []string{}
	}
	if activeIDs == nil {
		activeIDs = []string{}
	}
	return protocol.PolicySnapshot{
		Revision:                revision,
		GeneratedAt:             testBaseMS,
		Rules:                   rules,
		GlobalWhitelist:         globalWhitelist,
		ActiveCenterDecisionIDs: activeIDs,
	}
}

func sshFailedLine(ip string) string {
	return fmt.Sprintf("Failed password for root from %s port 22 ssh2", ip)
}

func connectAndSnapshot(t *testing.T, c *testCenter, snap protocol.PolicySnapshot) (int, protocol.Envelope) {
	t.Helper()
	syncMsg := c.waitType(t, protocol.TypeSyncDone, waitTimeout)
	env := c.sendToConn(t, syncMsg.ConnID, protocol.TypePolicySnapshot, snap)
	c.waitAck(t, env.ID, true, waitTimeout)
	return syncMsg.ConnID, env
}

func (h *testHarness) enforcerHas(t *testing.T, ip string) bool {
	t.Helper()
	list, err := h.enforcer.List(context.Background())
	if err != nil {
		t.Fatalf("enforcer.List: %v", err)
	}
	for _, got := range list {
		if got == ip {
			return true
		}
	}
	return false
}

func (h *testHarness) queueDepth(t *testing.T) int {
	t.Helper()
	depth, err := h.store.EventQueueDepth(context.Background())
	if err != nil {
		t.Fatalf("queue depth: %v", err)
	}
	return depth
}

func (h *testHarness) sendLine(t *testing.T, ip string) {
	t.Helper()
	h.src.send(t, sshFailedLine(ip))
}

func TestRuntimeLocalBanAndHeartbeat(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.ReportInterval = 30 * time.Millisecond
	})
	syncMsg := c.waitType(t, protocol.TypeSyncDone, waitTimeout)
	connID := syncMsg.ConnID

	c.mu.Lock()
	headers := append([]string(nil), c.authHeaders...)
	helloReplyID := c.lastHelloReplyID
	c.mu.Unlock()
	if len(headers) == 0 || headers[0] != "Bearer "+testAgentTok {
		t.Fatalf("Authorization headers = %v, want Bearer token", headers)
	}
	c.waitType(t, protocol.TypeHello, waitTimeout)
	rs := decodeReportState(t, c.waitType(t, protocol.TypeReportState, waitTimeout).Env)
	if !rs.Online || rs.Version != "test-1.0" || rs.Hostname != "host-1" || rs.EnforcerMode != protocol.EnforcerMemory || rs.QueueDepth != 0 {
		t.Fatalf("initial report_state = %+v", rs)
	}
	if helloReplyID == "" {
		t.Fatal("test center did not record a center hello reply")
	}
	c.waitAck(t, helloReplyID, true, waitTimeout)

	waitCondition(t, waitTimeout, "periodic report_state", func() bool {
		return c.countReceived(func(m receivedMsg) bool {
			return m.ConnID == connID && m.Env.Type == protocol.TypeReportState
		}) >= 2
	})

	rule := sshRule(protocol.ScopeLocal)
	env := c.sendToConn(t, connID, protocol.TypePolicySnapshot, testSnapshot(1, []protocol.Rule{rule}, nil, nil))
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("snapshot ack = %+v", ack)
	}
	pingEnv := c.sendToConn(t, connID, protocol.TypePing, protocol.Ping{})
	c.waitAck(t, pingEnv.ID, true, waitTimeout)

	ip := "203.0.113.5"
	h.sendLine(t, ip)
	evMsg, ev := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == ip
	})
	if evMsg.ConnID != connID {
		t.Fatalf("event came on conn %d, want %d", evMsg.ConnID, connID)
	}
	if evMsg.Env.ID != ev.ID {
		t.Fatalf("event envelope id = %q, event.id = %q", evMsg.Env.ID, ev.ID)
	}
	if ev.Scope != protocol.ScopeLocal || ev.RuleID != "rule-ssh" || ev.DecisionID == "" ||
		ev.Action != protocol.ActionBan || ev.BanSeconds != 120 || ev.TS != testBaseMS ||
		ev.ExpiresAt != ev.TS+120000 || ev.Reason != "rule:rule-ssh" {
		t.Fatalf("rule_match event = %+v", ev)
	}
	if len(ev.Evidence) != 1 || ev.Evidence[0].Line != sshFailedLine(ip) || ev.Evidence[0].Fields[parser.FieldSrcIP] != ip {
		t.Fatalf("event evidence = %+v", ev.Evidence)
	}

	report := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == ev.DecisionID && r.State == protocol.StateApplied
	})
	if report.IP != ip || report.Action != protocol.ActionBan || report.Reason != "rule:rule-ssh" {
		t.Fatalf("decision report = %+v", report)
	}

	if !h.enforcerHas(t, ip) {
		t.Fatalf("enforcer does not contain %s", ip)
	}
	d, err := h.store.GetDecision(context.Background(), ev.DecisionID)
	if err != nil {
		t.Fatalf("GetDecision: %v", err)
	}
	if d.Source != protocol.SourceAgentRule || d.Status != protocol.StatusActive || d.Scope != protocol.ScopeLocal ||
		d.Action != protocol.ActionBan || d.IP != ip || d.RuleID != "rule-ssh" || d.DurationSeconds != 120 ||
		d.ExpiresAt != ev.ExpiresAt || d.CreatedAt != ev.TS || d.CreatedBy != "agent" {
		t.Fatalf("local decision = %+v", d)
	}
	waitCondition(t, waitTimeout, "event queue acked", func() bool { return h.queueDepth(t) == 0 })
}

func TestAckRetryKeepsReportStateHeartbeat(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.ReportInterval = 30 * time.Millisecond
		cfg.EventRetryMin = 400 * time.Millisecond
		cfg.EventRetryMax = 400 * time.Millisecond
	})
	connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{sshRule(protocol.ScopeLocal)}, nil, nil))

	var mu sync.Mutex
	attempts := 0
	c.setEventAck(func(env protocol.Envelope) (bool, string) {
		var ev protocol.Event
		if err := env.DecodePayload(&ev); err != nil {
			return false, protocol.ErrCodeValidationError
		}
		if ev.Kind != protocol.KindRuleMatch {
			return true, ""
		}
		mu.Lock()
		attempts++
		n := attempts
		mu.Unlock()
		if n == 1 {
			return false, protocol.ErrCodeInternal
		}
		return true, ""
	})
	attemptCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return attempts
	}
	reportStateCount := func() int {
		return c.countReceived(func(m receivedMsg) bool {
			return m.Env.Type == protocol.TypeReportState
		})
	}

	ip := "203.0.113.111"
	h.sendLine(t, ip)
	waitCondition(t, waitTimeout, "first event attempt", func() bool { return attemptCount() == 1 })
	waitCondition(t, waitTimeout, "retryable event retained", func() bool { return h.queueDepth(t) == 1 })
	baseReports := reportStateCount()

	// While the event sender waits in its 400ms retry backoff, periodic
	// report_state heartbeats must keep flowing on the same session.
	waitCondition(t, time.Second, "periodic report_state during retry backoff", func() bool {
		return attemptCount() == 1 && reportStateCount() >= baseReports+2
	})
	waitCondition(t, waitTimeout, "retried event eventually acked", func() bool {
		return attemptCount() == 2 && h.queueDepth(t) == 0
	})
}

func TestExpiryAutoUnban(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{sshRule(protocol.ScopeLocal)}, nil, nil))

	ip := "203.0.113.6"
	h.sendLine(t, ip)
	_, ev := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == ip && ev.Scope == protocol.ScopeLocal
	})
	waitCondition(t, waitTimeout, "local ban applied", func() bool { return h.enforcerHas(t, ip) })
	waitCondition(t, waitTimeout, "initial event acked", func() bool { return h.queueDepth(t) == 0 })

	h.clock.Advance(60 * time.Second)
	time.Sleep(20 * time.Millisecond)
	if !h.enforcerHas(t, ip) {
		t.Fatal("ban disappeared before expires_at")
	}
	if _, err := h.store.GetDecision(context.Background(), ev.DecisionID); err != nil {
		t.Fatalf("decision removed before expiry: %v", err)
	}

	h.clock.Advance(61 * time.Second)
	expiredMsg, expired := waitEvent(t, c, waitTimeout, func(e protocol.Event) bool {
		return e.Kind == protocol.KindBanExpired && e.IP == ip && e.DecisionID == ev.DecisionID
	})
	if expiredMsg.Env.ID != expired.ID {
		t.Fatalf("expired envelope id = %q, event id = %q", expiredMsg.Env.ID, expired.ID)
	}
	if expired.Action != protocol.ActionUnban || expired.Scope != protocol.ScopeLocal || expired.RuleID != "rule-ssh" || expired.Reason != "expired" {
		t.Fatalf("ban_expired event = %+v", expired)
	}
	report := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == ev.DecisionID && r.State == protocol.StateExpired
	})
	if report.Action != protocol.ActionUnban || report.IP != ip || report.Reason != "expired" {
		t.Fatalf("expired decision report = %+v", report)
	}
	waitCondition(t, waitTimeout, "enforcer unbanned expired IP", func() bool { return !h.enforcerHas(t, ip) })
	if _, err := h.store.GetDecision(context.Background(), ev.DecisionID); !errors.Is(err, state.ErrDecisionNotFound) {
		t.Fatalf("expired decision still present: err=%v", err)
	}
	waitCondition(t, waitTimeout, "expiry event acked", func() bool { return h.queueDepth(t) == 0 })
	if _, err := h.rt.SweepExpired(context.Background()); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	_ = connID
}

func TestRuntimeSnapshotRestartRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "agent.db")

	rule := sshRule(protocol.ScopeLocal)
	st1, err := state.Open(dbPath)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	if err := st1.SavePolicySnapshot(ctx, testSnapshot(1, []protocol.Rule{rule}, []string{"198.51.100.0/24"}, nil)); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}
	if err := st1.PauseRule(ctx, rule.ID, rule.Version, testBaseMS-1000, engine.ReasonCircuitBreaker); err != nil {
		t.Fatalf("pause rule: %v", err)
	}
	active := protocol.Decision{
		ID:              "center-active-1",
		Scope:           protocol.ScopeGlobal,
		IP:              "203.0.113.77",
		Action:          protocol.ActionBan,
		Reason:          "manual",
		DurationSeconds: 60,
		ExpiresAt:       testBaseMS + 60_000,
		Status:          protocol.StatusActive,
		Source:          protocol.SourceCenter,
		CreatedBy:       "center",
		CreatedAt:       testBaseMS,
	}
	if err := st1.UpsertDecision(ctx, active); err != nil {
		t.Fatalf("seed active decision: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("close first state: %v", err)
	}

	st2, err := state.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	clock := newTestClock(testBaseMS)
	enf := enforcer.NewMemory(enforcer.WithClock(clock.Now))
	t.Cleanup(func() { _ = enf.Close() })
	netInfo := engine.StaticNetInfo{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32")},
	}
	rt, err := New(ctx, Config{
		ServerID:       testServerID,
		State:          st2,
		Enforcer:       enf,
		NetInfo:        netInfo,
		Clock:          clock,
		NewID:          newSeqIDs("restart").next,
		LocalWhitelist: []string{"192.0.2.20"},
		Logger:         log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New after restart: %v", err)
	}
	rules := rt.Engine().Rules()
	if len(rules) != 1 || rules[0].ID != rule.ID || rules[0].Version != rule.Version {
		t.Fatalf("restored rules = %+v", rules)
	}
	paused := rt.Engine().PausedRules()
	if len(paused) != 1 || paused[0] != rule.ID {
		t.Fatalf("restored paused rules = %v", paused)
	}
	whitelist := rt.Whitelist()
	for _, tc := range []struct{ ip, reason string }{
		{"198.51.100.5", engine.WhitelistReasonGlobal},
		{"192.0.2.10", engine.WhitelistReasonInterfaceIP},
		{"192.0.2.20", engine.WhitelistReasonLocal},
	} {
		hit, ok := whitelist.Match(tc.ip)
		if !ok || hit.Reason != tc.reason {
			t.Fatalf("whitelist.Match(%s) = %+v, %v; want %s", tc.ip, hit, ok, tc.reason)
		}
	}
	if !testEnforcerHasIP(t, enf, "203.0.113.77") {
		t.Fatal("active center decision was not restored to the enforcer")
	}

	// Paused rule must not trigger new bans while its version is unchanged.
	if err := rt.ProcessLine(ctx, sshFailedLine("203.0.113.88")); err != nil {
		t.Fatalf("ProcessLine paused rule: %v", err)
	}
	if testEnforcerHasIP(t, enf, "203.0.113.88") {
		t.Fatal("paused rule produced a ban")
	}
	if depth, err := st2.EventQueueDepth(ctx); err != nil || depth != 0 {
		t.Fatalf("queue depth after paused line = %d, err=%v", depth, err)
	}

	// A new snapshot with a changed rule version clears the persisted pause.
	rule2 := rule
	rule2.Version = 2
	snap2 := testSnapshot(2, []protocol.Rule{rule2}, []string{"198.51.100.0/24"}, []string{active.ID})
	if err := rt.handlePolicySnapshot(ctx, snap2); err != nil {
		t.Fatalf("apply version-2 snapshot: %v", err)
	}
	if got := rt.Engine().PausedRules(); len(got) != 0 {
		t.Fatalf("engine paused rules after version change = %v", got)
	}
	if got, err := st2.PausedRuleIDs(ctx); err != nil || len(got) != 0 {
		t.Fatalf("persisted paused rules after version change = %v, err=%v", got, err)
	}
	if err := rt.ProcessLine(ctx, sshFailedLine("203.0.113.88")); err != nil {
		t.Fatalf("ProcessLine active rule: %v", err)
	}
	if !testEnforcerHasIP(t, enf, "203.0.113.88") {
		t.Fatal("unpaused rule did not ban")
	}
	ev, ok, err := st2.PeekEvent(ctx)
	if err != nil || !ok {
		t.Fatalf("PeekEvent after unpaused rule: ok=%v err=%v", ok, err)
	}
	if ev.Kind != protocol.KindRuleMatch || ev.IP != "203.0.113.88" || ev.BanSeconds != 120 {
		t.Fatalf("queued event after restored rule = %+v", ev)
	}
	persisted, err := st2.LoadPolicySnapshot(ctx)
	if err != nil || persisted.Revision != 2 || len(persisted.Rules) != 1 || persisted.Rules[0].Version != 2 {
		t.Fatalf("persisted snapshot = %+v, err=%v", persisted, err)
	}
}

func TestOfflineQueueReconnectFlush(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{sshRule(protocol.ScopeLocal)}, nil, nil))

	c.setOffline(true)
	waitCondition(t, waitTimeout, "center connection closed", func() bool { return c.connCount() == 0 })

	ip1 := "203.0.113.21"
	ip2 := "203.0.113.22"
	h.sendLine(t, ip1)
	h.sendLine(t, ip2)
	waitCondition(t, waitTimeout, "offline bans applied", func() bool {
		return h.enforcerHas(t, ip1) && h.enforcerHas(t, ip2)
	})
	waitCondition(t, waitTimeout, "offline events queued", func() bool { return h.queueDepth(t) == 2 })

	c.setOffline(false)
	syncMsg := c.waitFor(t, waitTimeout, "sync_done on reconnected session", func(m receivedMsg) bool {
		return m.Env.Type == protocol.TypeSyncDone && m.ConnID != connID
	})
	conn2 := syncMsg.ConnID
	var syncDone protocol.SyncDone
	if err := syncMsg.Env.DecodePayload(&syncDone); err != nil || syncDone.QueueDepth != 0 {
		t.Fatalf("sync_done payload = %+v, err=%v", syncDone, err)
	}

	// report_state is sent before the queued events are flushed and shows the depth.
	rsMsg := c.waitFor(t, waitTimeout, "report_state on reconnected session", func(m receivedMsg) bool {
		return m.Env.Type == protocol.TypeReportState && m.ConnID == conn2
	})
	rs := decodeReportState(t, rsMsg.Env)
	if rs.QueueDepth != 2 || len(rs.ActiveBans) != 2 {
		t.Fatalf("reconnect report_state = %+v", rs)
	}

	msg1, ev1 := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == ip1
	})
	msg2, ev2 := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == ip2
	})
	if ev1.ID == "" || ev2.ID == "" || ev1.ID == ev2.ID {
		t.Fatalf("queued event ids = %q, %q", ev1.ID, ev2.ID)
	}
	if msg1.ConnID != conn2 || msg2.ConnID != conn2 || msg1.Env.ID != ev1.ID || msg2.Env.ID != ev2.ID {
		t.Fatalf("queued event envelopes: msg1=%+v ev1=%+v msg2=%+v ev2=%+v", msg1, ev1, msg2, ev2)
	}
	waitCondition(t, waitTimeout, "queue drained after ack", func() bool { return h.queueDepth(t) == 0 })

	helloIdx := c.messageIndex(conn2, func(e protocol.Envelope) bool { return e.Type == protocol.TypeHello })
	reportIdx := c.messageIndex(conn2, func(e protocol.Envelope) bool { return e.Type == protocol.TypeReportState })
	ev1Idx := c.messageIndex(conn2, func(e protocol.Envelope) bool {
		if e.Type != protocol.TypeEvent {
			return false
		}
		var ev protocol.Event
		return e.DecodePayload(&ev) == nil && ev.IP == ip1
	})
	ev2Idx := c.messageIndex(conn2, func(e protocol.Envelope) bool {
		if e.Type != protocol.TypeEvent {
			return false
		}
		var ev protocol.Event
		return e.DecodePayload(&ev) == nil && ev.IP == ip2
	})
	syncIdx := c.messageIndex(conn2, func(e protocol.Envelope) bool { return e.Type == protocol.TypeSyncDone })
	if !(helloIdx >= 0 && helloIdx < reportIdx && reportIdx < ev1Idx && ev1Idx < ev2Idx && ev2Idx < syncIdx) {
		t.Fatalf("reconnect handshake order wrong: hello=%d report=%d ev1=%d ev2=%d sync=%d; received=%s",
			helloIdx, reportIdx, ev1Idx, ev2Idx, syncIdx, c.summary())
	}

	// Unacknowledged events on a dropped connection stay queued and are resent
	// on the next reconnect.
	c.setOffline(true)
	waitCondition(t, waitTimeout, "center offline again", func() bool { return c.connCount() == 0 })
	ip3 := "203.0.113.23"
	h.sendLine(t, ip3)
	waitCondition(t, waitTimeout, "offline event queued again", func() bool { return h.queueDepth(t) == 1 && h.enforcerHas(t, ip3) })
	c.setOffline(false)
	sync3 := c.waitFor(t, waitTimeout, "second reconnected sync_done", func(m receivedMsg) bool {
		return m.Env.Type == protocol.TypeSyncDone && m.ConnID > conn2
	})
	_, ev3 := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == ip3 && ev.ID != ev1.ID && ev.ID != ev2.ID
	})
	if ev3.IP != ip3 || sync3.ConnID <= conn2 {
		t.Fatalf("second reconnect event = %+v, conn=%d", ev3, sync3.ConnID)
	}
	waitCondition(t, waitTimeout, "second offline queue drained", func() bool { return h.queueDepth(t) == 0 })
}

func TestWhitelistRejectRuleAndCenterBan(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalWhitelist = []string{"192.0.2.0/24"}
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{sshRule(protocol.ScopeLocal)}, nil, nil))
	_ = connID

	ip := "192.0.2.5"
	h.sendLine(t, ip)
	_, ev := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindBanRejectedWhitelist && ev.IP == ip
	})
	if ev.Reason != "whitelist:"+engine.WhitelistReasonLocal || ev.DecisionID == "" ||
		ev.Scope != protocol.ScopeLocal || ev.RuleID != "rule-ssh" || ev.Action != protocol.ActionBan {
		t.Fatalf("whitelist rejection event = %+v", ev)
	}
	report := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.IP == ip && r.State == protocol.StateRejectedWhitelist
	})
	if report.DecisionID != ev.DecisionID || report.Action != protocol.ActionBan || report.Reason != ev.Reason {
		t.Fatalf("whitelist rejection decision report = %+v", report)
	}
	waitCondition(t, waitTimeout, "rejection event acked", func() bool { return h.queueDepth(t) == 0 })
	if list, err := h.enforcer.List(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("enforcer after whitelist rule rejection = %v, err=%v", list, err)
	}
	if list, err := h.store.ListDecisions(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("decisions after whitelist rejection = %+v, err=%v", list, err)
	}

	// Center-issued bans are also rejected when protected by the whitelist.
	banEnv := c.sendToConn(t, connID, protocol.TypeBan, protocol.Ban{
		DecisionID:      "wl-center-ban",
		IP:              "192.0.2.6",
		Scope:           protocol.ScopeGlobal,
		Reason:          "manual",
		DurationSeconds: 60,
		ExpiresAt:       testBaseMS + 60_000,
	})
	c.waitAck(t, banEnv.ID, true, waitTimeout)
	_, banEv := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindBanRejectedWhitelist && ev.DecisionID == "wl-center-ban"
	})
	if banEv.IP != "192.0.2.6" || banEv.Reason != "whitelist:"+engine.WhitelistReasonLocal {
		t.Fatalf("center ban rejection event = %+v", banEv)
	}
	banReport := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == "wl-center-ban" && r.State == protocol.StateRejectedWhitelist
	})
	if banReport.IP != "192.0.2.6" || banReport.Action != protocol.ActionBan {
		t.Fatalf("center ban rejection report = %+v", banReport)
	}
	waitCondition(t, waitTimeout, "center ban rejection acked", func() bool { return h.queueDepth(t) == 0 })
	if list, err := h.enforcer.List(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("enforcer after whitelisted center ban = %v, err=%v", list, err)
	}

	// Unban is never blocked by the whitelist and unknown IDs are idempotent.
	unbanEnv := c.sendToConn(t, connID, protocol.TypeUnban, protocol.Unban{
		DecisionID: "wl-center-ban",
		IP:         "192.0.2.6",
		Reason:     "cleanup",
	})
	c.waitAck(t, unbanEnv.ID, true, waitTimeout)
}

func TestNetinfoWhitelistRejection(t *testing.T) {
	netInfo := engine.StaticNetInfo{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
		Gateways: []netip.Addr{netip.MustParseAddr("198.51.100.1")},
		DNS:      []netip.Addr{netip.MustParseAddr("203.0.113.53")},
	}
	cases := []struct {
		name       string
		ip         string
		globalWL   []string
		wantReason string
	}{
		{"interface_ip", "198.51.100.10", nil, "whitelist:" + engine.WhitelistReasonInterfaceIP},
		{"default_gateway", "198.51.100.1", nil, "whitelist:" + engine.WhitelistReasonDefaultGateway},
		{"dns_server", "203.0.113.53", nil, "whitelist:" + engine.WhitelistReasonDNSServer},
		{"loopback", "127.0.0.42", nil, "whitelist:" + engine.WhitelistReasonLoopback},
		{"global_whitelist", "198.18.0.9", []string{"198.18.0.0/24"}, "whitelist:" + engine.WhitelistReasonGlobal},
		{"local_whitelist", "192.0.2.9", nil, "whitelist:" + engine.WhitelistReasonLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCenter(t)
			h := newTestHarness(t, c, func(cfg *Config) {
				cfg.NetInfo = netInfo
				cfg.LocalWhitelist = []string{"192.0.2.0/24"}
			})
			connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{sshRule(protocol.ScopeLocal)}, tc.globalWL, nil))

			h.sendLine(t, tc.ip)
			_, ev := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
				return ev.Kind == protocol.KindBanRejectedWhitelist && ev.IP == tc.ip
			})
			if ev.Reason != tc.wantReason || ev.DecisionID == "" {
				t.Fatalf("rejection event = %+v, want reason %q", ev, tc.wantReason)
			}
			report := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
				return r.IP == tc.ip && r.State == protocol.StateRejectedWhitelist
			})
			if report.DecisionID != ev.DecisionID || report.Reason != tc.wantReason {
				t.Fatalf("rejection report = %+v", report)
			}
			waitCondition(t, waitTimeout, "rejection event acked", func() bool { return h.queueDepth(t) == 0 })
			if h.enforcerHas(t, tc.ip) {
				t.Fatalf("whitelisted IP %s was written to the enforcer", tc.ip)
			}
			if list, err := h.store.ListDecisions(context.Background()); err != nil || len(list) != 0 {
				t.Fatalf("whitelisted IP produced decisions: %+v, err=%v", list, err)
			}
		})
	}
}

func TestSnapshotReconcileRemovedCenterDecision(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	conn1, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))

	keepIP := "203.0.113.60"
	dropIP := "203.0.113.61"
	for _, b := range []protocol.Ban{
		{DecisionID: "c-keep", IP: keepIP, Scope: protocol.ScopeGlobal, Reason: "keep", DurationSeconds: 60, ExpiresAt: testBaseMS + 60_000},
		{DecisionID: "c-drop", IP: dropIP, Scope: protocol.ScopeGlobal, Reason: "drop", DurationSeconds: 60, ExpiresAt: testBaseMS + 60_000},
	} {
		env := c.sendToConn(t, conn1, protocol.TypeBan, b)
		c.waitAck(t, env.ID, true, waitTimeout)
		waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
			return r.DecisionID == b.DecisionID && r.State == protocol.StateApplied
		})
	}
	waitCondition(t, waitTimeout, "center bans applied", func() bool {
		return h.enforcerHas(t, keepIP) && h.enforcerHas(t, dropIP)
	})

	c.setOffline(true)
	waitCondition(t, waitTimeout, "offline", func() bool { return c.connCount() == 0 })
	c.setOffline(false)
	syncMsg := c.waitFor(t, waitTimeout, "reconnected sync_done", func(m receivedMsg) bool {
		return m.Env.Type == protocol.TypeSyncDone && m.ConnID != conn1
	})
	conn2 := syncMsg.ConnID

	snapshotEnv := c.sendToConn(t, conn2, protocol.TypePolicySnapshot, testSnapshot(2, nil, nil, []string{"c-keep"}))
	c.waitAck(t, snapshotEnv.ID, true, waitTimeout)

	_, removed := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindBanRemoved && ev.DecisionID == "c-drop"
	})
	if removed.IP != dropIP || removed.Reason != "reconcile_removed" || removed.Scope != protocol.ScopeGlobal ||
		removed.Action != protocol.ActionUnban {
		t.Fatalf("reconcile ban_removed event = %+v", removed)
	}
	report := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == "c-drop" && r.State == protocol.StateRemoved
	})
	if report.IP != dropIP || report.Action != protocol.ActionUnban || report.Reason != "reconciled" {
		t.Fatalf("reconcile decision report = %+v", report)
	}
	waitCondition(t, waitTimeout, "reconcile event acked", func() bool { return h.queueDepth(t) == 0 })
	if h.enforcerHas(t, dropIP) {
		t.Fatal("reconciled decision was not unbanned")
	}
	if !h.enforcerHas(t, keepIP) {
		t.Fatal("active center decision was unexpectedly unbanned")
	}
	if _, err := h.store.GetDecision(context.Background(), "c-drop"); !errors.Is(err, state.ErrDecisionNotFound) {
		t.Fatalf("removed center decision still stored: err=%v", err)
	}
	if d, err := h.store.GetDecision(context.Background(), "c-keep"); err != nil || d.Source != protocol.SourceCenter || d.Status != protocol.StatusActive {
		t.Fatalf("kept center decision = %+v, err=%v", d, err)
	}
	if n := c.countReceived(func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeEvent {
			return false
		}
		var ev protocol.Event
		return m.Env.DecodePayload(&ev) == nil && ev.Kind == protocol.KindBanRemoved && ev.DecisionID == "c-keep"
	}); n != 0 {
		t.Fatalf("kept decision produced %d ban_removed events", n)
	}
}

func TestSnapshotReconcileRemovedGlobalRuleDecision(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	rule := sshRule(protocol.ScopeGlobal)
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{rule}, nil, nil))

	ip := "203.0.113.70"
	h.sendLine(t, ip)
	_, ruleEvent := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == ip && ev.Scope == protocol.ScopeGlobal
	})
	waitCondition(t, waitTimeout, "global rule ban applied", func() bool { return h.enforcerHas(t, ip) })
	waitCondition(t, waitTimeout, "global rule event acked", func() bool { return h.queueDepth(t) == 0 })
	d, err := h.store.GetDecision(context.Background(), ruleEvent.DecisionID)
	if err != nil || d.Source != protocol.SourceAgentRule || d.Scope != protocol.ScopeGlobal {
		t.Fatalf("global rule decision = %+v, err=%v", d, err)
	}

	// The center snapshot does not list the local global-scope decision ID, so
	// reconciliation removes it and unbans the IP.
	snapshotEnv := c.sendToConn(t, connID, protocol.TypePolicySnapshot, testSnapshot(2, []protocol.Rule{rule}, nil, nil))
	c.waitAck(t, snapshotEnv.ID, true, waitTimeout)
	_, removed := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindBanRemoved && ev.DecisionID == ruleEvent.DecisionID && ev.IP == ip
	})
	if removed.DecisionID != ruleEvent.DecisionID || removed.Reason != "reconcile_removed" || removed.Scope != protocol.ScopeGlobal {
		t.Fatalf("global rule reconcile event = %+v", removed)
	}
	waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == ruleEvent.DecisionID && r.State == protocol.StateRemoved && r.Reason == "reconciled"
	})
	waitCondition(t, waitTimeout, "global rule reconciled event acked", func() bool { return h.queueDepth(t) == 0 })
	if h.enforcerHas(t, ip) {
		t.Fatal("global rule decision was not unbanned during reconciliation")
	}
	if _, err := h.store.GetDecision(context.Background(), ruleEvent.DecisionID); !errors.Is(err, state.ErrDecisionNotFound) {
		t.Fatalf("global rule decision still stored: err=%v", err)
	}
}

func TestAckRetryAndPermanentDrop(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.EventRetryMin = 60 * time.Millisecond
		cfg.EventRetryMax = 120 * time.Millisecond
	})

	var mu sync.Mutex
	attempts := make(map[string]int)
	c.setEventAck(func(env protocol.Envelope) (bool, string) {
		var ev protocol.Event
		if err := env.DecodePayload(&ev); err != nil {
			return false, protocol.ErrCodeValidationError
		}
		if ev.Kind != protocol.KindRuleMatch {
			return true, ""
		}
		mu.Lock()
		attempts[ev.IP]++
		n := attempts[ev.IP]
		mu.Unlock()
		switch ev.IP {
		case "203.0.113.101":
			switch n {
			case 1:
				return false, protocol.ErrCodeInternal
			case 2:
				return false, protocol.ErrCodeSQLiteBusy
			default:
				return true, ""
			}
		case "203.0.113.103":
			return false, protocol.ErrCodeValidationError
		default:
			return true, ""
		}
	})
	attemptsFor := func(ip string) int {
		mu.Lock()
		defer mu.Unlock()
		return attempts[ip]
	}

	connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{sshRule(protocol.ScopeLocal)}, nil, nil))

	retryIP := "203.0.113.101"
	h.sendLine(t, retryIP)
	waitCondition(t, waitTimeout, "first retryable ack error", func() bool { return attemptsFor(retryIP) == 1 })
	time.Sleep(15 * time.Millisecond)
	if depth := h.queueDepth(t); depth != 1 {
		t.Fatalf("queue depth after retryable error = %d, want 1", depth)
	}
	peeked, ok, err := h.store.PeekEvent(context.Background())
	if err != nil || !ok {
		t.Fatalf("PeekEvent after retryable error: ok=%v err=%v", ok, err)
	}
	waitCondition(t, waitTimeout, "retry eventually acked", func() bool {
		return attemptsFor(retryIP) == 3 && h.queueDepth(t) == 0
	})
	var retryIDs []string
	for _, m := range c.snapshotReceived() {
		if m.Env.Type != protocol.TypeEvent {
			continue
		}
		var ev protocol.Event
		if m.Env.DecodePayload(&ev) == nil && ev.IP == retryIP {
			retryIDs = append(retryIDs, m.Env.ID)
		}
	}
	if len(retryIDs) != 3 {
		t.Fatalf("retryable event sent %d times, want 3: %v", len(retryIDs), retryIDs)
	}
	for _, id := range retryIDs {
		if id != retryIDs[0] || id != peeked.ID {
			t.Fatalf("retry changed envelope id: %v (peeked %s)", retryIDs, peeked.ID)
		}
	}

	permIP := "203.0.113.103"
	nextIP := "203.0.113.104"
	h.sendLine(t, permIP)
	h.sendLine(t, nextIP)
	waitCondition(t, waitTimeout, "permanent error dropped and next event delivered", func() bool {
		return attemptsFor(permIP) == 1 && attemptsFor(nextIP) == 1 && h.queueDepth(t) == 0
	})
	if _, ok, err := h.store.PeekEvent(context.Background()); err != nil || ok {
		t.Fatalf("queue not empty after permanent error: ok=%v err=%v", ok, err)
	}
	if dropped := h.rt.DroppedEvents(); dropped != 1 {
		t.Fatalf("DroppedEvents = %d, want 1", dropped)
	}
	if !h.enforcerHas(t, permIP) {
		t.Fatal("permanent event drop unexpectedly removed the local ban")
	}
	if _, err := h.store.GetDecision(context.Background(), peeked.DecisionID); err != nil {
		t.Fatalf("local decision missing after retry: %v", err)
	}
	var permIdx, nextIdx = -1, -1
	for i, m := range c.snapshotReceived() {
		if m.Env.Type != protocol.TypeEvent {
			continue
		}
		var ev protocol.Event
		if m.Env.DecodePayload(&ev) != nil {
			continue
		}
		if ev.IP == permIP && permIdx < 0 {
			permIdx = i
		}
		if ev.IP == nextIP && nextIdx < 0 {
			nextIdx = i
		}
	}
	if permIdx < 0 || nextIdx < 0 || nextIdx < permIdx {
		t.Fatalf("event order after permanent drop: permanent=%d next=%d", permIdx, nextIdx)
	}
}

func TestDryrunRecentLinesNoStateChange(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sshd.log")
	var b strings.Builder
	ips := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5"}
	for _, ip := range ips {
		b.WriteString(sshFailedLine(ip))
		b.WriteString("\n")
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write log file: %v", err)
	}

	c := newTestCenter(t)
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{
			Descriptor: protocol.LogSource{
				Type:   protocol.LogSourceTypeFile,
				Path:   logPath,
				Format: source.FormatRaw,
			},
		}}
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))

	draft := sshRule(protocol.ScopeLocal)
	draft.ID = "draft-rule"
	draft.Name = "Draft SSH rule"
	draft.Enabled = false
	req := protocol.DryrunRequest{
		RequestID: "req-1",
		DraftID:   "draft-1",
		Rule:      draft,
		MaxLines:  3,
	}
	reqEnv := c.sendToConn(t, connID, protocol.TypeDryrun, req)
	c.waitAck(t, reqEnv.ID, true, waitTimeout)

	resultMsg := c.waitType(t, protocol.TypeDryrunResult, waitTimeout)
	var result protocol.DryrunResult
	if err := resultMsg.Env.DecodePayload(&result); err != nil {
		t.Fatalf("decode dryrun_result: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("invalid dryrun_result: %v", err)
	}
	if result.RequestID != "req-1" || result.DraftID != "draft-1" || result.ErrorCode != "" {
		t.Fatalf("dryrun_result identity = %+v", result)
	}
	if result.ScannedLines != 3 || result.MatchCount != 3 {
		t.Fatalf("dryrun scanned=%d matches=%d, want 3/3", result.ScannedLines, result.MatchCount)
	}
	wantIPs := []string{"203.0.113.3", "203.0.113.4", "203.0.113.5"}
	if fmt.Sprint(result.SampleIPs) != fmt.Sprint(wantIPs) {
		t.Fatalf("dryrun sample_ips = %v, want %v", result.SampleIPs, wantIPs)
	}
	if len(result.Samples) != 3 {
		t.Fatalf("dryrun samples = %d, want 3", len(result.Samples))
	}
	for i, sample := range result.Samples {
		if sample.TS != testBaseMS || sample.Fields[parser.FieldSrcIP] != wantIPs[i] {
			t.Fatalf("sample %d = %+v", i, sample)
		}
	}

	if list, err := h.store.ListDecisions(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("dryrun changed decisions: %+v, err=%v", list, err)
	}
	if list, err := h.enforcer.List(context.Background()); err != nil || len(list) != 0 {
		t.Fatalf("dryrun changed enforcer: %v, err=%v", list, err)
	}
	if depth := h.queueDepth(t); depth != 0 {
		t.Fatalf("dryrun queue depth = %d, want 0", depth)
	}
	if rules := h.rt.Engine().Rules(); len(rules) != 0 {
		t.Fatalf("dryrun installed rules: %+v", rules)
	}
	if paused := h.rt.Engine().PausedRules(); len(paused) != 0 {
		t.Fatalf("dryrun paused rules: %v", paused)
	}
	if n := c.countReceived(func(m receivedMsg) bool { return m.Env.Type == protocol.TypeEvent }); n != 0 {
		t.Fatalf("dryrun generated %d events", n)
	}

	// Invalid dryrun requests are rejected with VALIDATION_ERROR.
	badEnv := c.sendToConn(t, connID, protocol.TypeDryrun, protocol.DryrunRequest{
		RequestID: "req-bad",
		DraftID:   "draft-bad",
		Rule:      draft,
		MaxLines:  protocol.MaxDryrunLines + 1,
	})
	badAck := c.waitAck(t, badEnv.ID, false, waitTimeout)
	if badAck.ErrorCode != protocol.ErrCodeValidationError {
		t.Fatalf("invalid dryrun ack = %+v", badAck)
	}
}

func TestRuntimeCenterBanRefreshAndUnban(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))

	ip := "203.0.113.50"
	ban := protocol.Ban{
		DecisionID:      "c-1",
		IP:              ip,
		Scope:           protocol.ScopeGlobal,
		Reason:          "manual",
		DurationSeconds: 60,
		ExpiresAt:       testBaseMS + 60_000,
	}
	env := c.sendToConn(t, connID, protocol.TypeBan, ban)
	c.waitAck(t, env.ID, true, waitTimeout)
	report := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == "c-1" && r.State == protocol.StateApplied
	})
	if report.IP != ip || report.Action != protocol.ActionBan || report.Reason != "manual" {
		t.Fatalf("center ban report = %+v", report)
	}
	if !h.enforcerHas(t, ip) {
		t.Fatal("center ban not applied to enforcer")
	}
	d, err := h.store.GetDecision(context.Background(), "c-1")
	if err != nil || d.Source != protocol.SourceCenter || d.Scope != protocol.ScopeGlobal || d.Status != protocol.StatusActive ||
		d.ExpiresAt != ban.ExpiresAt || d.DurationSeconds != 60 || d.CreatedBy != "center" {
		t.Fatalf("stored center decision = %+v, err=%v", d, err)
	}

	// Repeating the same decision id refreshes its expiry instead of duplicating.
	ban.ExpiresAt = testBaseMS + 120_000
	ban.DurationSeconds = 120
	ban.Reason = "manual refreshed"
	env = c.sendToConn(t, connID, protocol.TypeBan, ban)
	c.waitAck(t, env.ID, true, waitTimeout)
	waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == "c-1" && r.State == protocol.StateApplied && r.Reason == "manual refreshed"
	})
	d, err = h.store.GetDecision(context.Background(), "c-1")
	if err != nil || d.ExpiresAt != ban.ExpiresAt || d.DurationSeconds != 120 || d.Reason != "manual refreshed" {
		t.Fatalf("refreshed center decision = %+v, err=%v", d, err)
	}
	decisions, err := h.store.ListDecisions(context.Background())
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decision rows after refresh = %d, err=%v, want 1", len(decisions), err)
	}

	unban := protocol.Unban{DecisionID: "c-1", IP: ip, Reason: "admin unban"}
	env = c.sendToConn(t, connID, protocol.TypeUnban, unban)
	c.waitAck(t, env.ID, true, waitTimeout)
	_, removed := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindBanRemoved && ev.DecisionID == "c-1"
	})
	if removed.IP != ip || removed.Action != protocol.ActionUnban || removed.Reason != "admin unban" || removed.Scope != protocol.ScopeGlobal {
		t.Fatalf("unban ban_removed event = %+v", removed)
	}
	removedReport := waitDecisionReport(t, c, waitTimeout, func(r protocol.DecisionReport) bool {
		return r.DecisionID == "c-1" && r.State == protocol.StateRemoved
	})
	if removedReport.Action != protocol.ActionUnban || removedReport.Reason != "admin unban" {
		t.Fatalf("unban decision report = %+v", removedReport)
	}
	waitCondition(t, waitTimeout, "unban event acked", func() bool { return h.queueDepth(t) == 0 })
	if h.enforcerHas(t, ip) {
		t.Fatal("unbanned IP still present in enforcer")
	}
	if _, err := h.store.GetDecision(context.Background(), "c-1"); !errors.Is(err, state.ErrDecisionNotFound) {
		t.Fatalf("unbanned decision still stored: err=%v", err)
	}
	eventsBefore := c.countReceived(func(m receivedMsg) bool { return m.Env.Type == protocol.TypeEvent })
	reportsBefore := c.countReceived(func(m receivedMsg) bool { return m.Env.Type == protocol.TypeDecision })
	env = c.sendToConn(t, connID, protocol.TypeUnban, unban)
	c.waitAck(t, env.ID, true, waitTimeout)
	time.Sleep(40 * time.Millisecond)
	if got := c.countReceived(func(m receivedMsg) bool { return m.Env.Type == protocol.TypeEvent }); got != eventsBefore {
		t.Fatalf("repeat unban produced events: %d -> %d", eventsBefore, got)
	}
	if got := c.countReceived(func(m receivedMsg) bool { return m.Env.Type == protocol.TypeDecision }); got != reportsBefore {
		t.Fatalf("repeat unban produced decision reports: %d -> %d", reportsBefore, got)
	}
}

func TestRuntimeCircuitBreakerPauseAndClear(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.ReportInterval = 30 * time.Millisecond
	})
	rule := sshRule(protocol.ScopeLocal)
	rule.MaxBansPerMinute = 1
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{rule}, nil, nil))

	h.sendLine(t, "203.0.113.81")
	waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == "203.0.113.81"
	})
	waitCondition(t, waitTimeout, "first ban acked", func() bool { return h.queueDepth(t) == 0 })

	h.sendLine(t, "203.0.113.82")
	waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindCircuitBreaker && ev.RuleID == rule.ID && ev.Action == protocol.ActionPause
	})
	waitCondition(t, waitTimeout, "breaker events acked", func() bool { return h.queueDepth(t) == 0 })
	paused, err := h.store.PausedRuleIDs(context.Background())
	if err != nil || len(paused) != 1 || paused[0] != rule.ID {
		t.Fatalf("persisted paused rules = %v, err=%v", paused, err)
	}
	waitCondition(t, waitTimeout, "report_state exposes paused rule", func() bool {
		for _, m := range c.snapshotReceived() {
			if m.Env.Type != protocol.TypeReportState {
				continue
			}
			var rs protocol.ReportState
			if m.Env.DecodePayload(&rs) == nil {
				for _, id := range rs.PausedRules {
					if id == rule.ID {
						return true
					}
				}
			}
		}
		return false
	})

	h.sendLine(t, "203.0.113.83")
	time.Sleep(40 * time.Millisecond)
	if h.enforcerHas(t, "203.0.113.83") {
		t.Fatal("paused rule still banned an IP")
	}

	rule2 := rule
	rule2.Version = 2
	snap := c.sendToConn(t, connID, protocol.TypePolicySnapshot, testSnapshot(2, []protocol.Rule{rule2}, nil, nil))
	c.waitAck(t, snap.ID, true, waitTimeout)
	if paused, err := h.store.PausedRuleIDs(context.Background()); err != nil || len(paused) != 0 {
		t.Fatalf("paused rules after new rule version = %v, err=%v", paused, err)
	}
	h.sendLine(t, "203.0.113.84")
	waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == "203.0.113.84"
	})
	waitCondition(t, waitTimeout, "new rule version bans again", func() bool { return h.enforcerHas(t, "203.0.113.84") })
}

func TestDryrunTailByteLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tail.log")
	var b strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, "line-%02d-abcdefghijklmnopqrstuvwxyz\n", i)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	lines, err := readRecentLogLines([]string{path}, 100, 120)
	if err != nil {
		t.Fatalf("readRecentLogLines: %v", err)
	}
	if len(lines) == 0 || len(lines) >= 20 {
		t.Fatalf("byte-limited tail returned %d lines, want a short tail", len(lines))
	}
	total := int64(0)
	for _, line := range lines {
		total += int64(len(line)) + 1
	}
	if total > 120 {
		t.Fatalf("tail bytes = %d, want <= 120", total)
	}
	if last := lines[len(lines)-1]; last != "line-19-abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("last tail line = %q", last)
	}
	for _, line := range lines {
		if strings.Contains(line, "line-") && !strings.HasPrefix(line, "line-") {
			t.Fatalf("tail included a partial line: %q", line)
		}
	}
}

func testEnforcerHasIP(t *testing.T, enf enforcer.Enforcer, ip string) bool {
	t.Helper()
	list, err := enf.List(context.Background())
	if err != nil {
		t.Fatalf("enforcer.List: %v", err)
	}
	for _, got := range list {
		if got == ip {
			return true
		}
	}
	return false
}

func TestReconcileSyncBoundaryIgnoresNewPostSyncLocalDecision(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	rule := sshRule(protocol.ScopeLocal)
	conn1, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{rule}, nil, nil))

	// An old local rule ban D is reported and acknowledged before disconnect.
	oldIP := "203.0.113.200"
	h.sendLine(t, oldIP)
	_, oldEv := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == oldIP
	})
	waitCondition(t, waitTimeout, "old local rule event acked", func() bool { return h.queueDepth(t) == 0 })
	if _, err := h.store.GetDecision(context.Background(), oldEv.DecisionID); err != nil {
		t.Fatalf("old local decision: %v", err)
	}

	// Disconnect and reconnect. The test center withholds the policy snapshot
	// until we explicitly send it.
	c.setOffline(true)
	waitCondition(t, waitTimeout, "agent offline", func() bool { return c.connCount() == 0 })
	c.setOffline(false)
	syncMsg := c.waitFor(t, waitTimeout, "reconnected sync_done", func(m receivedMsg) bool {
		return m.Env.Type == protocol.TypeSyncDone && m.ConnID != conn1
	})

	// While the reconnect snapshot is still in flight, a new local rule ban E
	// is created and its rule_match event enters the queue.
	newIP := "203.0.113.201"
	h.sendLine(t, newIP)
	_, newEv := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindRuleMatch && ev.IP == newIP
	})
	if newEv.DecisionID == oldEv.DecisionID {
		t.Fatalf("new decision reused old id %s", oldEv.DecisionID)
	}
	waitCondition(t, waitTimeout, "new local decision persisted", func() bool {
		d, err := h.store.GetDecision(context.Background(), newEv.DecisionID)
		return err == nil && d.Status == protocol.StatusActive
	})

	// The snapshot lists neither decision: D was removed on the center before
	// reconnect, while E was created after sync_done and has not been reported
	// yet. Only D is inside the sync boundary and must be reconciled away.
	snapEnv := c.sendToConn(t, syncMsg.ConnID, protocol.TypePolicySnapshot,
		testSnapshot(2, []protocol.Rule{rule}, nil, nil))
	c.waitAck(t, snapEnv.ID, true, waitTimeout)

	waitCondition(t, waitTimeout, "sync-boundary decision D reconciled", func() bool {
		_, err := h.store.GetDecision(context.Background(), oldEv.DecisionID)
		return errors.Is(err, state.ErrDecisionNotFound) && !h.enforcerHas(t, oldIP)
	})
	if !h.enforcerHas(t, newIP) {
		t.Fatalf("post-sync local decision E was unexpectedly unbanned")
	}
	dNew, err := h.store.GetDecision(context.Background(), newEv.DecisionID)
	if err != nil || dNew.Status != protocol.StatusActive || dNew.Source != protocol.SourceAgentRule {
		t.Fatalf("post-sync local decision E = %+v, err=%v; want active agent_rule", dNew, err)
	}
	_, removedEv := waitEvent(t, c, waitTimeout, func(ev protocol.Event) bool {
		return ev.Kind == protocol.KindBanRemoved && ev.DecisionID == oldEv.DecisionID
	})
	if removedEv.IP != oldIP || removedEv.Reason != "reconcile_removed" || removedEv.Scope != protocol.ScopeLocal {
		t.Fatalf("reconciled D ban_removed event = %+v", removedEv)
	}
}

func localAgentRuleDecision(t *testing.T, h *testHarness, ip string) protocol.Decision {
	t.Helper()
	var found protocol.Decision
	waitCondition(t, waitTimeout, "active local rule decision for "+ip, func() bool {
		active, err := h.store.ActiveDecisions(context.Background(), h.clock.Now().UnixMilli())
		if err != nil {
			return false
		}
		for _, d := range active {
			if d.IP == ip && d.Scope == protocol.ScopeLocal && d.Source == protocol.SourceAgentRule {
				found = d
				return true
			}
		}
		return false
	})
	return found
}

func reconnectWithSnapshot(t *testing.T, c *testCenter, previousConn int, snap protocol.PolicySnapshot) int {
	t.Helper()
	msg := c.waitFor(t, waitTimeout, "reconnected sync_done", func(m receivedMsg) bool {
		return m.Env.Type == protocol.TypeSyncDone && m.ConnID != previousConn
	})
	env := c.sendToConn(t, msg.ConnID, protocol.TypePolicySnapshot, snap)
	c.waitAck(t, env.ID, true, waitTimeout)
	return msg.ConnID
}

func TestReconcileKeepsLocalDecisionAfterRetentionCleanup(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	rule := sshRule(protocol.ScopeLocal)
	rule.BanSeconds = 7 * 24 * 3600
	conn1, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{rule}, nil, nil))

	c.setOffline(true)
	waitCondition(t, waitTimeout, "agent offline", func() bool { return c.connCount() == 0 })

	ip := "203.0.113.210"
	h.sendLine(t, ip)
	waitCondition(t, waitTimeout, "offline local ban applied", func() bool {
		return h.enforcerHas(t, ip) && h.queueDepth(t) == 1
	})
	decision := localAgentRuleDecision(t, h, ip)

	// The center stays offline past the 24-hour retention window; a later
	// enqueue triggers retention cleanup and deletes the never-delivered
	// rule_match event while the 7-day local ban is still active.
	h.clock.Advance(24*time.Hour + time.Minute)
	now := h.clock.Now().UnixMilli()
	filler := protocol.Event{
		ID:       "ev-retention-filler",
		ServerID: testServerID,
		TS:       now,
		Kind:     protocol.KindBanApplied,
		IP:       "203.0.113.211",
		Scope:    protocol.ScopeLocal,
		Action:   protocol.ActionBan,
		Reason:   "retention filler",
	}
	res, err := h.store.EnqueueEvent(context.Background(), filler, now)
	if err != nil {
		t.Fatalf("EnqueueEvent filler: %v", err)
	}
	if res.DroppedExpired != 1 || res.Dropped() != 1 {
		t.Fatalf("EnqueueEvent filler result = %+v, want 1 expired event dropped", res)
	}
	if _, err := h.store.AckEvent(context.Background(), filler.ID); err != nil {
		t.Fatalf("AckEvent filler: %v", err)
	}
	if depth := h.queueDepth(t); depth != 0 {
		t.Fatalf("queue depth after retention cleanup = %d, want 0", depth)
	}
	if reported, err := h.store.ReportedDecisionIDs(context.Background()); err != nil || len(reported) != 0 {
		t.Fatalf("reported decisions before reconnect = %v, err=%v; want empty", reported, err)
	}

	c.setOffline(false)
	reconnectWithSnapshot(t, c, conn1, testSnapshot(2, []protocol.Rule{rule}, nil, nil))

	if !h.enforcerHas(t, ip) {
		t.Fatalf("unreported local rule ban %s was unbanned by reconciliation", ip)
	}
	stored, err := h.store.GetDecision(context.Background(), decision.ID)
	if err != nil || stored.Status != protocol.StatusActive || stored.Source != protocol.SourceAgentRule {
		t.Fatalf("unreported local decision after reconnect = %+v, err=%v; want active agent_rule", stored, err)
	}
	if n := c.countReceived(func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeEvent {
			return false
		}
		var ev protocol.Event
		return m.Env.DecodePayload(&ev) == nil &&
			ev.Kind == protocol.KindBanRemoved && ev.DecisionID == decision.ID
	}); n != 0 {
		t.Fatalf("reconcile emitted %d ban_removed events for never-reported decision", n)
	}
}

func TestReconcileKeepsLocalDecisionAfterQueueCapacityEviction(t *testing.T) {
	c := newTestCenter(t)
	h := newTestHarness(t, c)
	rule := sshRule(protocol.ScopeLocal)
	rule.BanSeconds = 7 * 24 * 3600
	conn1, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{rule}, nil, nil))

	c.setOffline(true)
	waitCondition(t, waitTimeout, "agent offline", func() bool { return c.connCount() == 0 })

	ip := "203.0.113.220"
	h.sendLine(t, ip)
	waitCondition(t, waitTimeout, "offline local ban applied", func() bool {
		return h.enforcerHas(t, ip) && h.queueDepth(t) == 1
	})
	decision := localAgentRuleDecision(t, h, ip)

	// Fill the queue to capacity with newer filler events so the oldest entry,
	// the never-delivered rule_match event, is evicted by the 10000-event cap.
	ctx := context.Background()
	evicted := 0
	for i := 0; i < state.MaxQueueEvents; i++ {
		filler := protocol.Event{
			ID:       fmt.Sprintf("ev-capacity-filler-%05d", i),
			ServerID: testServerID,
			TS:       testBaseMS + 1,
			Kind:     protocol.KindBanApplied,
			IP:       "203.0.113.221",
			Scope:    protocol.ScopeLocal,
			Action:   protocol.ActionBan,
			Reason:   "capacity filler",
		}
		res, err := h.store.EnqueueEvent(ctx, filler, testBaseMS+1)
		if err != nil {
			t.Fatalf("EnqueueEvent filler %d: %v", i, err)
		}
		evicted += res.DroppedOldest
	}
	if evicted != 1 {
		t.Fatalf("capacity eviction dropped %d oldest events, want 1", evicted)
	}

	// Clear the filler events past their 24h retention so reconnect only
	// exercises snapshot reconciliation for the still-active 7-day local ban.
	h.clock.Advance(24*time.Hour + 2*time.Minute)
	removed, err := h.store.CleanupEvents(ctx, h.clock.Now().UnixMilli())
	if err != nil {
		t.Fatalf("CleanupEvents: %v", err)
	}
	if removed != int64(state.MaxQueueEvents) || h.queueDepth(t) != 0 {
		t.Fatalf("CleanupEvents removed %d, depth %d; want %d and 0", removed, h.queueDepth(t), state.MaxQueueEvents)
	}

	c.setOffline(false)
	reconnectWithSnapshot(t, c, conn1, testSnapshot(2, []protocol.Rule{rule}, nil, nil))

	if !h.enforcerHas(t, ip) {
		t.Fatalf("capacity-evicted local rule ban %s was unbanned by reconciliation", ip)
	}
	stored, err := h.store.GetDecision(ctx, decision.ID)
	if err != nil || stored.Status != protocol.StatusActive || stored.Source != protocol.SourceAgentRule {
		t.Fatalf("capacity-evicted local decision after reconnect = %+v, err=%v; want active agent_rule", stored, err)
	}
}

func TestReconcileKeepsLocalDecisionAfterPermanentDrop(t *testing.T) {
	c := newTestCenter(t)
	c.setEventAck(func(env protocol.Envelope) (bool, string) {
		var ev protocol.Event
		if env.DecodePayload(&ev) != nil {
			return false, protocol.ErrCodeValidationError
		}
		if ev.Kind == protocol.KindRuleMatch && ev.Action == protocol.ActionBan {
			return false, protocol.ErrCodeValidationError
		}
		return true, ""
	})
	h := newTestHarness(t, c)
	rule := sshRule(protocol.ScopeLocal)
	rule.BanSeconds = 7 * 24 * 3600
	conn1, _ := connectAndSnapshot(t, c, testSnapshot(1, []protocol.Rule{rule}, nil, nil))

	ip := "203.0.113.230"
	h.sendLine(t, ip)
	waitCondition(t, waitTimeout, "permanently rejected event dropped", func() bool {
		return h.rt.DroppedEvents() == 1 && h.queueDepth(t) == 0
	})
	decision := localAgentRuleDecision(t, h, ip)
	if reported, err := h.store.ReportedDecisionIDs(context.Background()); err != nil || len(reported) != 0 {
		t.Fatalf("reported decisions after permanent drop = %v, err=%v; want empty", reported, err)
	}

	c.setOffline(true)
	waitCondition(t, waitTimeout, "agent offline", func() bool { return c.connCount() == 0 })
	c.setOffline(false)
	reconnectWithSnapshot(t, c, conn1, testSnapshot(2, []protocol.Rule{rule}, nil, nil))

	if !h.enforcerHas(t, ip) {
		t.Fatalf("permanently dropped local rule ban %s was unbanned by reconciliation", ip)
	}
	stored, err := h.store.GetDecision(context.Background(), decision.ID)
	if err != nil || stored.Status != protocol.StatusActive || stored.Source != protocol.SourceAgentRule {
		t.Fatalf("permanently dropped local decision after reconnect = %+v, err=%v; want active agent_rule", stored, err)
	}
}

type observingBanEnforcer struct {
	*enforcer.Memory
	mu           sync.Mutex
	bans         int
	liveContexts int
	deadlines    int
}

func (e *observingBanEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, hasDeadline := ctx.Deadline()
	if err := e.Memory.Ban(ctx, ip, timeout); err != nil {
		return err
	}
	e.mu.Lock()
	e.bans++
	e.liveContexts++
	if hasDeadline {
		e.deadlines++
	}
	e.mu.Unlock()
	return nil
}

type ctxBlockingBanEnforcer struct {
	*enforcer.Memory
	entered chan struct{}
	once    sync.Once
}

func newCtxBlockingBanEnforcer() *ctxBlockingBanEnforcer {
	return &ctxBlockingBanEnforcer{
		Memory:  enforcer.NewMemory(),
		entered: make(chan struct{}),
	}
}

func (e *ctxBlockingBanEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error {
	e.once.Do(func() { close(e.entered) })
	<-ctx.Done()
	return ctx.Err()
}

// closingEmitSource emits a final line from inside its shutdown path, after
// its context is cancelled but before Start returns.
type closingEmitSource struct {
	line    string
	started chan struct{}
	emitted chan struct{}
	once    sync.Once
}

func (s *closingEmitSource) Start(ctx context.Context, emit func(string)) error {
	s.once.Do(func() { close(s.started) })
	<-ctx.Done()
	time.Sleep(20 * time.Millisecond)
	emit(s.line)
	if s.emitted != nil {
		close(s.emitted)
	}
	return nil
}

func TestRunShutdownDrainsLinesEmittedWhileSourcesClose(t *testing.T) {
	center := newTestCenter(t)
	const ip = "203.0.113.250"
	src := &closingEmitSource{
		line:    sshFailedLine(ip),
		started: make(chan struct{}),
		emitted: make(chan struct{}),
	}
	rt := newBareTestRuntime(t, center, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{
			Descriptor: protocol.LogSource{Type: protocol.LogSourceTypeFile, Path: "/var/log/fugare-closing.log", Format: "raw"},
			Source:     src,
		}}
	})
	rt.engine.SetRules([]protocol.Rule{sshRule(protocol.ScopeLocal)})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	select {
	case <-src.started:
	case <-time.After(waitTimeout):
		t.Fatal("source did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(waitTimeout):
		t.Fatal("Run did not return")
	}
	select {
	case <-src.emitted:
	default:
		t.Fatal("source did not emit final line")
	}

	list, err := rt.enforcer.List(context.Background())
	if err != nil {
		t.Fatalf("enforcer.List: %v", err)
	}
	found := false
	for _, got := range list {
		if got == ip {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("line emitted while sources closed was not drained/processed; bans=%v dropped=%d", list, rt.ingestDropped.Load())
	}
}

func TestProcessIngestQueueDrain(t *testing.T) {
	seedRule := func(t *testing.T, rt *Runtime) {
		t.Helper()
		rt.engine.SetRules([]protocol.Rule{sshRule(protocol.ScopeLocal)})
	}

	t.Run("fastHandlerDrainsAllLinesWithBoundedContext", func(t *testing.T) {
		center := newTestCenter(t)
		enf := &observingBanEnforcer{Memory: enforcer.NewMemory()}
		var logs strings.Builder
		rt := newBareTestRuntime(t, center, func(cfg *Config) {
			cfg.Enforcer = enf
			cfg.ShutdownDrainTimeout = 500 * time.Millisecond
			cfg.Logger = log.New(&logs, "", 0)
		})
		seedRule(t, rt)

		lines := []string{
			sshFailedLine("203.0.113.201"),
			sshFailedLine("203.0.113.202"),
			sshFailedLine("203.0.113.203"),
			sshFailedLine("203.0.113.204"),
			sshFailedLine("203.0.113.205"),
		}
		for _, line := range lines {
			rt.ingestQ <- line
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			rt.processIngestQueue(ctx)
		}()
		select {
		case <-done:
		case <-time.After(waitTimeout):
			t.Fatal("processIngestQueue did not return after draining fast handler")
		}

		enf.mu.Lock()
		bans, live, deadlines := enf.bans, enf.liveContexts, enf.deadlines
		enf.mu.Unlock()
		if bans != len(lines) || live != len(lines) || deadlines != len(lines) {
			t.Fatalf("bans=%d liveContexts=%d deadlines=%d, want all %d with a non-cancelled bounded drain context", bans, live, deadlines, len(lines))
		}
		if dropped := rt.ingestDropped.Load(); dropped != 0 {
			t.Fatalf("ingestDropped = %d, want 0 when all lines drained", dropped)
		}
		if got := logs.String(); strings.Contains(got, "timed out") {
			t.Fatalf("unexpected drain timeout log: %s", got)
		}
	})

	t.Run("slowHandlerStopsAtTimeoutAndRecordsDropped", func(t *testing.T) {
		center := newTestCenter(t)
		enf := newCtxBlockingBanEnforcer()
		var logs strings.Builder
		rt := newBareTestRuntime(t, center, func(cfg *Config) {
			cfg.Enforcer = enf
			cfg.ShutdownDrainTimeout = 50 * time.Millisecond
			cfg.Logger = log.New(&logs, "", 0)
		})
		seedRule(t, rt)

		for _, ip := range []string{
			"203.0.113.211",
			"203.0.113.212",
			"203.0.113.213",
			"203.0.113.214",
			"203.0.113.215",
		} {
			rt.ingestQ <- sshFailedLine(ip)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			rt.processIngestQueue(ctx)
		}()
		select {
		case <-enf.entered:
		case <-time.After(waitTimeout):
			t.Fatal("first ingest line was not processed")
		}

		start := time.Now()
		cancel()
		select {
		case <-done:
		case <-time.After(waitTimeout):
			t.Fatal("processIngestQueue blocked past ShutdownDrainTimeout")
		}
		elapsed := time.Since(start)
		if elapsed < 30*time.Millisecond {
			t.Fatalf("processIngestQueue returned after %s, want near 50ms drain timeout", elapsed)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("processIngestQueue returned after %s, want near 50ms drain timeout", elapsed)
		}

		if dropped := rt.ingestDropped.Load(); dropped != 3 {
			t.Fatalf("ingestDropped = %d, want 3 remaining lines", dropped)
		}
		out := logs.String()
		if !strings.Contains(out, "remaining=3") || !strings.Contains(out, "dropped=3") {
			t.Fatalf("drain timeout log = %q, want remaining=3 and dropped=3", out)
		}
	})
}
