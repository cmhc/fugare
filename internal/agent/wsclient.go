package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/fugare/fugare/internal/protocol"
)

var errNotConnected = errors.New("agent: center websocket is not connected")

// WebSocketURL converts a center base URL (http/https) or WebSocket URL into
// the agent WebSocket endpoint /api/agent/ws.
func WebSocketURL(centerURL string) (string, error) {
	raw := strings.TrimSpace(centerURL)
	if raw == "" {
		return "", errors.New("agent: center_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("agent: invalid center_url %q: %w", centerURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("agent: unsupported center_url scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("agent: center_url %q has no host", centerURL)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/api/agent/ws"
	}
	return u.String(), nil
}

// wsClient maintains the outbound authenticated WebSocket connection to the
// center with exponential reconnect backoff.
type wsClient struct {
	r    *Runtime
	mu   sync.Mutex
	sess *wsSession

	// onReadLoopExit is a test-only observation hook invoked after a session's
	// readLoop goroutine exits. It is nil in production.
	onReadLoopExit func()
}

func newWSClient(r *Runtime) *wsClient {
	return &wsClient{r: r}
}

func (c *wsClient) setSession(s *wsSession) {
	c.mu.Lock()
	c.sess = s
	c.mu.Unlock()
}

func (c *wsClient) clearSession(s *wsSession) {
	c.mu.Lock()
	if c.sess == s {
		c.sess = nil
	}
	c.mu.Unlock()
}

func (c *wsClient) currentSession() *wsSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess
}

func (c *wsClient) sendAgentUpdateResult(result protocol.AgentUpdateResult) error {
	if err := result.Validate(); err != nil {
		return err
	}
	s := c.currentSession()
	if s == nil || !s.ready.Load() {
		return errNotConnected
	}
	env, err := protocol.NewEnvelope(protocol.TypeAgentUpdateResult, c.r.newID(), c.r.cfg.ServerID, c.r.nowMS(), result)
	if err != nil {
		return err
	}
	return s.writeEnvelope(env)
}

func (c *wsClient) sendDecision(ctx context.Context, report protocol.DecisionReport) error {
	if err := report.Validate(); err != nil {
		return err
	}
	s := c.currentSession()
	if s == nil || !s.ready.Load() {
		return errNotConnected
	}
	env, err := protocol.NewEnvelope(protocol.TypeDecision, c.r.newID(), c.r.cfg.ServerID, c.r.nowMS(), report)
	if err != nil {
		return err
	}
	return s.writeEnvelope(env)
}

// Run connects to the center and reconnects with exponential backoff until ctx
// is cancelled. An empty CenterURL keeps the client idle (the runtime remains
// fully functional offline).
func (c *wsClient) Run(ctx context.Context) error {
	if strings.TrimSpace(c.r.cfg.CenterURL) == "" {
		<-ctx.Done()
		return nil
	}
	wsURL, err := WebSocketURL(c.r.cfg.CenterURL)
	if err != nil {
		return err
	}
	cfg := c.r.cfg
	backoff := cfg.ReconnectMin
	for {
		if ctx.Err() != nil {
			return nil
		}
		conn, err := c.dial(ctx, wsURL)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			c.r.logf("connect center: %v", err)
			if !waitCtx(ctx, backoff) {
				return nil
			}
			backoff = nextBackoff(backoff, cfg.ReconnectMin, cfg.ReconnectMax)
			continue
		}
		established, sessErr := c.runSession(ctx, conn)
		if ctx.Err() != nil {
			return nil
		}
		if sessErr != nil {
			c.r.logf("center connection closed: %v", sessErr)
		}
		if established {
			backoff = cfg.ReconnectMin
		}
		if !waitCtx(ctx, backoff) {
			return nil
		}
		backoff = nextBackoff(backoff, cfg.ReconnectMin, cfg.ReconnectMax)
	}
}

func (c *wsClient) dial(ctx context.Context, wsURL string) (*websocket.Conn, error) {
	header := http.Header{}
	header.Set("Authorization", "Bearer "+c.r.cfg.Token)
	dialer := *websocket.DefaultDialer
	dialer.HandshakeTimeout = DefaultWebSocketHandshake
	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	return conn, nil
}

func (c *wsClient) runSession(ctx context.Context, conn *websocket.Conn) (bool, error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()

	conn.SetReadLimit(protocol.MaxMessageSize)
	sess := &wsSession{
		client:  c,
		conn:    conn,
		ctx:     sctx,
		pending: make(map[string]chan protocol.Ack),
		closed:  make(chan struct{}),
	}
	c.setSession(sess)
	defer c.clearSession(sess)
	defer sess.fail(errors.New("agent: websocket session ended"))
	stopAfter := context.AfterFunc(sctx, func() {
		sess.fail(context.Cause(sctx))
	})
	defer stopAfter()

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer func() {
			if hook := c.onReadLoopExit; hook != nil {
				hook()
			}
		}()
		sess.readLoop()
	}()

	reportDone := make(chan struct{})
	reportStarted := false
	// Every return path cancels the session, closes the connection and waits
	// for the goroutines that were actually started, so a reconnect cannot
	// overlap the old readLoop's Runtime mutations.
	defer func() {
		cancel()
		sess.fail(errors.New("agent: websocket session ended"))
		<-readDone
		if reportStarted {
			<-reportDone
		}
	}()

	if err := sess.sendHello(); err != nil {
		return false, err
	}
	if err := sess.sendReportState(); err != nil {
		return false, err
	}
	reportStarted = true
	go func() {
		defer close(reportDone)
		sess.reportLoop()
	}()
	if err := sess.drainEvents(); err != nil {
		return false, err
	}
	if err := c.r.markSyncBoundary(sctx); err != nil {
		return false, err
	}
	if err := sess.sendSyncDone(); err != nil {
		return false, err
	}
	sess.ready.Store(true)

	err := sess.serve()
	return true, err
}

type wsSession struct {
	client  *wsClient
	conn    *websocket.Conn
	ctx     context.Context
	ready   atomic.Bool
	writeMu sync.Mutex

	reportStateMu     sync.Mutex
	lastNginxLogsHash string
	nginxLogsReported bool

	pendingMu sync.Mutex
	pending   map[string]chan protocol.Ack

	closeOnce sync.Once
	closed    chan struct{}
	errMu     sync.Mutex
	err       error
}

func (s *wsSession) fail(err error) {
	s.closeOnce.Do(func() {
		if err == nil {
			err = errors.New("agent: websocket session closed")
		}
		s.errMu.Lock()
		s.err = err
		s.errMu.Unlock()
		close(s.closed)
		_ = s.conn.Close()
	})
}

func (s *wsSession) getErr() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	if s.err == nil {
		return errors.New("agent: websocket session closed")
	}
	return s.err
}

func (s *wsSession) writeEnvelope(env protocol.Envelope) error {
	data, err := env.Marshal()
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	select {
	case <-s.closed:
		return s.getErr()
	default:
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(s.client.r.cfg.WriteTimeout))
	if err := s.conn.WriteMessage(websocket.TextMessage, data); err != nil {
		s.fail(err)
		return err
	}
	return nil
}

func (s *wsSession) sendAck(messageID string, ok bool, errorCode string) error {
	ack := protocol.Ack{MessageID: messageID, OK: ok, ErrorCode: errorCode}
	if err := ack.Validate(); err != nil {
		return err
	}
	env, err := protocol.NewEnvelope(protocol.TypeAck, s.client.r.newID(), s.client.r.cfg.ServerID, s.client.r.nowMS(), ack)
	if err != nil {
		return err
	}
	return s.writeEnvelope(env)
}

func (s *wsSession) sendHello() error {
	r := s.client.r
	hello := protocol.AgentHello{
		Hostname:     r.cfg.Hostname,
		Version:      r.cfg.Version,
		OS:           r.cfg.OS,
		Arch:         r.cfg.Arch,
		EnforcerMode: r.enforcer.Mode(),
	}
	if err := hello.Validate(); err != nil {
		return fmt.Errorf("agent: hello payload: %w", err)
	}
	env, err := protocol.NewEnvelope(protocol.TypeHello, r.newID(), r.cfg.ServerID, r.nowMS(), hello)
	if err != nil {
		return err
	}
	return s.writeEnvelope(env)
}

func (s *wsSession) sendSyncDone() error {
	r := s.client.r
	payload := protocol.SyncDone{QueueDepth: 0}
	if err := payload.Validate(); err != nil {
		return err
	}
	env, err := protocol.NewEnvelope(protocol.TypeSyncDone, r.newID(), r.cfg.ServerID, r.nowMS(), payload)
	if err != nil {
		return err
	}
	return s.writeEnvelope(env)
}

func (s *wsSession) sendReportState() error {
	r := s.client.r
	now := r.nowMS()
	activeBans, err := r.store.ActiveBanIPs(s.ctx, now)
	if err != nil {
		return err
	}
	paused, err := r.store.PausedRuleIDs(s.ctx)
	if err != nil {
		return err
	}
	depth, err := r.store.EventQueueDepth(s.ctx)
	if err != nil {
		return err
	}
	logs, logsHash := r.nginxLogsForReport()
	s.reportStateMu.Lock()
	includeLogs := !s.nginxLogsReported || logsHash != s.lastNginxLogsHash
	s.reportStateMu.Unlock()
	var reportLogs []protocol.NginxLogInfo
	if includeLogs {
		reportLogs = logs
	}
	logSourcesStatus := r.logSourcesStatus()
	state := protocol.ReportState{
		Online:               true,
		Version:              r.cfg.Version,
		Hostname:             r.cfg.Hostname,
		EnforcerMode:         r.enforcer.Mode(),
		ActiveBans:           activeBans,
		PausedRules:          paused,
		QueueDepth:           depth,
		NginxLogs:            reportLogs,
		NginxLogsHash:        logsHash,
		AgentUpdateSupported: true,
		LogSourcesSupported:  true,
		LogSources:           &logSourcesStatus,
	}
	if err := state.Validate(); err != nil {
		return err
	}
	env, err := protocol.NewEnvelope(protocol.TypeReportState, r.newID(), r.cfg.ServerID, now, state)
	if err != nil {
		return err
	}
	if err := s.writeEnvelope(env); err != nil {
		return err
	}
	if includeLogs {
		s.reportStateMu.Lock()
		s.lastNginxLogsHash = logsHash
		s.nginxLogsReported = true
		s.reportStateMu.Unlock()
	}
	return nil
}

func (s *wsSession) addPending(id string, ch chan protocol.Ack) {
	s.pendingMu.Lock()
	s.pending[id] = ch
	s.pendingMu.Unlock()
}

func (s *wsSession) removePending(id string) {
	s.pendingMu.Lock()
	delete(s.pending, id)
	s.pendingMu.Unlock()
}

func (s *wsSession) notifyAck(ack protocol.Ack) {
	s.pendingMu.Lock()
	ch := s.pending[ack.MessageID]
	s.pendingMu.Unlock()
	if ch != nil {
		select {
		case ch <- ack:
		default:
		}
	}
}

func (s *wsSession) waitRetry(d time.Duration) bool {
	if d <= 0 {
		select {
		case <-s.closed:
			return false
		case <-s.ctx.Done():
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-s.closed:
		return false
	case <-s.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *wsSession) waitAck(id string, ch chan protocol.Ack) (protocol.Ack, error) {
	defer s.removePending(id)
	timer := time.NewTimer(s.client.r.cfg.AckTimeout)
	defer timer.Stop()
	select {
	case ack := <-ch:
		return ack, nil
	case <-timer.C:
		return protocol.Ack{}, fmt.Errorf("agent: ack timeout for event %s", id)
	case <-s.closed:
		return protocol.Ack{}, s.getErr()
	case <-s.ctx.Done():
		return protocol.Ack{}, s.ctx.Err()
	}
}

// drainEvents flushes the persistent offline queue in FIFO order. Each event is
// sent with Envelope.id == event.id and removed only after a matching ok=true
// ack. Retryable errors keep the event and back off 1s→60s; permanent errors
// drop only that event and continue with the next one.
func (s *wsSession) drainEvents() error {
	r := s.client.r
	cfg := r.cfg
	retryDelay := cfg.EventRetryMin
	currentID := ""
	for {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		ev, ok, err := r.store.PeekEvent(s.ctx)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if ev.ID != currentID {
			currentID = ev.ID
			retryDelay = cfg.EventRetryMin
		}
		env, err := protocol.NewEnvelope(protocol.TypeEvent, ev.ID, r.cfg.ServerID, ev.TS, ev)
		if err != nil {
			r.logf("drop invalid queued event %q: %v", ev.ID, err)
			if _, aerr := r.store.AckEvent(s.ctx, ev.ID); aerr != nil {
				return aerr
			}
			r.droppedCount.Add(1)
			currentID = ""
			continue
		}
		ackCh := make(chan protocol.Ack, 1)
		s.addPending(ev.ID, ackCh)
		if err := s.writeEnvelope(env); err != nil {
			s.removePending(ev.ID)
			return err
		}
		ack, err := s.waitAck(ev.ID, ackCh)
		if err != nil {
			return err
		}
		if ack.OK {
			if ev.Kind == protocol.KindRuleMatch && ev.Action == protocol.ActionBan && ev.DecisionID != "" {
				if err := r.store.MarkDecisionReported(s.ctx, ev.DecisionID); err != nil {
					return err
				}
			}
			if _, err := r.store.AckEvent(s.ctx, ev.ID); err != nil {
				return err
			}
			currentID = ""
			retryDelay = cfg.EventRetryMin
			continue
		}
		if isRetryableAckError(ack.ErrorCode) {
			r.logf("event %s retryable ack error %s; retrying in %s", ev.ID, ack.ErrorCode, retryDelay)
			if !s.waitRetry(retryDelay) {
				select {
				case <-s.closed:
					return s.getErr()
				default:
					return s.ctx.Err()
				}
			}
			retryDelay = nextBackoff(retryDelay, cfg.EventRetryMin, cfg.EventRetryMax)
			continue
		}
		r.logf("event %s permanently rejected (%s); dropping", ev.ID, ack.ErrorCode)
		if _, err := r.store.AckEvent(s.ctx, ev.ID); err != nil {
			return err
		}
		r.droppedCount.Add(1)
		currentID = ""
		retryDelay = cfg.EventRetryMin
	}
}

func isRetryableAckError(code string) bool {
	switch code {
	case protocol.ErrCodeInternal, protocol.ErrCodeSQLiteBusy:
		return true
	default:
		return false
	}
}

func (s *wsSession) readLoop() {
	err := s.readMessages()
	s.fail(err)
}

func (s *wsSession) readMessages() error {
	for {
		_, data, err := s.conn.ReadMessage()
		if err != nil {
			return err
		}
		env, err := protocol.ParseEnvelope(data)
		if err != nil {
			if len(data) > protocol.MaxMessageSize {
				return err
			}
			s.client.r.logf("invalid center message: %v", err)
			continue
		}
		if err := s.handleMessage(env); err != nil {
			return err
		}
	}
}

func (s *wsSession) handleMessage(env protocol.Envelope) error {
	r := s.client.r
	switch env.Type {
	case protocol.TypeAck:
		var ack protocol.Ack
		if err := env.DecodePayload(&ack); err != nil {
			r.logf("invalid center ack payload: %v", err)
			return nil
		}
		if err := ack.Validate(); err != nil {
			r.logf("invalid center ack: %v", err)
			return nil
		}
		s.notifyAck(ack)
		return nil

	case protocol.TypeHello:
		var hello protocol.CenterHello
		if err := env.DecodePayload(&hello); err != nil || hello.Validate() != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		return s.sendAck(env.ID, true, "")

	case protocol.TypePing:
		var ping protocol.Ping
		if err := env.DecodePayload(&ping); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		return s.sendAck(env.ID, true, "")

	case protocol.TypePolicySnapshot:
		var snapshot protocol.PolicySnapshot
		if err := env.DecodePayload(&snapshot); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := r.handlePolicySnapshot(s.ctx, snapshot); err != nil {
			return s.sendAck(env.ID, false, errorCodeFor(err))
		}
		return s.sendAck(env.ID, true, "")

	case protocol.TypeBan:
		var ban protocol.Ban
		if err := env.DecodePayload(&ban); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := r.handleBan(s.ctx, ban, env.ServerID); err != nil {
			return s.sendAck(env.ID, false, errorCodeFor(err))
		}
		return s.sendAck(env.ID, true, "")

	case protocol.TypeUnban:
		var unban protocol.Unban
		if err := env.DecodePayload(&unban); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := r.handleUnban(s.ctx, unban); err != nil {
			return s.sendAck(env.ID, false, errorCodeFor(err))
		}
		return s.sendAck(env.ID, true, "")

	case protocol.TypeAgentUpdate:
		var req protocol.AgentUpdateRequest
		if err := env.DecodePayload(&req); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := req.Validate(); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := s.sendAck(env.ID, true, ""); err != nil {
			return err
		}
		r.startAgentUpdate(req.RequestID)
		return nil

	case protocol.TypeLogSources:
		var cfg protocol.LogSourcesConfig
		if err := env.DecodePayload(&cfg); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := cfg.Validate(); err != nil {
			r.recordLogSourcesFailure(cfg.Revision, protocol.ErrCodeValidationError, err)
			if ackErr := s.sendAck(env.ID, true, ""); ackErr != nil {
				return ackErr
			}
			r.triggerReport()
			return nil
		}
		applyErr := r.applyLogSources(cfg)
		if applyErr != nil {
			r.logf("apply log sources revision %d: %v", cfg.Revision, applyErr)
		}
		// Ack first so a slow nginx detection refresh cannot exceed the hub's
		// ack timeout and trigger envelope replays/reconnects.
		if ackErr := s.sendAck(env.ID, true, ""); ackErr != nil {
			return ackErr
		}
		r.afterLogSourcesApply(s.ctx, applyErr == nil)
		return nil

	case protocol.TypeDryrun:
		var req protocol.DryrunRequest
		if err := env.DecodePayload(&req); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := req.Validate(); err != nil {
			return s.sendAck(env.ID, false, protocol.ErrCodeValidationError)
		}
		if err := s.sendAck(env.ID, true, ""); err != nil {
			return err
		}
		result, err := r.Dryrun(s.ctx, req)
		if err != nil {
			result = protocol.DryrunResult{
				RequestID: req.RequestID,
				DraftID:   req.DraftID,
				SampleIPs: []string{},
				Samples:   []protocol.Evidence{},
				ErrorCode: errorCodeFor(err),
			}
		}
		if result.SampleIPs == nil {
			result.SampleIPs = []string{}
		}
		if result.Samples == nil {
			result.Samples = []protocol.Evidence{}
		}
		if err := result.Validate(); err != nil {
			r.logf("invalid dryrun result for %q: %v", req.RequestID, err)
			return nil
		}
		out, err := protocol.NewEnvelope(protocol.TypeDryrunResult, r.newID(), r.cfg.ServerID, r.nowMS(), result)
		if err != nil {
			return err
		}
		return s.writeEnvelope(out)

	default:
		return nil
	}
}

// reportLoop sends periodic report_state heartbeats independently of event
// draining so retryable event-ack backoff never stalls the 15s heartbeat.
func (s *wsSession) reportLoop() {
	ticker := time.NewTicker(s.client.r.cfg.ReportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if err := s.sendReportState(); err != nil {
				s.fail(err)
				return
			}
		case <-s.client.r.reportNotify:
			if err := s.sendReportState(); err != nil {
				s.fail(err)
				return
			}
		}
	}
}

func (s *wsSession) serve() error {
	r := s.client.r
	for {
		select {
		case <-s.closed:
			return s.getErr()
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-r.queueNotify:
			if err := s.drainEvents(); err != nil {
				return err
			}
		}
	}
}

func errorCodeFor(err error) string {
	if err == nil {
		return ""
	}
	if protocol.IsValidationError(err) {
		return protocol.ErrCodeValidationError
	}
	return protocol.ErrCodeInternal
}

func waitCtx(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextBackoff(current, min, max time.Duration) time.Duration {
	if current < min {
		current = min
	}
	next := current * 2
	if next > max {
		next = max
	}
	if next < min {
		next = min
	}
	return next
}
