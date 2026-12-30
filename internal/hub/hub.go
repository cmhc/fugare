// Package hub implements the center side of the fugare Agent Hub: one-time
// agent enrollment, the outbound WSS control channel, handshake and
// reconciliation, reliable delivery of policy snapshots, bans, unbans and log
// sources, idempotent event ingestion with global rule_match fanout, dryrun
// relay, and the transport primitives used by application decision commands
// and policy publication.
package hub

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"
	"log"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

const (
	// DefaultHeartbeatInterval is the default center ping interval and the
	// heartbeat interval advertised to agents in the center hello payload.
	DefaultHeartbeatInterval = time.Duration(protocol.HeartbeatIntervalSeconds) * time.Second
	// DefaultAckTimeout is how long the center waits for an agent ack before
	// treating a policy_snapshot/ban/unban/log_sources delivery as failed.
	DefaultAckTimeout = 3 * time.Second

	outboundBufferSize = 1024
	wsWriteTimeout     = 10 * time.Second
	dbOpTimeout        = 10 * time.Second
)

var defaultRetryBackoff = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
}

// Config configures a Hub. Zero values select production defaults. Tests can
// shorten HeartbeatInterval, AckTimeout, and RetryBackoff and inject a clock.
type Config struct {
	// Clock returns the current Unix millisecond timestamp. Defaults to
	// protocol.NowMS.
	Clock func() int64
	// HeartbeatInterval controls how often the center sends ping messages and
	// the value advertised in the center hello payload. Defaults to 15s.
	HeartbeatInterval time.Duration
	// AckTimeout is how long the center waits for an agent ack for a reliable
	// message (policy_snapshot, ban, unban, log_sources) before resending it.
	AckTimeout time.Duration
	// RetryBackoff is the wait before each reliable resend. Defaults to
	// 1s, 2s, 4s (at most len(RetryBackoff)+1 sends).
	RetryBackoff []time.Duration
	// Logger receives diagnostic messages. Defaults to log.Default().
	Logger *log.Logger
}

func (c Config) normalized() Config {
	if c.Clock == nil {
		c.Clock = protocol.NowMS
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if c.AckTimeout <= 0 {
		c.AckTimeout = DefaultAckTimeout
	}
	if len(c.RetryBackoff) == 0 {
		c.RetryBackoff = append([]time.Duration(nil), defaultRetryBackoff...)
	} else {
		c.RetryBackoff = append([]time.Duration(nil), c.RetryBackoff...)
	}
	if c.Logger == nil {
		c.Logger = log.Default()
	}
	return c
}

// EnrollmentService is the narrow application surface used for agent
// enrollment.
type EnrollmentService interface {
	ConsumeToken(ctx context.Context, req application.EnrollRequest) (application.EnrollResponse, error)
}

// ServerLifecycle is the narrow application surface used for agent
// authentication, hello/report_state persistence, presence updates, and server
// capability queries.
type ServerLifecycle interface {
	AuthenticateAgentToken(ctx context.Context, token string) (application.Server, error)
	UpdateHello(ctx context.Context, serverID string, hello protocol.AgentHello) error
	UpdateReportState(ctx context.Context, serverID string, report protocol.ReportState) error
	MarkOffline(ctx context.Context, serverID string) error
	MarkOnline(ctx context.Context, serverID string) error
	GetServer(ctx context.Context, serverID string) (application.Server, error)
}

// ServerSync is the narrow application surface used to read policy snapshots
// and the ordered sync_done delivery data.
type ServerSync interface {
	PolicySnapshot(ctx context.Context, serverID string, nowMS int64) (protocol.PolicySnapshot, error)
	LoadSyncSnapshot(ctx context.Context, serverID string, nowMS int64) (application.ServerSyncSnapshot, error)
}

// Dependencies are the application services injected into a Hub. Hub has no
// direct store access; all business writes and reads go through these
// services.
type Dependencies struct {
	Enrollment  EnrollmentService
	Lifecycle   ServerLifecycle
	Sync        ServerSync
	Decisions   *application.DecisionService
	Coordinator *application.SyncCoordinator
}

// Hub is the center Agent Hub. It is safe for concurrent use.
type Hub struct {
	enrollment    EnrollmentService
	lifecycle     ServerLifecycle
	decisionEvent *application.DecisionEventService
	syncDelivery  *application.SyncDeliveryService
	sync          *application.SyncCoordinator
	cfg           Config

	connMu sync.RWMutex
	conns  map[string]*agentConn

	// closeMu guards closed and the WaitGroup of active ServeWS sessions so
	// Close cannot race with a newly accepted connection.
	closeMu sync.Mutex
	closed  bool
	wsWG    sync.WaitGroup

	reqMu         sync.Mutex
	dryrunPending map[string]*dryrunWaiter
	updatePending map[string]chan protocol.AgentUpdateResult
}

type dryrunWaiter struct {
	ch chan protocol.DryrunResult
}

// New creates a Hub backed by the assembled application services.
func New(cfg Config, deps Dependencies) (*Hub, error) {
	if isnil.IsNil(deps.Enrollment) {
		return nil, errors.New("hub: enrollment service is required")
	}
	if isnil.IsNil(deps.Lifecycle) {
		return nil, errors.New("hub: lifecycle service is required")
	}
	if isnil.IsNil(deps.Sync) {
		return nil, errors.New("hub: sync service is required")
	}
	if deps.Decisions == nil {
		return nil, errors.New("hub: decision service is required")
	}
	if deps.Coordinator == nil {
		deps.Coordinator = application.NewSyncCoordinator()
	}
	cfg = cfg.normalized()
	return &Hub{
		enrollment:    deps.Enrollment,
		lifecycle:     deps.Lifecycle,
		decisionEvent: application.NewDecisionEventService(deps.Decisions, deps.Coordinator),
		syncDelivery:  application.NewSyncDeliveryService(deps.Sync, deps.Coordinator, cfg.Clock, cfg.Logger),
		sync:          deps.Coordinator,
		cfg:           cfg,
		conns:         make(map[string]*agentConn),
		dryrunPending: make(map[string]*dryrunWaiter),
		updatePending: make(map[string]chan protocol.AgentUpdateResult),
	}, nil
}

// Close stops accepting new agent connections, shuts down every active
// connection, and waits for their read/write loops to exit. It is safe to call
// more than once. The caller should invoke Close before closing the store.
func (h *Hub) Close() error {
	h.closeMu.Lock()
	if h.closed {
		h.closeMu.Unlock()
		return nil
	}
	h.closed = true
	h.closeMu.Unlock()

	h.connMu.RLock()
	conns := make([]*agentConn, 0, len(h.conns))
	for _, c := range h.conns {
		conns = append(conns, c)
	}
	h.connMu.RUnlock()
	for _, c := range conns {
		c.shutdown()
	}
	h.wsWG.Wait()
	return nil
}

func (h *Hub) now() int64 {
	return h.cfg.Clock()
}

func (h *Hub) logf(format string, args ...any) {
	h.cfg.Logger.Printf(format, args...)
}

func (h *Hub) heartbeatSeconds() int {
	secs := int(h.cfg.HeartbeatInterval / time.Second)
	if secs <= 0 {
		secs = protocol.HeartbeatIntervalSeconds
	}
	return secs
}

func (h *Hub) newEnvelope(messageType, serverID string, payload any) (protocol.Envelope, error) {
	return protocol.NewEnvelope(messageType, protocol.NewID(), serverID, h.now(), payload)
}

func newInternalError(message string, cause error) error {
	return &apperr.Error{Code: protocol.ErrCodeInternal, Message: message, Cause: cause}
}

func ackCodeForError(err error) string {
	if err == nil {
		return ""
	}
	if protocol.IsValidationError(err) {
		return protocol.ErrCodeValidationError
	}
	if apperr.Code(err) == protocol.ErrCodeSQLiteBusy || application.IsSQLiteBusy(err) {
		return protocol.ErrCodeSQLiteBusy
	}
	return protocol.ErrCodeInternal
}

func (h *Hub) contextWithTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), dbOpTimeout)
}

// SyncedServers returns the server ids of online connections that completed
// the hello -> report_state -> event replay -> sync_done handshake. Callers
// that need ordering against decision or policy publish writes must hold the
// shared application SyncCoordinator.
func (h *Hub) SyncedServers() []string {
	conns := h.snapshotConns()
	ids := make([]string, 0, len(conns))
	for _, c := range conns {
		ids = append(ids, c.serverID)
	}
	return ids
}

// BroadcastReliable enqueues payload as a reliable message to all synced
// connections when scope is global, or only to serverID's synced connection
// when scope is local. The caller must hold the shared application
// SyncCoordinator.
func (h *Hub) BroadcastReliable(scope, serverID, messageType string, payload any) {
	h.broadcastLocked(scope, serverID, messageType, payload)
}

// BroadcastReliableExcept enqueues payload as a reliable message while
// skipping the synced connection for exceptServerID. The caller must hold the
// shared application SyncCoordinator.
func (h *Hub) BroadcastReliableExcept(scope, serverID, exceptServerID, messageType string, payload any) {
	h.broadcastExceptLocked(scope, serverID, exceptServerID, messageType, payload)
}

// SendReliable enqueues env as a reliable message on serverID's synced
// connection. The caller must hold the shared application SyncCoordinator.
func (h *Hub) SendReliable(serverID string, env protocol.Envelope) error {
	c := h.connFor(serverID)
	if c == nil {
		return errors.New("hub: agent connection is closed")
	}
	return c.enqueue(env, true)
}

// SendDryrunRequest sends a dryrun request envelope to serverID's online,
// handshake-complete connection and registers requestID for the matching
// dryrun_result. It returns apperr.ErrAgentOffline when no active synced
// connection can accept the request. The caller owns timeout and cancellation
// and must invoke the returned handle's Cancel once it stops waiting.
func (h *Hub) SendDryrunRequest(serverID string, req protocol.DryrunRequest) (application.DryrunRequestHandle, error) {
	env, err := h.newEnvelope(protocol.TypeDryrun, serverID, req)
	if err != nil {
		return application.DryrunRequestHandle{}, newInternalError("build dryrun envelope", err)
	}
	waiter := &dryrunWaiter{ch: make(chan protocol.DryrunResult, 1)}
	cancel := func() {
		h.reqMu.Lock()
		delete(h.dryrunPending, req.RequestID)
		h.reqMu.Unlock()
	}

	h.sync.Lock()
	c := h.connFor(serverID)
	if c == nil || c.isClosed() {
		h.sync.Unlock()
		return application.DryrunRequestHandle{}, apperr.ErrAgentOffline
	}
	h.reqMu.Lock()
	h.dryrunPending[req.RequestID] = waiter
	h.reqMu.Unlock()
	enqueueErr := c.enqueue(env, false)
	h.sync.Unlock()
	if enqueueErr != nil {
		cancel()
		return application.DryrunRequestHandle{}, apperr.ErrAgentOffline
	}
	return application.DryrunRequestHandle{
		Results: waiter.ch,
		Closed:  c.closed,
		Cancel:  cancel,
	}, nil
}

// SendAgentUpdateRequest sends an agent_update request envelope to serverID's
// online, handshake-complete connection and registers requestID for the
// matching agent_update_result. It returns apperr.ErrAgentOffline when no
// active synced connection can accept the request. The caller owns timeout and
// cancellation and must invoke the returned handle's Cancel once it stops
// waiting.
func (h *Hub) SendAgentUpdateRequest(serverID string, req protocol.AgentUpdateRequest) (application.AgentUpdateRequestHandle, error) {
	env, err := h.newEnvelope(protocol.TypeAgentUpdate, serverID, req)
	if err != nil {
		return application.AgentUpdateRequestHandle{}, newInternalError("build agent_update envelope", err)
	}
	waiter := make(chan protocol.AgentUpdateResult, 1)
	cancel := func() {
		h.reqMu.Lock()
		delete(h.updatePending, req.RequestID)
		h.reqMu.Unlock()
	}

	h.sync.Lock()
	c := h.connFor(serverID)
	if c == nil || c.isClosed() {
		h.sync.Unlock()
		return application.AgentUpdateRequestHandle{}, apperr.ErrAgentOffline
	}
	h.reqMu.Lock()
	h.updatePending[req.RequestID] = waiter
	h.reqMu.Unlock()
	enqueueErr := c.enqueue(env, true)
	h.sync.Unlock()
	if enqueueErr != nil {
		cancel()
		return application.AgentUpdateRequestHandle{}, apperr.ErrAgentOffline
	}
	return application.AgentUpdateRequestHandle{
		Results: waiter,
		Closed:  c.closed,
		Cancel:  cancel,
	}, nil
}

// broadcastLocked enqueues a reliable message to all online synced connections
// when scope is global, or only to serverID's synced connection when scope is
// local. The caller must hold the hub sync coordinator.
func (h *Hub) broadcastLocked(scope, serverID, typ string, payload any) {
	h.broadcastExceptLocked(scope, serverID, "", typ, payload)
}

// broadcastExceptLocked is broadcastLocked while skipping exceptServerID, used
// when the initiating agent already knows the state and needs no redundant
// message. The caller must hold the hub sync coordinator.
func (h *Hub) broadcastExceptLocked(scope, serverID, exceptServerID, typ string, payload any) {
	for _, c := range h.targetConns(scope, serverID) {
		if exceptServerID != "" && c.serverID == exceptServerID {
			continue
		}
		env, err := h.newEnvelope(typ, c.serverID, payload)
		if err != nil {
			h.logf("hub: build %s envelope for %s: %v", typ, c.serverID, err)
			continue
		}
		if err := c.enqueue(env, true); err != nil {
			h.logf("hub: enqueue %s for %s: %v", typ, c.serverID, err)
		}
	}
}

func (h *Hub) targetConns(scope, serverID string) []*agentConn {
	if scope == protocol.ScopeGlobal {
		return h.snapshotConns()
	}
	c := h.connFor(serverID)
	if c == nil {
		return nil
	}
	return []*agentConn{c}
}

// snapshotConns returns connections that have completed the
// hello -> report_state -> event replay -> sync_done handshake. Connections
// still syncing are excluded and receive snapshot + active bans in order once
// they send sync_done.
func (h *Hub) snapshotConns() []*agentConn {
	h.connMu.RLock()
	defer h.connMu.RUnlock()
	out := make([]*agentConn, 0, len(h.conns))
	for _, c := range h.conns {
		if !c.isClosed() && c.isSynced() {
			out = append(out, c)
		}
	}
	return out
}

// connFor returns the synced connection for serverID, or nil when the server
// is offline or has not finished its handshake.
func (h *Hub) connFor(serverID string) *agentConn {
	h.connMu.RLock()
	c := h.conns[serverID]
	h.connMu.RUnlock()
	if c == nil || c.isClosed() || !c.isSynced() {
		return nil
	}
	return c
}
