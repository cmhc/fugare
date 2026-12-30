package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// Agents are not browsers; the bearer token authenticates the connection.
	CheckOrigin: func(r *http.Request) bool { return true },
}

type outbound struct {
	env      protocol.Envelope
	reliable bool
}

type agentConn struct {
	hub      *Hub
	serverID string
	ws       *websocket.Conn

	out       chan outbound
	closed    chan struct{}
	closeOnce sync.Once
	writeMu   sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan protocol.Ack

	syncMu sync.Mutex
	synced bool

	loops sync.WaitGroup
}

func newAgentConn(h *Hub, serverID string, ws *websocket.Conn) *agentConn {
	return &agentConn{
		hub:      h,
		serverID: serverID,
		ws:       ws,
		out:      make(chan outbound, outboundBufferSize),
		closed:   make(chan struct{}),
		pending:  make(map[string]chan protocol.Ack),
	}
}

func bearerToken(header string) string {
	parts := strings.Fields(header)
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		return strings.TrimSpace(parts[1])
	}
	return ""
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(protocol.ErrorResponse{
		Error: protocol.ErrorDetail{Code: code, Message: message},
	})
}

// ServeWS authenticates the agent bearer token, upgrades GET /api/agent/ws to
// a WebSocket connection, and serves the connection until it closes.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		writeJSONError(w, http.StatusUnauthorized, protocol.ErrCodeAgentAuthFailed, "missing or invalid agent token")
		return
	}
	srv, err := h.lifecycle.AuthenticateAgentToken(r.Context(), token)
	if err != nil {
		if apperr.Code(err) == protocol.ErrCodeAgentAuthFailed {
			writeJSONError(w, http.StatusUnauthorized, protocol.ErrCodeAgentAuthFailed, "invalid agent token")
			return
		}
		h.logf("hub: authenticate agent token: %v", err)
		writeJSONError(w, http.StatusInternalServerError, protocol.ErrCodeInternal, "internal server error")
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		h.logf("hub: upgrade agent websocket for %s: %v", srv.ID, err)
		return
	}

	c := newAgentConn(h, srv.ID, ws)
	old, ok := h.attachConn(c)
	if !ok {
		_ = ws.Close()
		return
	}
	defer h.wsWG.Done()
	if old != nil {
		old.shutdown()
	}

	c.loops.Add(2)
	go func() {
		defer c.loops.Done()
		c.writeLoop()
	}()
	go func() {
		defer c.loops.Done()
		c.pingLoop()
	}()
	c.readLoop()
	c.shutdown()
	c.loops.Wait()
}

// attachConn registers c as the current connection for its server. It returns
// ok=false when the Hub is closing; the caller must then close the websocket.
func (h *Hub) attachConn(c *agentConn) (old *agentConn, ok bool) {
	h.closeMu.Lock()
	defer h.closeMu.Unlock()
	if h.closed {
		return nil, false
	}
	h.wsWG.Add(1)
	h.connMu.Lock()
	old = h.conns[c.serverID]
	h.conns[c.serverID] = c
	h.connMu.Unlock()
	return old, true
}

// detachConn removes c if it is still the current connection and marks the
// server offline. The map lock is not held during the database write; if a
// newer connection attaches while the write is in flight, the server is marked
// online again so the stale offline write cannot win.
func (h *Hub) detachConn(c *agentConn) {
	h.connMu.Lock()
	if h.conns[c.serverID] != c {
		h.connMu.Unlock()
		return
	}
	delete(h.conns, c.serverID)
	h.connMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), dbOpTimeout)
	defer cancel()
	if err := h.lifecycle.MarkOffline(ctx, c.serverID); err != nil {
		h.logf("hub: mark server %s offline: %v", c.serverID, err)
	}
	h.connMu.RLock()
	reattached := h.conns[c.serverID] != nil
	h.connMu.RUnlock()
	if reattached {
		markCtx, markCancel := context.WithTimeout(context.Background(), dbOpTimeout)
		defer markCancel()
		if err := h.lifecycle.MarkOnline(markCtx, c.serverID); err != nil {
			h.logf("hub: restore online state for reconnected server %s: %v", c.serverID, err)
		}
	}
}

func (c *agentConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *agentConn) isSynced() bool {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	return c.synced
}

func (c *agentConn) shutdown() {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.ws.Close()
		c.hub.detachConn(c)
	})
}

func (c *agentConn) enqueue(env protocol.Envelope, reliable bool) error {
	select {
	case <-c.closed:
		return errors.New("hub: agent connection is closed")
	default:
	}
	select {
	case c.out <- outbound{env: env, reliable: reliable}:
		return nil
	case <-c.closed:
		return errors.New("hub: agent connection is closed")
	default:
		// A stalled agent that cannot drain its outbound queue is disconnected
		// so it can reconnect and reconcile from a policy snapshot.
		go c.shutdown()
		return errors.New("hub: agent outbound queue is full")
	}
}

func (c *agentConn) writeEnvelope(env protocol.Envelope) error {
	data, err := env.Marshal()
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return c.ws.WriteMessage(websocket.TextMessage, data)
}

func (c *agentConn) addPending(id string) chan protocol.Ack {
	ch := make(chan protocol.Ack, 1)
	c.pendingMu.Lock()
	c.pending[id] = ch
	c.pendingMu.Unlock()
	return ch
}

func (c *agentConn) removePending(id string) {
	c.pendingMu.Lock()
	delete(c.pending, id)
	c.pendingMu.Unlock()
}

// writeReliable sends a reliable message (policy_snapshot, ban, unban,
// log_sources) and resends the same envelope up to len(RetryBackoff) times
// when no ack arrives or the agent acks ok=false. A VALIDATION_ERROR ack for
// log_sources is a permanent rejection: it is logged and treated as done
// without retrying or closing the connection. Other message types keep the
// retry/close semantics for every ack failure so a rejected policy snapshot,
// ban or unban is never silently dropped. Other failures on log_sources also
// retry and return an error after the retries are exhausted so the connection
// is closed and the agent reconnects to reconcile.
func (c *agentConn) writeReliable(env protocol.Envelope) error {
	backoff := c.hub.cfg.RetryBackoff
	timeout := c.hub.cfg.AckTimeout
	for attempt := 0; ; attempt++ {
		ch := c.addPending(env.ID)
		if err := c.writeEnvelope(env); err != nil {
			c.removePending(env.ID)
			return err
		}
		timer := time.NewTimer(timeout)
		var ack protocol.Ack
		acked := false
		select {
		case ack = <-ch:
			acked = ack.OK
		case <-timer.C:
		case <-c.closed:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			c.removePending(env.ID)
			return errors.New("hub: agent connection closed while awaiting ack")
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		c.removePending(env.ID)
		if acked {
			return nil
		}
		if ack.MessageID != "" && ack.ErrorCode == protocol.ErrCodeValidationError && env.Type == protocol.TypeLogSources {
			c.hub.logf("hub: log_sources message %s to server %s rejected with VALIDATION_ERROR; not retrying", env.ID, c.serverID)
			return nil
		}
		if attempt >= len(backoff) {
			return fmt.Errorf("hub: message %s was not acknowledged after %d retries", env.ID, len(backoff))
		}
		if wait := backoff[attempt]; wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-c.closed:
				if !t.Stop() {
					select {
					case <-t.C:
					default:
					}
				}
				return errors.New("hub: agent connection closed while waiting to retry")
			}
		}
	}
}

func (c *agentConn) writeLoop() {
	defer c.shutdown()
	for {
		select {
		case <-c.closed:
			return
		case msg := <-c.out:
			var err error
			if msg.reliable {
				err = c.writeReliable(msg.env)
			} else {
				err = c.writeEnvelope(msg.env)
			}
			if err != nil {
				c.hub.logf("hub: write to server %s: %v", c.serverID, err)
				return
			}
		}
	}
}

func (c *agentConn) pingLoop() {
	interval := c.hub.cfg.HeartbeatInterval
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.closed:
			return
		case <-ticker.C:
			env, err := c.hub.newEnvelope(protocol.TypePing, c.serverID, protocol.Ping{})
			if err != nil {
				continue
			}
			if err := c.enqueue(env, false); err != nil {
				return
			}
		}
	}
}

func (c *agentConn) readLoop() {
	c.ws.SetReadLimit(protocol.MaxMessageSize)
	for {
		messageType, data, err := c.ws.ReadMessage()
		if err != nil {
			return
		}
		if messageType != websocket.TextMessage && messageType != websocket.BinaryMessage {
			continue
		}
		env, err := protocol.ParseEnvelope(data)
		if err != nil {
			c.hub.logf("hub: invalid envelope from server %s: %v", c.serverID, err)
			continue
		}
		if !protocol.IsAgentToCenterType(env.Type) {
			c.hub.logf("hub: unexpected message type %q from server %s", env.Type, c.serverID)
			continue
		}
		c.hub.handleEnvelope(c, env)
	}
}
