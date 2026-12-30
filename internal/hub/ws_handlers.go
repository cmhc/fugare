package hub

import (
	"github.com/fugare/fugare/internal/protocol"
)

func (h *Hub) handleEnvelope(c *agentConn, env protocol.Envelope) {
	switch env.Type {
	case protocol.TypeHello:
		h.handleHello(c, env)
	case protocol.TypeReportState:
		h.handleReportState(c, env)
	case protocol.TypeSyncDone:
		h.handleSyncDone(c, env)
	case protocol.TypeEvent:
		h.handleEvent(c, env)
	case protocol.TypeDecision:
		h.handleDecisionReport(c, env)
	case protocol.TypeAck:
		h.handleAck(c, env)
	case protocol.TypeDryrunResult:
		h.handleDryrunResult(c, env)
	case protocol.TypeAgentUpdateResult:
		h.handleAgentUpdateResult(c, env)
	default:
		h.logf("hub: ignoring message type %q from server %s", env.Type, c.serverID)
	}
}

func (h *Hub) handleHello(c *agentConn, env protocol.Envelope) {
	var hello protocol.AgentHello
	if err := env.DecodePayload(&hello); err != nil {
		h.logf("hub: decode hello from %s: %v", c.serverID, err)
		return
	}
	if err := hello.Validate(); err != nil {
		h.logf("hub: invalid hello from %s: %v", c.serverID, err)
		return
	}
	ctx, cancel := h.contextWithTimeout()
	defer cancel()
	if err := h.lifecycle.UpdateHello(ctx, c.serverID, hello); err != nil {
		h.logf("hub: update server hello for %s: %v", c.serverID, err)
		return
	}
	reply := protocol.CenterHello{
		ServerID:                 c.serverID,
		CenterTime:               h.now(),
		HeartbeatIntervalSeconds: h.heartbeatSeconds(),
	}
	envOut, err := h.newEnvelope(protocol.TypeHello, c.serverID, reply)
	if err != nil {
		h.logf("hub: build center hello for %s: %v", c.serverID, err)
		return
	}
	if err := c.enqueue(envOut, false); err != nil {
		h.logf("hub: enqueue center hello for %s: %v", c.serverID, err)
	}
}

func (h *Hub) handleReportState(c *agentConn, env protocol.Envelope) {
	var state protocol.ReportState
	if err := env.DecodePayload(&state); err != nil {
		h.logf("hub: decode report_state from %s: %v", c.serverID, err)
		return
	}
	if err := state.Validate(); err != nil {
		h.logf("hub: invalid report_state from %s: %v", c.serverID, err)
		return
	}
	ctx, cancel := h.contextWithTimeout()
	defer cancel()
	if err := h.lifecycle.UpdateReportState(ctx, c.serverID, state); err != nil {
		h.logf("hub: update server state for %s: %v", c.serverID, err)
	}
}

func (c *agentConn) markSynced() bool {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	if c.synced {
		return false
	}
	c.synced = true
	return true
}

type syncDeliverySession struct {
	c *agentConn
}

func (s syncDeliverySession) MarkSynced() bool {
	return s.c.markSynced()
}

func (s syncDeliverySession) SendReliable(env protocol.Envelope) error {
	return s.c.enqueue(env, true)
}

func (s syncDeliverySession) Shutdown() {
	s.c.shutdown()
}

func (h *Hub) handleSyncDone(c *agentConn, env protocol.Envelope) {
	var done protocol.SyncDone
	if err := env.DecodePayload(&done); err != nil {
		h.logf("hub: decode sync_done from %s: %v", c.serverID, err)
		return
	}
	if err := done.Validate(); err != nil {
		h.logf("hub: invalid sync_done from %s: %v", c.serverID, err)
		return
	}
	ctx, cancel := h.contextWithTimeout()
	defer cancel()
	if err := h.syncDelivery.Deliver(ctx, syncDeliverySession{c: c}, c.serverID); err != nil {
		h.logf("hub: deliver sync snapshot for %s: %v", c.serverID, err)
	}
}

func (h *Hub) handleAck(c *agentConn, env protocol.Envelope) {
	var ack protocol.Ack
	if err := env.DecodePayload(&ack); err != nil {
		h.logf("hub: decode ack from %s: %v", c.serverID, err)
		return
	}
	if err := ack.Validate(); err != nil {
		h.logf("hub: invalid ack from %s: %v", c.serverID, err)
		return
	}
	c.pendingMu.Lock()
	ch := c.pending[ack.MessageID]
	c.pendingMu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- ack:
	default:
	}
}

func (h *Hub) handleDryrunResult(c *agentConn, env protocol.Envelope) {
	var res protocol.DryrunResult
	if err := env.DecodePayload(&res); err != nil {
		h.logf("hub: decode dryrun_result from %s: %v", c.serverID, err)
		return
	}
	if err := res.Validate(); err != nil {
		h.logf("hub: invalid dryrun_result from %s: %v", c.serverID, err)
		return
	}
	h.reqMu.Lock()
	waiter := h.dryrunPending[res.RequestID]
	h.reqMu.Unlock()
	if waiter == nil {
		return
	}
	select {
	case waiter.ch <- res:
	default:
	}
}

func (h *Hub) handleAgentUpdateResult(c *agentConn, env protocol.Envelope) {
	var res protocol.AgentUpdateResult
	if err := env.DecodePayload(&res); err != nil {
		h.logf("hub: decode agent_update_result from %s: %v", c.serverID, err)
		return
	}
	if err := res.Validate(); err != nil {
		h.logf("hub: invalid agent_update_result from %s: %v", c.serverID, err)
		return
	}
	h.reqMu.Lock()
	waiter := h.updatePending[res.RequestID]
	h.reqMu.Unlock()
	if waiter == nil {
		return
	}
	select {
	case waiter <- res:
	default:
	}
}

func (h *Hub) sendAck(c *agentConn, messageID string, ok bool, errorCode string) {
	ack := protocol.Ack{MessageID: messageID, OK: ok, ErrorCode: errorCode}
	if err := ack.Validate(); err != nil {
		h.logf("hub: invalid outgoing ack for %s: %v", messageID, err)
		return
	}
	env, err := h.newEnvelope(protocol.TypeAck, c.serverID, ack)
	if err != nil {
		h.logf("hub: build ack envelope for %s: %v", messageID, err)
		return
	}
	if err := c.enqueue(env, false); err != nil {
		h.logf("hub: enqueue ack for %s: %v", messageID, err)
	}
}

func (h *Hub) handleEvent(c *agentConn, env protocol.Envelope) {
	var ev protocol.Event
	if err := env.DecodePayload(&ev); err != nil {
		h.sendAck(c, env.ID, false, protocol.ErrCodeValidationError)
		return
	}
	if err := ev.Validate(); err != nil {
		h.sendAck(c, env.ID, false, protocol.ErrCodeValidationError)
		return
	}
	if env.ID != ev.ID {
		h.sendAck(c, env.ID, false, protocol.ErrCodeValidationError)
		return
	}
	if ev.ServerID != c.serverID {
		h.sendAck(c, env.ID, false, protocol.ErrCodeValidationError)
		return
	}

	ctx, cancel := h.contextWithTimeout()
	defer cancel()

	// Decision state transitions, snapshot generation, and broadcasts share
	// the sync coordinator so a committed decision and its ban/unban cannot be reordered
	// against a concurrent snapshot or unban broadcast.
	if _, err := h.decisionEvent.IngestEvent(ctx, h, c.serverID, ev); err != nil {
		h.sendAck(c, env.ID, false, ackCodeForError(err))
		return
	}
	h.sendAck(c, env.ID, true, "")
}

func (h *Hub) handleDecisionReport(c *agentConn, env protocol.Envelope) {
	var report protocol.DecisionReport
	if err := env.DecodePayload(&report); err != nil {
		h.logf("hub: decode decision report from %s: %v", c.serverID, err)
		return
	}
	if err := report.Validate(); err != nil {
		h.logf("hub: invalid decision report from %s: %v", c.serverID, err)
		return
	}
	ctx, cancel := h.contextWithTimeout()
	defer cancel()

	if _, err := h.decisionEvent.ReportDecision(ctx, h, c.serverID, report); err != nil {
		h.logf("hub: process decision report from %s: %v", c.serverID, err)
	}
}
