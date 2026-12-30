package application

import (
	"context"
	"github.com/fugare/fugare/internal/isnil"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

// ErrDryrunTimeout is returned when a dryrun request times out. It is a
// distinct internal-coded sentinel so callers can tell it apart from generic
// INTERNAL errors.
var ErrDryrunTimeout error = apperr.Sentinel(protocol.ErrCodeInternal, "hub: dryrun request timed out")

// DryrunRequestHandle is the pending request state returned by a
// DryrunTransport. Results receives the correlated dryrun_result; Closed is
// closed when the target connection closes; Cancel releases the pending
// request association and must be called when the caller stops waiting.
type DryrunRequestHandle struct {
	Results <-chan protocol.DryrunResult
	Closed  <-chan struct{}
	Cancel  func()
}

// DryrunTransport is the narrow agent transport port used by the dryrun
// request service. *hub.Hub implements it. SendDryrunRequest resolves the
// online, handshake-complete connection for serverID, registers requestID in
// the pending request table, and enqueues the dryrun envelope. It returns
// apperr.ErrAgentOffline when no active synced connection can accept the
// request.
type DryrunTransport interface {
	SendDryrunRequest(serverID string, req protocol.DryrunRequest) (DryrunRequestHandle, error)
}

// DryrunService owns online dryrun request orchestration: request validation,
// online synced connection dispatch through the transport port, timeout and
// context cancellation, and offline/timeout error mapping.
type DryrunService struct {
	transport DryrunTransport
}

// NewDryrunService constructs a DryrunService over transport. A nil transport
// makes online dryruns return apperr.ErrAgentOffline.
func NewDryrunService(transport DryrunTransport) *DryrunService {
	if isnil.IsNil(transport) {
		transport = nil
	}
	return &DryrunService{transport: transport}
}

// RequestDryrun relays a dryrun request to the online, handshake-complete
// agent for serverID and waits for the matching dryrun_result. It returns
// apperr.ErrAgentOffline when the agent has no active synced WebSocket
// connection and ErrDryrunTimeout on timeout.
func (s *DryrunService) RequestDryrun(ctx context.Context, serverID, draftID string, rule protocol.Rule, timeout time.Duration) (protocol.DryrunResult, error) {
	serverID = strings.TrimSpace(serverID)
	draftID = strings.TrimSpace(draftID)
	if serverID == "" {
		return protocol.DryrunResult{}, validationErrorf("server_id is required")
	}
	if draftID == "" {
		return protocol.DryrunResult{}, validationErrorf("draft_id is required")
	}
	if err := rule.Validate(); err != nil {
		return protocol.DryrunResult{}, validationErrorf("dryrun rule: %v", err)
	}
	if timeout <= 0 {
		timeout = protocol.DefaultDryrunTimeout
	}

	req := protocol.DryrunRequest{
		RequestID: protocol.NewID(),
		DraftID:   draftID,
		Rule:      rule,
		MaxLines:  protocol.MaxDryrunLines,
	}
	if err := req.Validate(); err != nil {
		return protocol.DryrunResult{}, validationError(err)
	}
	if s == nil || s.transport == nil {
		return protocol.DryrunResult{}, apperr.ErrAgentOffline
	}
	handle, err := s.transport.SendDryrunRequest(serverID, req)
	if err != nil {
		return protocol.DryrunResult{}, err
	}
	if handle.Cancel != nil {
		defer handle.Cancel()
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-handle.Results:
		return res, nil
	case <-timer.C:
		return protocol.DryrunResult{}, ErrDryrunTimeout
	case <-ctx.Done():
		return protocol.DryrunResult{}, ctx.Err()
	case <-handle.Closed:
		select {
		case res := <-handle.Results:
			return res, nil
		default:
			return protocol.DryrunResult{}, apperr.ErrAgentOffline
		}
	}
}
