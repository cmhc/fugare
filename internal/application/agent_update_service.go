package application

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
)

// DefaultAgentUpdateTimeout bounds a center-requested agent self-update.
const DefaultAgentUpdateTimeout = 2 * time.Minute

// ErrAgentUpdateUnsupported is returned when the connected agent has not
// reported self-update capability.
var ErrAgentUpdateUnsupported = &apperr.Error{Code: protocol.ErrCodeConflict, Message: "agent does not support panel update; upgrade the agent manually once"}

// AgentUpdateServerReader loads the server record that carries the update
// capability flag. *ServerLifecycleService implements it.
type AgentUpdateServerReader interface {
	GetServer(ctx context.Context, serverID string) (Server, error)
}

// AgentUpdateRequestHandle is the pending request state returned by an
// AgentUpdateTransport. Results receives the correlated agent_update_result;
// Closed is closed when the target connection closes; Cancel releases the
// pending request association and must be called when the caller stops waiting.
type AgentUpdateRequestHandle struct {
	Results <-chan protocol.AgentUpdateResult
	Closed  <-chan struct{}
	Cancel  func()
}

// AgentUpdateTransport is the narrow agent transport port used by the agent
// update request service. *hub.Hub implements it. SendAgentUpdateRequest
// resolves the online, handshake-complete connection for serverID, registers
// requestID in the pending request table, and enqueues the reliable
// agent_update envelope. It returns apperr.ErrAgentOffline when no active
// synced connection can accept the request.
type AgentUpdateTransport interface {
	SendAgentUpdateRequest(serverID string, req protocol.AgentUpdateRequest) (AgentUpdateRequestHandle, error)
}

// AgentUpdateInput describes one manual agent self-update request. Actor and
// RemoteIP are recorded unchanged in the audit entry.
type AgentUpdateInput struct {
	ServerID string
	Timeout  time.Duration
	Actor    string
	RemoteIP string
}

// AgentUpdateService owns manual agent self-update orchestration: server
// capability check, request construction, online dispatch through the
// transport port, timeout and context cancellation, error mapping, and the
// post-result agent_update audit entry.
type AgentUpdateService struct {
	serviceBase
	servers   AgentUpdateServerReader
	transport AgentUpdateTransport
	audit     *AuditService
}

// NewAgentUpdateService constructs an AgentUpdateService. A nil transport
// makes an otherwise eligible request return apperr.ErrAgentOffline.
func NewAgentUpdateService(servers AgentUpdateServerReader, transport AgentUpdateTransport, auditor *AuditService, logger Logger) *AgentUpdateService {
	if isnil.IsNil(servers) {
		servers = nil
	}
	if isnil.IsNil(transport) {
		transport = nil
	}
	if isnil.IsNil(logger) {
		logger = nil
	}
	return &AgentUpdateService{
		serviceBase: newServiceBase(nil, logger),
		servers:     servers,
		transport:   transport,
		audit:       auditor,
	}
}

func agentUpdateTimeoutError() error {
	return &apperr.Error{Code: protocol.ErrCodeUpdateFailed, Message: "agent update timed out waiting for result"}
}

func agentUpdateAuditDetail(result protocol.AgentUpdateResult) string {
	detail := "status=" + result.Status
	if result.Message != "" {
		detail += " message=" + result.Message
	}
	return detail
}

// RequestAgentUpdate asks the online, sync-complete agent for input.ServerID to
// self-update and waits for its agent_update_result. It returns
// ErrAgentUpdateUnsupported when the server has not reported update
// capability, apperr.ErrAgentOffline when there is no active connection, and an
// UPDATE_FAILED error when no result arrives before timeout. A received result
// is audited as agent_update; audit failures are logged and never hide the
// result from the caller.
func (s *AgentUpdateService) RequestAgentUpdate(ctx context.Context, input AgentUpdateInput) (protocol.AgentUpdateResult, error) {
	serverID := strings.TrimSpace(input.ServerID)
	if serverID == "" {
		return protocol.AgentUpdateResult{}, validationErrorf("server_id is required")
	}
	timeout := input.Timeout
	if timeout <= 0 {
		timeout = DefaultAgentUpdateTimeout
	}
	if s == nil || s.servers == nil {
		return protocol.AgentUpdateResult{}, internalError(errors.New("application: agent update server reader is not configured"))
	}
	srv, err := s.servers.GetServer(ctx, serverID)
	if err != nil {
		if apperr.Code(err) == protocol.ErrCodeNotFound {
			return protocol.AgentUpdateResult{}, err
		}
		return protocol.AgentUpdateResult{}, apperr.New(protocol.ErrCodeInternal, "load server", err)
	}
	if !srv.AgentUpdateSupported {
		return protocol.AgentUpdateResult{}, ErrAgentUpdateUnsupported
	}

	req := protocol.AgentUpdateRequest{RequestID: protocol.NewID()}
	if err := req.Validate(); err != nil {
		return protocol.AgentUpdateResult{}, validationErrorf("%v", err)
	}
	if s.transport == nil {
		return protocol.AgentUpdateResult{}, apperr.ErrAgentOffline
	}
	handle, err := s.transport.SendAgentUpdateRequest(serverID, req)
	if err != nil {
		return protocol.AgentUpdateResult{}, err
	}
	if handle.Cancel != nil {
		defer handle.Cancel()
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var result protocol.AgentUpdateResult
	select {
	case result = <-handle.Results:
	case <-timer.C:
		return protocol.AgentUpdateResult{}, agentUpdateTimeoutError()
	case <-ctx.Done():
		return protocol.AgentUpdateResult{}, ctx.Err()
	case <-handle.Closed:
		select {
		case result = <-handle.Results:
		default:
			return protocol.AgentUpdateResult{}, apperr.ErrAgentOffline
		}
	}

	if s.audit != nil {
		if err := s.audit.Append(ctx, AuditEntry{
			Actor:      input.Actor,
			Action:     audit.AuditActionAgentUpdate,
			TargetType: audit.AuditTargetServer,
			TargetID:   serverID,
			Detail:     agentUpdateAuditDetail(result),
			RemoteIP:   input.RemoteIP,
		}); err != nil {
			s.logf("application: audit agent update: %v", err)
		}
	}
	return result, nil
}
