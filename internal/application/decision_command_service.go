package application

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

// DecisionTransport is the narrow agent transport port used by decision
// command and policy publish orchestration. *hub.Hub implements it. Callers
// must hold the shared SyncCoordinator while invoking these primitives so
// transactions, snapshot reads, broadcasts, and enqueueing stay ordered.
type DecisionTransport interface {
	// SyncedServers returns the server ids of online connections that
	// completed the hello -> report_state -> sync_done handshake.
	SyncedServers() []string
	// BroadcastReliable enqueues a reliable message to all synced connections
	// for global scope or to serverID's synced connection for local scope.
	// Transport-level build or enqueue failures are logged and not returned.
	BroadcastReliable(scope, serverID, messageType string, payload any)
	// BroadcastReliableExcept behaves like BroadcastReliable while skipping
	// the synced connection identified by exceptServerID.
	BroadcastReliableExcept(scope, serverID, exceptServerID, messageType string, payload any)
	// SendReliable enqueues an already built reliable envelope on serverID's
	// synced connection and returns an error when delivery cannot be queued.
	SendReliable(serverID string, env protocol.Envelope) error
}

// DecisionCommandService owns the manual center ban and unban commands,
// including their broadcast orchestration, under the shared SyncCoordinator
// serial domain. Decision writes stay in DecisionService.
type DecisionCommandService struct {
	decisions *DecisionService
	transport DecisionTransport
	coord     *SyncCoordinator
}

// NewDecisionCommandService constructs a DecisionCommandService. A nil
// coordinator runs commands without locking, matching SyncCoordinator.
func NewDecisionCommandService(decisions *DecisionService, transport DecisionTransport, coordinator *SyncCoordinator) *DecisionCommandService {
	if isnil.IsNil(transport) {
		transport = nil
	}
	return &DecisionCommandService{
		decisions: decisions,
		transport: transport,
		coord:     coordinator,
	}
}

func mapDecisionCommandError(message string, err error) error {
	if err == nil {
		return nil
	}
	code := apperr.Code(err)
	if code == protocol.ErrCodeInternal || code == protocol.ErrCodeSQLiteBusy || IsSQLiteBusy(err) {
		if IsSQLiteBusy(err) {
			code = protocol.ErrCodeSQLiteBusy
		}
		return &apperr.Error{Code: code, Message: message, Cause: err}
	}
	return err
}

// BanFromDecision converts a decision into the ban payload broadcast to agents.
func BanFromDecision(d protocol.Decision) protocol.Ban {
	return protocol.Ban{
		DecisionID:      d.ID,
		IP:              d.IP,
		Scope:           d.Scope,
		RuleID:          d.RuleID,
		Reason:          d.Reason,
		DurationSeconds: d.DurationSeconds,
		ExpiresAt:       d.ExpiresAt,
	}
}

func (s *DecisionCommandService) broadcast(scope, serverID, messageType string, payload any) {
	if s == nil || s.transport == nil {
		return
	}
	s.transport.BroadcastReliable(scope, serverID, messageType, payload)
}

// Ban creates a manual center decision (local to one server or global) and
// dispatches a ban message to the relevant online synced agents. Loopback and
// global whitelist addresses are rejected with WHITELIST_PROTECTED.
func (s *DecisionCommandService) Ban(ctx context.Context, req ManualBanInput) (protocol.Decision, error) {
	if s == nil || s.decisions == nil {
		return protocol.Decision{}, internalError(errors.New("application: decision service is not configured"))
	}
	var created protocol.Decision
	err := s.coord.WithLock(func() error {
		decision, err := s.decisions.CreateManualBan(ctx, req)
		if err != nil {
			return mapDecisionCommandError("create decision", err)
		}
		s.broadcast(decision.Scope, decision.ServerID, protocol.TypeBan, BanFromDecision(decision))
		created = decision
		return nil
	})
	if err != nil {
		return protocol.Decision{}, err
	}
	return created, nil
}

// Unban marks a decision removed and broadcasts an unban to the relevant
// online synced agents. Offline agents reconcile the removal from the next
// policy snapshot's active_center_decision_ids. Unbanning an already removed or
// expired decision is idempotent.
func (s *DecisionCommandService) Unban(ctx context.Context, decisionID, actor string) (protocol.Decision, error) {
	if s == nil || s.decisions == nil {
		return protocol.Decision{}, internalError(errors.New("application: decision service is not configured"))
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "center"
	}

	var result protocol.Decision
	err := s.coord.WithLock(func() error {
		res, err := s.decisions.Unban(ctx, decisionID, actor)
		if err != nil {
			return mapDecisionCommandError("remove decision", err)
		}
		if res.Broadcast {
			s.broadcast(res.Decision.Scope, res.Decision.ServerID, protocol.TypeUnban, protocol.Unban{
				DecisionID: res.Decision.ID,
				IP:         res.Decision.IP,
				Reason:     "unbanned by " + actor,
			})
		}
		result = res.Decision
		return nil
	})
	if err != nil {
		return protocol.Decision{}, err
	}
	return result, nil
}
