package application

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"

	"github.com/fugare/fugare/internal/protocol"
)

// DecisionEventService orchestrates agent event ingestion and decision reports
// inside the shared SyncCoordinator domain, applying the broadcast side effects
// returned by DecisionService through the transport port. Hub handlers call
// these methods and only deal with envelope transport and acks.
type DecisionEventService struct {
	decisions *DecisionService
	coord     *SyncCoordinator
}

// NewDecisionEventService constructs a DecisionEventService.
func NewDecisionEventService(decisions *DecisionService, coordinator *SyncCoordinator) *DecisionEventService {
	return &DecisionEventService{decisions: decisions, coord: coordinator}
}

func applyDecisionEffect(transport DecisionTransport, effect *Effect, reporterServerID string) {
	if effect == nil || isnil.IsNil(transport) {
		return
	}
	switch effect.Kind {
	case EffectBroadcastBan:
		transport.BroadcastReliable(protocol.ScopeGlobal, "", protocol.TypeBan, BanFromDecision(effect.Decision))
	case EffectBroadcastUnbanExceptReporter:
		if effect.Decision.Scope != protocol.ScopeGlobal {
			return
		}
		reporter := effect.ReporterServerID
		if reporter == "" {
			reporter = reporterServerID
		}
		transport.BroadcastReliableExcept(protocol.ScopeGlobal, "", reporter, protocol.TypeUnban, protocol.Unban{
			DecisionID: effect.Decision.ID,
			IP:         effect.Decision.IP,
			Reason:     "ban rejected by whitelist: " + effect.Reason,
		})
	}
}

// IngestEvent records an agent event and broadcasts its ban/unban side effect
// while holding the shared sync coordinator.
func (s *DecisionEventService) IngestEvent(ctx context.Context, transport DecisionTransport, serverID string, ev protocol.Event) (EventResult, error) {
	if s == nil || s.decisions == nil {
		return EventResult{}, internalError(errors.New("application: decision service is not configured"))
	}
	var result EventResult
	err := s.coord.WithLock(func() error {
		res, err := s.decisions.IngestEvent(ctx, serverID, ev)
		if err != nil {
			return err
		}
		applyDecisionEffect(transport, res.Effect, serverID)
		result = res
		return nil
	})
	if err != nil {
		return EventResult{}, err
	}
	return result, nil
}

// ReportDecision applies an agent decision report and broadcasts its
// rejected-whitelist unban side effect while holding the shared sync
// coordinator.
func (s *DecisionEventService) ReportDecision(ctx context.Context, transport DecisionTransport, serverID string, report protocol.DecisionReport) (ReportResult, error) {
	if s == nil || s.decisions == nil {
		return ReportResult{}, internalError(errors.New("application: decision service is not configured"))
	}
	var result ReportResult
	err := s.coord.WithLock(func() error {
		res, err := s.decisions.ReportDecision(ctx, serverID, report)
		if err != nil {
			return err
		}
		applyDecisionEffect(transport, res.Effect, serverID)
		result = res
		return nil
	})
	if err != nil {
		return ReportResult{}, err
	}
	return result, nil
}
