package application

import (
	"context"
	"errors"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// ServerSyncSnapshot is the ordered payload set delivered after sync_done:
// the policy snapshot followed by the active center bans and then the desired
// log source config for agents that support it.
type ServerSyncSnapshot struct {
	Snapshot   protocol.PolicySnapshot
	Bans       []protocol.Decision
	LogSources *protocol.LogSourcesConfig
}

// serverSyncReader is the narrow store surface needed to assemble a sync
// snapshot. *store.Store implements it; tests can inject an ordered fake.
type serverSyncReader interface {
	PolicySnapshot(ctx context.Context, serverID string, nowMS int64) (protocol.PolicySnapshot, error)
	ListActiveCenterDecisions(ctx context.Context, serverID string, nowMS int64) ([]protocol.Decision, error)
	GetServer(ctx context.Context, serverID string) (store.Server, error)
}

// ServerSyncService assembles policy snapshots and the ordered sync_done
// delivery data (policy snapshot, active center bans, log sources).
type ServerSyncService struct {
	serviceBase
	reader serverSyncReader
}

// NewServerSyncService constructs a ServerSyncService. logger may be nil.
func NewServerSyncService(st *store.Store, logger Logger) *ServerSyncService {
	svc := &ServerSyncService{serviceBase: newServiceBase(st, logger)}
	if st != nil {
		svc.reader = st
	}
	return svc
}

func (s *ServerSyncService) configuredReader() (serverSyncReader, error) {
	if s == nil || s.reader == nil {
		return nil, internalError(errors.New("application: store is not configured"))
	}
	return s.reader, nil
}

// PolicySnapshot assembles the policy snapshot for serverID at nowMS.
func (s *ServerSyncService) PolicySnapshot(ctx context.Context, serverID string, nowMS int64) (protocol.PolicySnapshot, error) {
	reader, err := s.configuredReader()
	if err != nil {
		return protocol.PolicySnapshot{}, err
	}
	snap, err := reader.PolicySnapshot(ctx, serverID, nowMS)
	if err != nil {
		return protocol.PolicySnapshot{}, mapStoreError(err)
	}
	return snap, nil
}

// ActiveCenterDecisions returns every active, unexpired center decision
// relevant to serverID in deterministic order.
func (s *ServerSyncService) ActiveCenterDecisions(ctx context.Context, serverID string, nowMS int64) ([]protocol.Decision, error) {
	reader, err := s.configuredReader()
	if err != nil {
		return nil, err
	}
	decisions, err := reader.ListActiveCenterDecisions(ctx, serverID, nowMS)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return decisions, nil
}

// LoadSyncSnapshot reads the sync_done delivery data in order: policy snapshot
// first, then active center decisions, then the server's log source config.
// Snapshot or active-decision read failures are returned so the caller closes
// the connection (fail closed). Missing/invalid log source config is
// non-fatal and simply omits LogSources, matching the previous delivery rules.
func (s *ServerSyncService) LoadSyncSnapshot(ctx context.Context, serverID string, nowMS int64) (ServerSyncSnapshot, error) {
	snap, err := s.PolicySnapshot(ctx, serverID, nowMS)
	if err != nil {
		return ServerSyncSnapshot{}, err
	}
	decisions, err := s.ActiveCenterDecisions(ctx, serverID, nowMS)
	if err != nil {
		return ServerSyncSnapshot{}, err
	}
	bans := make([]protocol.Decision, 0, len(decisions))
	for _, d := range decisions {
		// Local rule decisions are owned and persisted by the agent itself.
		// The active ID set in the snapshot still carries them so the agent
		// keeps them across reconnect, but resending a center ban would
		// overwrite their source=agent_rule with source=center.
		if d.Scope == protocol.ScopeLocal && d.Source == protocol.SourceAgentRule {
			continue
		}
		bans = append(bans, d)
	}
	out := ServerSyncSnapshot{Snapshot: snap, Bans: bans}

	reader, err := s.configuredReader()
	if err != nil {
		return out, nil
	}
	srv, err := reader.GetServer(ctx, serverID)
	if err != nil {
		s.logf("application: load server for log sources %s: %v", serverID, err)
		return out, nil
	}
	if !srv.LogSourcesSupported || srv.LogSourcesDesiredRevision <= 0 {
		return out, nil
	}
	cfg := protocol.LogSourcesConfig{
		Revision: srv.LogSourcesDesiredRevision,
		Sources:  srv.LogSourcesDesired,
	}
	if err := cfg.Validate(); err != nil {
		s.logf("application: invalid log sources for %s: %v", serverID, err)
		return out, nil
	}
	out.LogSources = &cfg
	return out, nil
}
