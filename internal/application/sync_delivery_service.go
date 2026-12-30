package application

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"
	"log"

	"github.com/fugare/fugare/internal/protocol"
)

// SyncSnapshotLoader reads the ordered sync_done delivery data. *ServerSyncService
// implements it.
type SyncSnapshotLoader interface {
	LoadSyncSnapshot(ctx context.Context, serverID string, nowMS int64) (ServerSyncSnapshot, error)
}

// SyncDeliverySession is the narrow connection transport used while delivering
// the sync_done snapshot sequence. *hub.Hub's connection adapter implements it.
type SyncDeliverySession interface {
	// MarkSynced marks the connection synced and reports whether this call
	// transitioned it.
	MarkSynced() bool
	// SendReliable enqueues an already built reliable envelope on the
	// connection.
	SendReliable(env protocol.Envelope) error
	// Shutdown closes the connection after a fatal snapshot failure.
	Shutdown()
}

// SyncDeliveryService owns the sync_done consistency orchestration: acquiring
// the shared SyncCoordinator, marking the session synced, loading the ordered
// snapshot (policy snapshot, active center bans, log sources) and enqueueing
// them in that order.
type SyncDeliveryService struct {
	snapshots SyncSnapshotLoader
	coord     *SyncCoordinator
	clock     func() int64
	logger    Logger
}

// NewSyncDeliveryService constructs a SyncDeliveryService. A nil clock
// defaults to protocol.NowMS and a nil logger defaults to log.Default().
func NewSyncDeliveryService(snapshots SyncSnapshotLoader, coordinator *SyncCoordinator, clock func() int64, logger Logger) *SyncDeliveryService {
	if clock == nil {
		clock = protocol.NowMS
	}
	if isnil.IsNil(logger) {
		logger = log.Default()
	}
	if isnil.IsNil(snapshots) {
		snapshots = nil
	}
	return &SyncDeliveryService{
		snapshots: snapshots,
		coord:     coordinator,
		clock:     clock,
		logger:    logger,
	}
}

func (s *SyncDeliveryService) logf(format string, args ...any) {
	logger := s.logger
	if isnil.IsNil(logger) {
		logger = log.Default()
	}
	logger.Printf(format, args...)
}

// Deliver runs the sync_done delivery sequence for serverID. Snapshot read or
// build failures close the session (fail closed). Enqueue failures stop the
// sequence without closing it explicitly, matching the transport semantics.
func (s *SyncDeliveryService) Deliver(ctx context.Context, session SyncDeliverySession, serverID string) error {
	if s == nil || s.snapshots == nil {
		return internalError(errors.New("application: sync snapshot service is not configured"))
	}
	if isnil.IsNil(session) {
		return internalError(errors.New("application: sync delivery session is not configured"))
	}
	return s.coord.WithLock(func() error {
		if !session.MarkSynced() {
			return nil
		}
		now := s.clock()
		delivery, err := s.snapshots.LoadSyncSnapshot(ctx, serverID, now)
		if err != nil {
			s.logf("application: build sync snapshot for %s: %v", serverID, err)
			session.Shutdown()
			return err
		}
		snapEnv, err := protocol.NewEnvelope(protocol.TypePolicySnapshot, protocol.NewID(), serverID, now, delivery.Snapshot)
		if err != nil {
			s.logf("application: build snapshot envelope for %s: %v", serverID, err)
			session.Shutdown()
			return err
		}
		if err := session.SendReliable(snapEnv); err != nil {
			s.logf("application: enqueue snapshot for %s: %v", serverID, err)
			return err
		}
		for _, d := range delivery.Bans {
			banEnv, err := protocol.NewEnvelope(protocol.TypeBan, protocol.NewID(), serverID, now, BanFromDecision(d))
			if err != nil {
				s.logf("application: build ban envelope for %s: %v", serverID, err)
				continue
			}
			if err := session.SendReliable(banEnv); err != nil {
				s.logf("application: enqueue active ban for %s: %v", serverID, err)
				return err
			}
		}
		if delivery.LogSources == nil {
			return nil
		}
		logEnv, err := protocol.NewEnvelope(protocol.TypeLogSources, protocol.NewID(), serverID, now, *delivery.LogSources)
		if err != nil {
			s.logf("application: build log_sources envelope for %s: %v", serverID, err)
			return err
		}
		if err := session.SendReliable(logEnv); err != nil {
			s.logf("application: enqueue log_sources for %s: %v", serverID, err)
			return err
		}
		return nil
	})
}
