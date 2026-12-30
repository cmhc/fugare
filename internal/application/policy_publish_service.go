package application

import (
	"context"
	"errors"
	"fmt"
	"github.com/fugare/fugare/internal/isnil"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

// PolicySnapshotReader builds per-server policy snapshots for publication.
type PolicySnapshotReader interface {
	PolicySnapshot(ctx context.Context, serverID string, nowMS int64) (protocol.PolicySnapshot, error)
}

// PolicyPublishService owns policy publication: it revokes active decisions
// whose IP became whitelist-protected, broadcasts their unbans, increments the
// policy revision, builds per-server snapshots, and enqueues them reliably to
// every online synced agent, all inside the shared SyncCoordinator domain.
type PolicyPublishService struct {
	serviceBase
	decisions *DecisionService
	snapshots PolicySnapshotReader
	transport DecisionTransport
	coord     *SyncCoordinator
	clock     func() int64
}

// NewPolicyPublishService constructs a PolicyPublishService. A nil clock
// defaults to protocol.NowMS and a nil logger defaults to log.Default().
func NewPolicyPublishService(decisions *DecisionService, snapshots PolicySnapshotReader, transport DecisionTransport, coordinator *SyncCoordinator, clock func() int64, logger Logger) *PolicyPublishService {
	if clock == nil {
		clock = protocol.NowMS
	}
	if isnil.IsNil(snapshots) {
		snapshots = nil
	}
	if isnil.IsNil(transport) {
		transport = nil
	}
	if isnil.IsNil(logger) {
		logger = nil
	}
	return &PolicyPublishService{
		serviceBase: newServiceBase(nil, logger),
		decisions:   decisions,
		snapshots:   snapshots,
		transport:   transport,
		coord:       coordinator,
		clock:       clock,
	}
}

func publishPolicyError(deliveryErrs []error) error {
	cause := errors.Join(deliveryErrs...)
	code := protocol.ErrCodeInternal
	if protocol.IsValidationError(cause) {
		code = protocol.ErrCodeValidationError
	} else if apperr.Code(cause) == protocol.ErrCodeSQLiteBusy || IsSQLiteBusy(cause) {
		code = protocol.ErrCodeSQLiteBusy
	}
	return &apperr.Error{Code: code, Message: "publish policy", Cause: cause}
}

// PublishPolicy atomically increments the stored policy revision and
// broadcasts a fresh policy snapshot (with server-specific active center
// decision ids) to every online synced agent. Active decisions whose IP is
// protected by the current global whitelist are revoked and their unbans
// broadcast before the new snapshot is built, so active_center_decision_ids
// never advertises a protected IP. When no agent is online synced the revision
// still increments and nothing is enqueued.
func (s *PolicyPublishService) PublishPolicy(ctx context.Context) error {
	if s == nil {
		return errors.New("application: nil receiver")
	}
	if s.decisions == nil {
		return internalError(errors.New("application: decision service is not configured"))
	}
	return s.coord.WithLock(func() error {
		prepared, err := s.decisions.PreparePolicyPublish(ctx)
		if err != nil {
			return mapDecisionCommandError("prepare policy publish", err)
		}
		for _, d := range prepared.Revoked {
			unban := protocol.Unban{
				DecisionID: d.ID,
				IP:         d.IP,
				Reason:     "whitelist_protected",
			}
			if s.transport != nil {
				s.transport.BroadcastReliable(d.Scope, d.ServerID, protocol.TypeUnban, unban)
			}
		}
		if s.transport == nil {
			return nil
		}
		targets := s.transport.SyncedServers()
		if len(targets) == 0 {
			return nil
		}
		if s.snapshots == nil {
			return internalError(errors.New("application: policy snapshot reader is not configured"))
		}
		now := s.clock()
		var deliveryErrs []error
		for _, serverID := range targets {
			snap, err := s.snapshots.PolicySnapshot(ctx, serverID, now)
			if err != nil {
				s.logf("application: build policy snapshot for %s: %v", serverID, err)
				deliveryErrs = append(deliveryErrs, fmt.Errorf("snapshot for %s: %w", serverID, err))
				continue
			}
			env, err := protocol.NewEnvelope(protocol.TypePolicySnapshot, protocol.NewID(), serverID, now, snap)
			if err != nil {
				s.logf("application: build policy snapshot envelope for %s: %v", serverID, err)
				deliveryErrs = append(deliveryErrs, fmt.Errorf("snapshot envelope for %s: %w", serverID, err))
				continue
			}
			if err := s.transport.SendReliable(serverID, env); err != nil {
				s.logf("application: enqueue policy snapshot for %s: %v", serverID, err)
				deliveryErrs = append(deliveryErrs, fmt.Errorf("enqueue snapshot for %s: %w", serverID, err))
			}
		}
		if len(deliveryErrs) > 0 {
			return publishPolicyError(deliveryErrs)
		}
		return nil
	})
}
