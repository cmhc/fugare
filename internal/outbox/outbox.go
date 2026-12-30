// Package outbox owns durable post-commit publish delivery: immediate publish
// helpers used by application services and the background retry dispatcher.
// Deliveries are coordinated through row-level leases in the store so the same
// outbox row is never delivered by two publishers at once, and duplicate
// pending tasks of the same kind/server are coalesced into one publish.
package outbox

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const (
	// DefaultRetryInterval is how often the dispatcher retries pending entries.
	DefaultRetryInterval = 5 * time.Second
	// DefaultDeliveryTimeout bounds one publish attempt.
	DefaultDeliveryTimeout = 10 * time.Second
	// DefaultBatchSize is the maximum number of pending entries drained per tick.
	DefaultBatchSize = 100
	// ClaimLease is how long a claimed row stays owned by one publisher. It is
	// longer than DefaultDeliveryTimeout so a healthy publisher finishes before
	// another worker can claim the same row; after a crash the lease expires and
	// the dispatcher retries.
	ClaimLease = time.Minute
)

var errPublisherMissing = errors.New("outbox: publisher is not configured")

// PolicyPublisher publishes a fresh policy snapshot.
type PolicyPublisher interface {
	PublishPolicy(ctx context.Context) error
}

// LogSourcePublisher publishes a server's desired log source config.
type LogSourcePublisher interface {
	PublishLogSources(ctx context.Context, serverID string) error
}

// Logger is the minimal logging interface used for delivery diagnostics.
type Logger interface {
	Printf(format string, args ...any)
}

// PublishPolicyOnce attempts immediate delivery of one committed policy task.
// It first leases the outbox row; if another publisher (the dispatcher) already
// owns it, this call does nothing. On failure the lease is released so the
// dispatcher retries on its next tick; on success the row is acknowledged.
func PublishPolicyOnce(ctx context.Context, st *store.Store, outboxID int64, publisher PolicyPublisher, logger Logger, reason string) {
	if st == nil || outboxID <= 0 || isnil.IsNil(publisher) {
		return
	}
	leaseUntil, claimed := claim(ctx, st, outboxID, logger)
	if !claimed {
		return
	}
	if err := publisher.PublishPolicy(ctx); err != nil {
		logf(logger, "outbox: publish policy after %s: %v", reason, err)
		releaseClaim(ctx, st, outboxID, leaseUntil, logger)
		return
	}
	acknowledge(ctx, st, outboxID, leaseUntil, logger)
}

// PublishLogSourcesOnce attempts immediate delivery of one committed log
// source task for serverID with the same lease contract as PublishPolicyOnce.
func PublishLogSourcesOnce(ctx context.Context, st *store.Store, outboxID int64, publisher LogSourcePublisher, logger Logger, serverID string) {
	if st == nil || outboxID <= 0 || isnil.IsNil(publisher) {
		return
	}
	leaseUntil, claimed := claim(ctx, st, outboxID, logger)
	if !claimed {
		return
	}
	if err := publisher.PublishLogSources(ctx, serverID); err != nil {
		logf(logger, "outbox: publish log sources for %q: %v", serverID, err)
		releaseClaim(ctx, st, outboxID, leaseUntil, logger)
		return
	}
	acknowledge(ctx, st, outboxID, leaseUntil, logger)
}

func claim(ctx context.Context, st *store.Store, id int64, logger Logger) (int64, bool) {
	now := protocol.NowMS()
	leaseUntil := now + ClaimLease.Milliseconds()
	claimed, err := st.ClaimOutbox(ctx, id, now, leaseUntil)
	if err != nil {
		logf(logger, "outbox: claim %d: %v", id, err)
		return 0, false
	}
	return leaseUntil, claimed
}

func releaseClaim(ctx context.Context, st *store.Store, id, leaseUntil int64, logger Logger) {
	if err := st.ReleaseOutboxClaim(context.WithoutCancel(ctx), id, leaseUntil); err != nil {
		logf(logger, "outbox: release claim %d: %v", id, err)
	}
}

func acknowledge(ctx context.Context, st *store.Store, id, leaseUntil int64, logger Logger) {
	if err := st.DeleteOutboxClaimed(context.WithoutCancel(ctx), id, leaseUntil); err != nil {
		logf(logger, "outbox: acknowledge %d: %v", id, err)
	}
}

// Dispatcher delivers durable post-commit publish tasks. Application services
// attempt immediate delivery after commit and acknowledge the entry on success;
// entries left pending are retried here until delivery succeeds.
type Dispatcher struct {
	Store           *store.Store
	Policy          PolicyPublisher
	LogSources      LogSourcePublisher
	Logger          Logger
	RetryInterval   time.Duration
	DeliveryTimeout time.Duration
	BatchSize       int
}

// NewDispatcher constructs a Dispatcher with production defaults for
// zero-valued timing fields.
func NewDispatcher(st *store.Store, policy PolicyPublisher, logSources LogSourcePublisher, logger Logger) *Dispatcher {
	if isnil.IsNil(policy) {
		policy = nil
	}
	if isnil.IsNil(logSources) {
		logSources = nil
	}
	if isnil.IsNil(logger) {
		logger = nil
	}
	return &Dispatcher{
		Store:           st,
		Policy:          policy,
		LogSources:      logSources,
		Logger:          logger,
		RetryInterval:   DefaultRetryInterval,
		DeliveryTimeout: DefaultDeliveryTimeout,
		BatchSize:       DefaultBatchSize,
	}
}

// Run drains pending entries immediately and then on every RetryInterval tick
// until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	d.Drain(ctx)
	interval := d.RetryInterval
	if interval <= 0 {
		interval = DefaultRetryInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.Drain(ctx)
		}
	}
}

type taskKey struct {
	kind     string
	serverID string
}

// Drain processes one batch of claimable entries. Entries with the same
// kind/server_id are claimed together and delivered once, so a backlog of
// duplicate policy rows causes one publish rather than one per row. Each
// claimed row is deleted only after successful delivery; failed groups release
// their leases so the next tick retries them.
func (d *Dispatcher) Drain(ctx context.Context) {
	if d == nil || d.Store == nil {
		return
	}
	batchSize := d.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	nowMS := protocol.NowMS()
	entries, err := d.Store.ListClaimableOutbox(ctx, nowMS, batchSize)
	if err != nil {
		if ctx.Err() == nil {
			d.logf("outbox: list outbox: %v", err)
		}
		return
	}

	groups := make(map[taskKey][]store.OutboxEntry)
	order := make([]taskKey, 0)
	for _, entry := range entries {
		key := taskKey{kind: entry.Kind, serverID: entry.ServerID}
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], entry)
	}

	for _, key := range order {
		if ctx.Err() != nil {
			return
		}
		claimed := d.claimGroup(ctx, groups[key])
		if len(claimed) == 0 {
			continue
		}
		if err := d.deliver(ctx, key); err != nil {
			d.logf("outbox: deliver %s %s: %v", key.kind, key.serverID, err)
			for _, item := range claimed {
				releaseClaim(ctx, d.Store, item.entry.ID, item.leaseUntil, d.Logger)
			}
			continue
		}
		for _, item := range claimed {
			acknowledge(ctx, d.Store, item.entry.ID, item.leaseUntil, d.Logger)
		}
	}
}

type claimedEntry struct {
	entry      store.OutboxEntry
	leaseUntil int64
}

func (d *Dispatcher) claimGroup(ctx context.Context, entries []store.OutboxEntry) []claimedEntry {
	nowMS := protocol.NowMS()
	leaseUntil := nowMS + ClaimLease.Milliseconds()
	claimed := make([]claimedEntry, 0, len(entries))
	for _, entry := range entries {
		ok, err := d.Store.ClaimOutbox(ctx, entry.ID, nowMS, leaseUntil)
		if err != nil {
			d.logf("outbox: claim %d: %v", entry.ID, err)
			continue
		}
		if !ok {
			continue
		}
		claimed = append(claimed, claimedEntry{entry: entry, leaseUntil: leaseUntil})
	}
	return claimed
}

func (d *Dispatcher) deliver(ctx context.Context, key taskKey) error {
	timeout := d.DeliveryTimeout
	if timeout <= 0 {
		timeout = DefaultDeliveryTimeout
	}
	itemCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch key.kind {
	case store.OutboxKindPolicy:
		if isnil.IsNil(d.Policy) {
			return errPublisherMissing
		}
		return d.Policy.PublishPolicy(itemCtx)
	case store.OutboxKindLogSources:
		if isnil.IsNil(d.LogSources) {
			return errPublisherMissing
		}
		return d.LogSources.PublishLogSources(itemCtx, key.serverID)
	default:
		d.logf("outbox: dropping unknown outbox kind %q", key.kind)
		return nil
	}
}

func (d *Dispatcher) logf(format string, args ...any) {
	logf(d.Logger, format, args...)
}

func logf(logger Logger, format string, args ...any) {
	if isnil.IsNil(logger) {
		logger = log.Default()
	}
	logger.Printf(format, args...)
}
