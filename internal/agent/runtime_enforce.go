package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/protocol"
)

// SweepExpired expires active ban decisions whose expires_at has passed,
// unbans IPs that no longer have any active decision, queues ban_expired events
// and emits expired decision reports. It returns the number of expired
// decisions processed.
func (r *Runtime) SweepExpired(ctx context.Context) (int, error) {
	var reports []protocol.DecisionReport
	count, err := r.sweepExpiredLocked(ctx, &reports)
	for _, report := range reports {
		r.sendDecision(ctx, report)
	}
	return count, err
}

func (r *Runtime) sweepExpiredLocked(ctx context.Context, reports *[]protocol.DecisionReport) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowMS()
	expired, err := r.store.RemoveExpiredDecisions(ctx, now)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, d := range expired {
		count++
		remaining, err := r.store.HasActiveDecisionForIP(ctx, d.IP, now)
		if err != nil {
			return count, err
		}
		if !remaining {
			if err := r.enforcer.Unban(ctx, d.IP); err != nil {
				return count, fmt.Errorf("agent: unban expired %s: %w", d.IP, err)
			}
			ev := protocol.Event{
				ID:         r.newID(),
				ServerID:   r.cfg.ServerID,
				TS:         now,
				Kind:       protocol.KindBanExpired,
				RuleID:     d.RuleID,
				IP:         d.IP,
				Scope:      d.Scope,
				Action:     protocol.ActionUnban,
				Reason:     "expired",
				DecisionID: d.ID,
			}
			if err := r.enqueueEvents(ctx, now, []protocol.Event{ev}); err != nil {
				return count, err
			}
		} else {
			// Another active decision still covers the IP; make sure the
			// Enforcer timeout matches the longest remaining decision.
			if err := r.refreshBanLocked(ctx, d.IP, now); err != nil {
				return count, fmt.Errorf("agent: refresh ban for %s: %w", d.IP, err)
			}
		}
		*reports = append(*reports, protocol.DecisionReport{
			DecisionID: d.ID,
			IP:         d.IP,
			Action:     protocol.ActionUnban,
			State:      protocol.StateExpired,
			Reason:     "expired",
			TS:         now,
		})
	}
	return count, nil
}

// maxActiveExpiryLocked returns the latest expires_at among active, unexpired
// ban decisions for ip.
func (r *Runtime) maxActiveExpiryLocked(ctx context.Context, ip string, now int64) (int64, error) {
	active, err := r.store.ActiveDecisions(ctx, now)
	if err != nil {
		return 0, err
	}
	var maxExpiry int64
	for _, d := range active {
		if d.IP == ip && d.ExpiresAt > maxExpiry {
			maxExpiry = d.ExpiresAt
		}
	}
	return maxExpiry, nil
}

// refreshBanLocked sets the Enforcer timeout for ip to the longest remaining
// active decision (the effective ban union). Protected IPs are never banned;
// a stale enforcer entry for one is removed instead.
func (r *Runtime) refreshBanLocked(ctx context.Context, ip string, now int64) error {
	maxExpiry, err := r.maxActiveExpiryLocked(ctx, ip, now)
	if err != nil {
		return err
	}
	if maxExpiry <= now {
		return nil
	}
	if _, blocked := r.whitelist.Match(ip); blocked {
		return r.enforcer.Unban(ctx, ip)
	}
	err = r.enforcer.Ban(ctx, ip, time.Duration(maxExpiry-now)*time.Millisecond)
	if errors.Is(err, enforcer.ErrProtectedIP) {
		// Never leave a protected address in the firewall even if an older
		// decision or corrupted set entry already contains it.
		r.logf("refuse to ban protected ip %s: %v", ip, err)
		return r.enforcer.Unban(ctx, ip)
	}
	return err
}

// handleBan applies a center-issued ban, rejecting any address protected by
// the merged whitelist without writing to the Enforcer.
func (r *Runtime) handleBan(ctx context.Context, b protocol.Ban, serverID string) error {
	if err := b.Validate(); err != nil {
		return err
	}
	var report *protocol.DecisionReport
	err := func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		now := r.nowMS()
		if hit, blocked := r.whitelist.Match(b.IP); blocked {
			reason := "whitelist:" + hit.Reason
			ev := protocol.Event{
				ID:         r.newID(),
				ServerID:   r.cfg.ServerID,
				TS:         now,
				Kind:       protocol.KindBanRejectedWhitelist,
				RuleID:     b.RuleID,
				IP:         b.IP,
				Scope:      b.Scope,
				Action:     protocol.ActionBan,
				Reason:     reason,
				DecisionID: b.DecisionID,
			}
			if err := r.enqueueEvents(ctx, now, []protocol.Event{ev}); err != nil {
				return err
			}
			report = &protocol.DecisionReport{
				DecisionID: b.DecisionID,
				IP:         b.IP,
				Action:     protocol.ActionBan,
				State:      protocol.StateRejectedWhitelist,
				Reason:     reason,
				TS:         now,
			}
			return nil
		}
		if b.ExpiresAt <= now {
			return nil
		}
		if serverID == "" {
			serverID = r.cfg.ServerID
		}
		d := protocol.Decision{
			ID:              b.DecisionID,
			Scope:           b.Scope,
			ServerID:        serverID,
			IP:              b.IP,
			Action:          protocol.ActionBan,
			RuleID:          b.RuleID,
			Reason:          b.Reason,
			DurationSeconds: b.DurationSeconds,
			ExpiresAt:       b.ExpiresAt,
			Status:          protocol.StatusActive,
			Source:          protocol.SourceCenter,
			CreatedBy:       "center",
			CreatedAt:       now,
		}
		if err := r.store.UpsertDecision(ctx, d); err != nil {
			return fmt.Errorf("agent: persist center decision %q: %w", b.DecisionID, err)
		}
		if err := r.refreshBanLocked(ctx, b.IP, now); err != nil {
			return fmt.Errorf("agent: center ban %s: %w", b.IP, err)
		}
		report = &protocol.DecisionReport{
			DecisionID: b.DecisionID,
			IP:         b.IP,
			Action:     protocol.ActionBan,
			State:      protocol.StateApplied,
			Reason:     b.Reason,
			TS:         now,
		}
		return nil
	}()
	if err != nil {
		return err
	}
	if report != nil {
		r.sendDecision(ctx, *report)
	}
	return nil
}

// handleUnban deletes the center decision for u.DecisionID and, when the IP no
// longer has any active decision, unbans it and emits ban_removed. Unknown or
// already-deleted IDs are idempotent no-ops.
func (r *Runtime) handleUnban(ctx context.Context, u protocol.Unban) error {
	if err := u.Validate(); err != nil {
		return err
	}
	var report *protocol.DecisionReport
	err := func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		now := r.nowMS()
		d, err := r.store.GetDecision(ctx, u.DecisionID)
		if errors.Is(err, state.ErrDecisionNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := r.store.DeleteDecision(ctx, d.ID); err != nil {
			return err
		}
		remaining, err := r.store.HasActiveDecisionForIP(ctx, d.IP, now)
		if err != nil {
			return err
		}
		if remaining {
			if err := r.refreshBanLocked(ctx, d.IP, now); err != nil {
				return fmt.Errorf("agent: refresh ban for %s: %w", d.IP, err)
			}
			return nil
		}
		if err := r.enforcer.Unban(ctx, d.IP); err != nil {
			return fmt.Errorf("agent: unban %s: %w", d.IP, err)
		}
		ev := protocol.Event{
			ID:         r.newID(),
			ServerID:   r.cfg.ServerID,
			TS:         now,
			Kind:       protocol.KindBanRemoved,
			RuleID:     d.RuleID,
			IP:         d.IP,
			Scope:      d.Scope,
			Action:     protocol.ActionUnban,
			Reason:     u.Reason,
			DecisionID: d.ID,
		}
		if err := r.enqueueEvents(ctx, now, []protocol.Event{ev}); err != nil {
			return err
		}
		report = &protocol.DecisionReport{
			DecisionID: d.ID,
			IP:         d.IP,
			Action:     protocol.ActionUnban,
			State:      protocol.StateRemoved,
			Reason:     u.Reason,
			TS:         now,
		}
		return nil
	}()
	if err != nil {
		return err
	}
	if report != nil {
		r.sendDecision(ctx, *report)
	}
	return nil
}
