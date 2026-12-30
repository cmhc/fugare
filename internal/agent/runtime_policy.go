package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/protocol"
)

func (r *Runtime) buildWhitelist(global []string) *engine.WhitelistSet {
	return engine.NewWhitelistSet(engine.WhitelistConfig{
		GlobalWhitelist: global,
		LocalWhitelist:  r.cfg.LocalWhitelist,
		NetInfo:         r.cfg.NetInfo,
	})
}

func (r *Runtime) reapplyActiveDecisions(ctx context.Context) error {
	now := r.nowMS()
	active, err := r.store.ActiveDecisions(ctx, now)
	if err != nil {
		return fmt.Errorf("agent: list active decisions: %w", err)
	}
	for _, d := range active {
		if d.Action != protocol.ActionBan || d.Status != protocol.StatusActive {
			continue
		}
		if _, blocked := r.whitelist.Match(d.IP); blocked {
			continue
		}
		remaining := time.Duration(d.ExpiresAt-now) * time.Millisecond
		if remaining <= 0 {
			continue
		}
		if err := r.enforcer.Ban(ctx, d.IP, remaining); err != nil {
			if errors.Is(err, enforcer.ErrProtectedIP) {
				r.logf("skip protected ip %s while restoring bans: %v", d.IP, err)
				continue
			}
			return fmt.Errorf("agent: restore ban for %s: %w", d.IP, err)
		}
	}
	return nil
}

// markSyncBoundary records which active local agent_rule decisions have been
// confirmed by the center (their rule_match event received an ok=true ack,
// persisted in reported_decisions) at the point the offline event drain
// completes, before sync_done is sent. Only decisions in this boundary
// participate in missing-ID reconciliation from the following policy snapshot,
// so local bans created after reconnect while the snapshot is in flight are not
// mistaken for center-removed decisions, and local decisions whose rule_match
// event never reached the center (dropped by retention, queue eviction or a
// permanent ack error) are never reconciled away.
func (r *Runtime) markSyncBoundary(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.nowMS()
	active, err := r.store.ActiveDecisions(ctx, now)
	if err != nil {
		return fmt.Errorf("agent: list active decisions for sync boundary: %w", err)
	}
	reported, err := r.reportedDecisionSet(ctx)
	if err != nil {
		return err
	}
	boundary := make(map[string]struct{})
	for _, d := range active {
		if d.Scope != protocol.ScopeLocal || d.Source != protocol.SourceAgentRule {
			continue
		}
		if _, ok := reported[d.ID]; !ok {
			continue
		}
		boundary[d.ID] = struct{}{}
	}
	r.syncBoundary = boundary
	return nil
}

func (r *Runtime) reportedDecisionSet(ctx context.Context) (map[string]struct{}, error) {
	ids, err := r.store.ReportedDecisionIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("agent: list reported decisions: %w", err)
	}
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set, nil
}

// handlePolicySnapshot persists a policy snapshot, refreshes the rules and
// merged whitelist, clears pauses for changed rule versions and reconciles
// center-managed decisions against active_center_decision_ids.
func (r *Runtime) handlePolicySnapshot(ctx context.Context, snapshot protocol.PolicySnapshot) error {
	if err := snapshot.Validate(); err != nil {
		return err
	}
	var reports []protocol.DecisionReport
	err := func() error {
		r.mu.Lock()
		defer r.mu.Unlock()

		if err := r.store.SavePolicySnapshot(ctx, snapshot); err != nil {
			return err
		}
		wl := r.buildWhitelist(snapshot.GlobalWhitelist)
		r.whitelist = wl
		r.engine.SetWhitelist(wl)

		cleared := r.engine.SetRules(snapshot.Rules)
		if _, err := r.store.ReconcilePausedRules(ctx, snapshot.Rules); err != nil {
			return err
		}
		for _, id := range cleared {
			if _, err := r.store.ResumeRule(ctx, id); err != nil {
				return err
			}
		}
		return r.reconcileDecisionsLocked(ctx, snapshot.ActiveCenterDecisionIDs, r.nowMS(), &reports)
	}()
	for _, report := range reports {
		r.sendDecision(ctx, report)
	}
	return err
}

type decisionRemoval struct {
	decision protocol.Decision
	reason   string
}

// reconcileDecisionsLocked removes:
//   - every active decision (local agent_rule or center-managed) whose IP is
//     protected by the refreshed merged whitelist,
//   - center-managed decisions whose ID is absent from activeIDs, and
//   - local-scope agent_rule decisions recorded in the sync boundary whose
//     ID is absent from activeIDs (their rule_match event was already
//     acknowledged before sync_done, so an absent local rule decision was
//     unbanned/rejected by the center). Local decisions whose rule_match event
//     was never acknowledged are kept until expires_at and swept normally.
//
// Each removed decision is deleted from local state; when its IP no longer has
// any active decision, the Enforcer is unbanned and a ban_removed event plus
// removed decision report are emitted.
func (r *Runtime) reconcileDecisionsLocked(ctx context.Context, activeIDs []string, now int64, reports *[]protocol.DecisionReport) error {
	active := make(map[string]struct{}, len(activeIDs))
	for _, id := range activeIDs {
		active[id] = struct{}{}
	}
	// Direct runtime calls without a recorded connection boundary fall back
	// to the persisted reported marker: only decisions whose rule_match event
	// the center acknowledged may be reconciled away. Real sessions always
	// record the boundary via markSyncBoundary before sync_done, so newly
	// confirmed post-sync decisions do not leak into this snapshot.
	boundary := r.syncBoundary
	if boundary == nil {
		var err error
		boundary, err = r.reportedDecisionSet(ctx)
		if err != nil {
			return err
		}
	}
	seen := make(map[string]struct{})
	removed := make([]decisionRemoval, 0)

	activeDecisions, err := r.store.ActiveDecisions(ctx, now)
	if err != nil {
		return err
	}
	for _, d := range activeDecisions {
		hit, blocked := r.whitelist.Match(d.IP)
		if _, dup := seen[d.ID]; dup {
			continue
		}
		reason := ""
		if blocked {
			reason = "whitelist:" + hit.Reason
		} else if d.Scope == protocol.ScopeLocal && d.Source == protocol.SourceAgentRule {
			if _, ok := active[d.ID]; !ok {
				if _, inBoundary := boundary[d.ID]; inBoundary {
					reason = "reconcile_removed"
				}
			}
		}
		if reason == "" {
			continue
		}
		seen[d.ID] = struct{}{}
		removed = append(removed, decisionRemoval{decision: d, reason: reason})
	}

	managed, err := r.store.ListCenterManagedDecisions(ctx)
	if err != nil {
		return err
	}
	for _, d := range managed {
		if _, ok := active[d.ID]; ok {
			continue
		}
		if _, dup := seen[d.ID]; dup {
			continue
		}
		seen[d.ID] = struct{}{}
		reason := "reconcile_removed"
		if hit, blocked := r.whitelist.Match(d.IP); blocked {
			reason = "whitelist:" + hit.Reason
		}
		removed = append(removed, decisionRemoval{decision: d, reason: reason})
	}
	if len(removed) == 0 {
		return nil
	}
	for _, rem := range removed {
		if _, err := r.store.DeleteDecision(ctx, rem.decision.ID); err != nil {
			return err
		}
	}
	for _, rem := range removed {
		d := rem.decision
		remaining, err := r.store.HasActiveDecisionForIP(ctx, d.IP, now)
		if err != nil {
			return err
		}
		if remaining {
			if err := r.refreshBanLocked(ctx, d.IP, now); err != nil {
				return fmt.Errorf("agent: refresh ban for %s: %w", d.IP, err)
			}
			continue
		}
		if err := r.enforcer.Unban(ctx, d.IP); err != nil {
			return fmt.Errorf("agent: reconcile unban %s: %w", d.IP, err)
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
			Reason:     rem.reason,
			DecisionID: d.ID,
		}
		if err := r.enqueueEvents(ctx, now, []protocol.Event{ev}); err != nil {
			return err
		}
		reportReason := "reconciled"
		if strings.HasPrefix(rem.reason, "whitelist:") {
			reportReason = "whitelist_protected"
		}
		*reports = append(*reports, protocol.DecisionReport{
			DecisionID: d.ID,
			IP:         d.IP,
			Action:     protocol.ActionUnban,
			State:      protocol.StateRemoved,
			Reason:     reportReason,
			TS:         now,
		})
	}
	return nil
}
