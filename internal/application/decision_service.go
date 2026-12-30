package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/decision"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// EffectKind identifies the broadcast side effect a caller must perform after
// a decision transaction commits.
type EffectKind string

const (
	// EffectNone is the zero-value effect kind. Result.Effect is nil when there
	// is no broadcast to perform.
	EffectNone EffectKind = "none"
	// EffectBroadcastBan broadcasts a TypeBan payload for Effect.Decision.
	EffectBroadcastBan EffectKind = "broadcast_ban"
	// EffectBroadcastUnbanExceptReporter broadcasts a TypeUnban payload for
	// Effect.Decision to every synced agent except the reporting connection.
	EffectBroadcastUnbanExceptReporter EffectKind = "broadcast_unban_except_reporter"
)

// Effect is a broadcast side effect returned by a decision mutation.
type Effect struct {
	Kind             EffectKind
	Decision         protocol.Decision
	Reason           string
	ReporterServerID string
}

// EventResult is the outcome of IngestEvent. Effect is nil when no broadcast
// is needed.
type EventResult struct {
	Effect *Effect
}

// ReportResult is the outcome of ReportDecision. Effect is nil when no
// broadcast is needed.
type ReportResult struct {
	Effect *Effect
}

// UnbanResult is the outcome of Unban. Broadcast is true only when this call
// transitioned an active decision to removed.
type UnbanResult struct {
	Decision  protocol.Decision
	Broadcast bool
}

// PolicyPublishResult is the outcome of PreparePolicyPublish. Revoked holds
// the active decisions that were marked removed because their IP is protected
// by the current global whitelist.
type PolicyPublishResult struct {
	Revoked  []protocol.Decision
	Revision int64
}

// DecisionService owns the manual center ban, unban, policy publish
// preparation and agent decision report write use cases. Each decision write
// and its audit entry run in one store transaction.
type DecisionService struct {
	serviceBase
	clock func() int64
	coord *SyncCoordinator
}

// NewDecisionService constructs a DecisionService. A nil clock defaults to
// protocol.NowMS and a nil logger defaults to log.Default(). When no shared
// SyncCoordinator is supplied the service owns a private one so ExpireDecisions
// still takes the exclusive serial lock.
func NewDecisionService(st *store.Store, clock func() int64, logger Logger, coordinator ...*SyncCoordinator) *DecisionService {
	if clock == nil {
		clock = protocol.NowMS
	}
	coord := NewSyncCoordinator()
	if len(coordinator) > 0 && coordinator[0] != nil {
		coord = coordinator[0]
	}
	return &DecisionService{
		serviceBase: newServiceBase(st, logger),
		clock:       clock,
		coord:       coord,
	}
}

// SyncCoordinator returns the exclusive decision/sync coordinator owned by
// this service.
func (s *DecisionService) SyncCoordinator() *SyncCoordinator {
	if s == nil {
		return nil
	}
	return s.coord
}

func (s *DecisionService) now() int64 {
	return s.clock()
}

func (s *DecisionService) appendAuditTx(ctx context.Context, tx *store.Tx, actor, action, targetType, targetID, detail string) error {
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "center"
	}
	if _, _, err := tx.AppendAuditOnce(ctx, store.AuditEntry{
		Actor:      actor,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
	}); err != nil {
		return internalError(err)
	}
	return nil
}

func (s *DecisionService) transitionDecisionRejectedTx(ctx context.Context, tx *store.Tx, existing protocol.Decision) (protocol.Decision, bool, error) {
	if existing.Status != protocol.StatusActive {
		return existing, false, nil
	}
	updated, err := tx.UpdateDecisionStatus(ctx, existing.ID, protocol.StatusRemoved)
	if err != nil {
		if errors.Is(err, store.ErrDecisionFinalized) {
			return existing, false, nil
		}
		return protocol.Decision{}, false, err
	}
	return updated, true, nil
}

// processDecisionTerminalEventTx applies a ban_removed/ban_expired event to the
// referenced decision and writes its audit entry in the same transaction. The
// decision must exist, be visible to the reporting server, and match the
// event's IP, scope and unban action. Active global decisions cannot be removed
// by an agent report (only by a center Unban or an idempotent confirmation once
// already removed), and an expiry is accepted only once the center clock has
// reached the decision's expires_at. Rejected events are ignored and recorded
// as an audit warning.
func (s *DecisionService) processDecisionTerminalEventTx(ctx context.Context, tx *store.Tx, ev protocol.Event, actor, serverID, status string, now int64) error {
	existing, err := tx.GetDecision(ctx, ev.DecisionID)
	if err != nil {
		if errors.Is(err, store.ErrDecisionNotFound) {
			return nil
		}
		return err
	}
	reject := func(reason string) error {
		return s.appendAuditTx(ctx, tx, actor, audit.AuditActionDecisionRejected, audit.AuditTargetDecision, existing.ID,
			fmt.Sprintf("source=event event_id=%s kind=%s ip=%s reason=%s rejected=%s", ev.ID, ev.Kind, ev.IP, ev.Reason, reason))
	}
	if !decision.DecisionVisibleToServer(existing, serverID) {
		return reject("not_visible_to_server")
	}
	if !decision.SameDecisionIP(existing.IP, ev.IP) {
		return reject("ip_mismatch")
	}
	if ev.Action != protocol.ActionUnban {
		return reject("action_mismatch")
	}
	if ev.Scope != existing.Scope {
		return reject("scope_mismatch")
	}
	if status == protocol.StatusRemoved && existing.Status == protocol.StatusActive && existing.Scope == protocol.ScopeGlobal {
		return reject("global_active_decision_requires_center_unban")
	}
	if status == protocol.StatusExpired && (existing.Status == protocol.StatusActive || existing.Status == protocol.StatusExpired) && now < existing.ExpiresAt {
		return reject("not_yet_expired")
	}
	if existing.Status == protocol.StatusActive {
		updated, err := tx.UpdateDecisionStatus(ctx, ev.DecisionID, status)
		if err != nil {
			if errors.Is(err, store.ErrDecisionFinalized) || errors.Is(err, store.ErrDecisionNotFound) {
				return nil
			}
			return err
		}
		existing = updated
	} else if existing.Status != status {
		return reject("status_mismatch")
	}
	action := audit.AuditActionDecisionRemoved
	if status == protocol.StatusExpired {
		action = audit.AuditActionDecisionExpired
	}
	return s.appendAuditTx(ctx, tx, actor, action, audit.AuditTargetDecision, existing.ID,
		fmt.Sprintf("event_id=%s kind=%s reason=%s", ev.ID, ev.Kind, ev.Reason))
}

// processDecisionRejectedEventTx applies a ban_rejected_whitelist event to the
// referenced center decision, writes its audit entry, and returns the decision
// when this call transitioned a global active decision to removed so the caller
// can broadcast an unban. The decision must exist, be visible to the reporting
// server, and match the event's IP, scope and ban action; otherwise the event
// is ignored and recorded as an audit warning.
func (s *DecisionService) processDecisionRejectedEventTx(ctx context.Context, tx *store.Tx, ev protocol.Event, actor, serverID string) (*protocol.Decision, error) {
	existing, err := tx.GetDecision(ctx, ev.DecisionID)
	if err != nil {
		if errors.Is(err, store.ErrDecisionNotFound) {
			return nil, nil
		}
		return nil, err
	}
	reject := func(reason string) (*protocol.Decision, error) {
		return nil, s.appendAuditTx(ctx, tx, actor, audit.AuditActionDecisionRejected, audit.AuditTargetDecision, existing.ID,
			fmt.Sprintf("source=event event_id=%s kind=%s ip=%s reason=%s rejected=%s", ev.ID, ev.Kind, ev.IP, ev.Reason, reason))
	}
	if !decision.DecisionVisibleToServer(existing, serverID) {
		return reject("not_visible_to_server")
	}
	if !decision.SameDecisionIP(existing.IP, ev.IP) {
		return reject("ip_mismatch")
	}
	if ev.Action != existing.Action {
		return reject("action_mismatch")
	}
	if ev.Scope != existing.Scope {
		return reject("scope_mismatch")
	}
	updated, transitioned, err := s.transitionDecisionRejectedTx(ctx, tx, existing)
	if err != nil {
		return nil, err
	}
	if transitioned || updated.Status == protocol.StatusRemoved {
		if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionDecisionRemoved, audit.AuditTargetDecision, updated.ID,
			fmt.Sprintf("event_id=%s kind=%s reason=%s", ev.ID, ev.Kind, ev.Reason)); err != nil {
			return nil, err
		}
	}
	if transitioned && updated.Scope == protocol.ScopeGlobal {
		out := updated
		return &out, nil
	}
	return nil, nil
}

func sameEventIdentity(a, b protocol.Event) bool {
	return a.ID == b.ID &&
		a.ServerID == b.ServerID &&
		a.TS == b.TS &&
		a.Kind == b.Kind &&
		a.RuleID == b.RuleID &&
		a.IP == b.IP &&
		a.Scope == b.Scope &&
		a.Action == b.Action &&
		a.Reason == b.Reason &&
		a.DecisionID == b.DecisionID &&
		a.BanSeconds == b.BanSeconds &&
		a.ExpiresAt == b.ExpiresAt
}

// canonicalDecisionIP normalizes an IP before it is stored in a decision so
// string comparisons and equality checks always see the same representation.
func canonicalDecisionIP(ip string) (string, error) {
	addr, err := protocol.ParseIP(ip)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// IngestEvent records ev and applies its decision state machine inside one
// store transaction. Duplicate event ids with different content are
// acknowledged without applying new side effects; retries of the same event
// complete any missing decision or audit rows idempotently.
func (s *DecisionService) IngestEvent(ctx context.Context, serverID string, ev protocol.Event) (EventResult, error) {
	var result EventResult
	err := s.withTx(ctx, func(tx *store.Tx) error {
		// A duplicate event id with different content acknowledges the stored
		// event without applying new side effects.
		if existing, err := tx.GetEvent(ctx, ev.ID); err == nil {
			if !sameEventIdentity(existing, ev) {
				return nil
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		isRuleMatchBan := ev.Kind == protocol.KindRuleMatch && ev.Action == protocol.ActionBan
		isGlobalRuleMatchBan := isRuleMatchBan && ev.Scope == protocol.ScopeGlobal
		var whitelist []string
		if isRuleMatchBan {
			settings, err := tx.GetSettings(ctx)
			if err != nil {
				return err
			}
			whitelist = settings.GlobalWhitelist
		}

		actor := "agent:" + serverID
		now := s.now()

		if _, err := tx.InsertEvent(ctx, ev); err != nil {
			return err
		}
		switch {
		case isGlobalRuleMatchBan:
			d, err := s.processGlobalRuleMatchTx(ctx, tx, ev, actor, whitelist, now)
			if err != nil {
				return err
			}
			if d != nil {
				result.Effect = &Effect{
					Kind:     EffectBroadcastBan,
					Decision: *d,
				}
			}
		case isRuleMatchBan:
			return s.processLocalRuleMatchTx(ctx, tx, ev, actor, whitelist, now)
		case ev.DecisionID != "" && ev.Kind == protocol.KindBanRemoved:
			return s.processDecisionTerminalEventTx(ctx, tx, ev, actor, serverID, protocol.StatusRemoved, now)
		case ev.DecisionID != "" && ev.Kind == protocol.KindBanExpired:
			return s.processDecisionTerminalEventTx(ctx, tx, ev, actor, serverID, protocol.StatusExpired, now)
		case ev.DecisionID != "" && ev.Kind == protocol.KindBanRejectedWhitelist:
			d, err := s.processDecisionRejectedEventTx(ctx, tx, ev, actor, serverID)
			if err != nil {
				return err
			}
			if d != nil {
				result.Effect = &Effect{
					Kind:             EffectBroadcastUnbanExceptReporter,
					Decision:         *d,
					Reason:           ev.Reason,
					ReporterServerID: serverID,
				}
			}
		}
		return nil
	})
	if err != nil {
		return EventResult{}, err
	}
	return result, nil
}

// processGlobalRuleMatchTx turns a global rule_match ban event into a center
// global decision keyed by event.decision_id with event.expires_at inside the
// event transaction, including its audit entry. It refuses to create or
// broadcast when the IP is whitelisted, the event is already expired, or the
// decision id is already removed/expired; an existing active decision with the
// same id is left untouched (idempotent) while its audit entry is ensured.
func (s *DecisionService) processGlobalRuleMatchTx(ctx context.Context, tx *store.Tx, ev protocol.Event, actor string, whitelist []string, now int64) (*protocol.Decision, error) {
	protected, err := protocol.IsProtectedIP(ev.IP, whitelist)
	if err != nil {
		return nil, err
	}
	if protected {
		if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchRejected, audit.AuditTargetEvent, ev.ID,
			fmt.Sprintf("decision_id=%s ip=%s reason=whitelist_protected", ev.DecisionID, ev.IP)); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if ev.ExpiresAt <= now {
		if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchExpired, audit.AuditTargetEvent, ev.ID,
			fmt.Sprintf("decision_id=%s ip=%s expires_at=%d", ev.DecisionID, ev.IP, ev.ExpiresAt)); err != nil {
			return nil, err
		}
		return nil, nil
	}

	ip, err := canonicalDecisionIP(ev.IP)
	if err != nil {
		return nil, err
	}
	bannedAuditDetail := fmt.Sprintf("event_id=%s ip=%s scope=global rule_id=%s expires_at=%d", ev.ID, ip, ev.RuleID, ev.ExpiresAt)
	existing, err := tx.GetDecision(ctx, ev.DecisionID)
	switch {
	case err == nil:
		if existing.Status != protocol.StatusActive {
			if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchExpired, audit.AuditTargetDecision, existing.ID,
				fmt.Sprintf("event_id=%s ip=%s state=%s", ev.ID, ev.IP, existing.Status)); err != nil {
				return nil, err
			}
			return nil, nil
		}
		// An active decision with the same decision_id already exists; do not
		// create a duplicate or broadcast again, but make sure the event's audit
		// entry exists for retry/idempotency completeness.
		if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchBan, audit.AuditTargetDecision, existing.ID, bannedAuditDetail); err != nil {
			return nil, err
		}
		return nil, nil
	case errors.Is(err, store.ErrDecisionNotFound):
	default:
		return nil, err
	}

	decision := protocol.Decision{
		ID:              ev.DecisionID,
		Scope:           protocol.ScopeGlobal,
		IP:              ip,
		Action:          protocol.ActionBan,
		RuleID:          ev.RuleID,
		Reason:          ev.Reason,
		DurationSeconds: ev.BanSeconds,
		ExpiresAt:       ev.ExpiresAt,
		Status:          protocol.StatusActive,
		Source:          protocol.SourceCenter,
		CreatedBy:       actor,
		CreatedAt:       now,
	}
	createdDecision, created, err := tx.CreateDecision(ctx, decision)
	if err != nil {
		return nil, err
	}
	if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchBan, audit.AuditTargetDecision, createdDecision.ID, bannedAuditDetail); err != nil {
		return nil, err
	}
	if !created {
		return nil, nil
	}
	out := createdDecision
	return &out, nil
}

// processLocalRuleMatchTx persists a center-visible decision row for a
// local-scope rule_match ban event so the panel can list and unban it. The
// agent has already applied the ban locally, so no ban is broadcast. Protected
// addresses, expired events, and decisions already finalized are not created
// or revived; they only get their audit entries.
func (s *DecisionService) processLocalRuleMatchTx(ctx context.Context, tx *store.Tx, ev protocol.Event, actor string, whitelist []string, now int64) error {
	protected, err := protocol.IsProtectedIP(ev.IP, whitelist)
	if err != nil {
		return err
	}
	if protected {
		return s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchRejected, audit.AuditTargetEvent, ev.ID,
			fmt.Sprintf("decision_id=%s ip=%s scope=%s reason=whitelist_protected", ev.DecisionID, ev.IP, ev.Scope))
	}
	if ev.ExpiresAt <= now {
		return s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchExpired, audit.AuditTargetEvent, ev.ID,
			fmt.Sprintf("decision_id=%s ip=%s expires_at=%d", ev.DecisionID, ev.IP, ev.ExpiresAt))
	}
	ip, err := canonicalDecisionIP(ev.IP)
	if err != nil {
		return err
	}
	bannedAuditDetail := fmt.Sprintf("event_id=%s ip=%s scope=local rule_id=%s expires_at=%d", ev.ID, ip, ev.RuleID, ev.ExpiresAt)
	existing, err := tx.GetDecision(ctx, ev.DecisionID)
	switch {
	case err == nil:
		if existing.Status != protocol.StatusActive {
			return s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchExpired, audit.AuditTargetDecision, existing.ID,
				fmt.Sprintf("event_id=%s ip=%s state=%s", ev.ID, ip, existing.Status))
		}
		return s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchBan, audit.AuditTargetDecision, existing.ID, bannedAuditDetail)
	case errors.Is(err, store.ErrDecisionNotFound):
	default:
		return err
	}

	decision := protocol.Decision{
		ID:              ev.DecisionID,
		Scope:           protocol.ScopeLocal,
		ServerID:        ev.ServerID,
		IP:              ip,
		Action:          protocol.ActionBan,
		RuleID:          ev.RuleID,
		Reason:          ev.Reason,
		DurationSeconds: ev.BanSeconds,
		ExpiresAt:       ev.ExpiresAt,
		Status:          protocol.StatusActive,
		Source:          protocol.SourceAgentRule,
		CreatedBy:       actor,
		CreatedAt:       now,
	}
	createdDecision, _, err := tx.CreateDecision(ctx, decision)
	if err != nil {
		return err
	}
	return s.appendAuditTx(ctx, tx, actor, audit.AuditActionRuleMatchBan, audit.AuditTargetDecision, createdDecision.ID, bannedAuditDetail)
}

// ReportDecision validates report and applies its decision state transition
// and audit entry inside one store transaction. When a global active decision
// is removed by a rejected_whitelist report, ReportResult.Effect carries the
// broadcast-except-reporter unban side effect.
func (s *DecisionService) ReportDecision(ctx context.Context, serverID string, report protocol.DecisionReport) (ReportResult, error) {
	if err := report.Validate(); err != nil {
		return ReportResult{}, validationError(err)
	}
	var result ReportResult
	err := s.withTx(ctx, func(tx *store.Tx) error {
		actor := "agent:" + serverID
		now := s.now()
		existing, err := tx.GetDecision(ctx, report.DecisionID)
		if err != nil && !errors.Is(err, store.ErrDecisionNotFound) {
			return err
		}
		detail := fmt.Sprintf("action=%s state=%s ip=%s reason=%s ts=%d", report.Action, report.State, report.IP, report.Reason, report.TS)
		if errors.Is(err, store.ErrDecisionNotFound) {
			// The center has no such decision (for example a local agent_rule
			// decision), so there is no center state to change; keep the audit
			// trail of the agent report.
			return s.appendAuditTx(ctx, tx, actor, audit.AuditActionDecisionReport, audit.AuditTargetDecision, report.DecisionID, detail)
		}
		reject := func(reason string) error {
			return s.appendAuditTx(ctx, tx, actor, audit.AuditActionDecisionRejected, audit.AuditTargetDecision, existing.ID,
				fmt.Sprintf("source=report %s rejected=%s", detail, reason))
		}
		if !decision.DecisionVisibleToServer(existing, serverID) {
			return reject("not_visible_to_server")
		}
		if !decision.SameDecisionIP(existing.IP, report.IP) {
			return reject("ip_mismatch")
		}
		switch report.State {
		case protocol.StateRemoved, protocol.StateExpired:
			if report.Action != protocol.ActionUnban {
				return reject("action_mismatch")
			}
			status := protocol.StatusRemoved
			if report.State == protocol.StateExpired {
				status = protocol.StatusExpired
			}
			if status == protocol.StatusRemoved && existing.Status == protocol.StatusActive && existing.Scope == protocol.ScopeGlobal {
				return reject("global_active_decision_requires_center_unban")
			}
			if status == protocol.StatusExpired && (existing.Status == protocol.StatusActive || existing.Status == protocol.StatusExpired) && now < existing.ExpiresAt {
				return reject("not_yet_expired")
			}
			switch existing.Status {
			case protocol.StatusActive:
				updated, err := tx.UpdateDecisionStatus(ctx, report.DecisionID, status)
				if err != nil {
					if !errors.Is(err, store.ErrDecisionFinalized) {
						return err
					}
					detail += " status=" + existing.Status
				} else {
					detail += " status=" + updated.Status
				}
			case status:
				detail += " status=" + existing.Status
			default:
				return reject("status_mismatch")
			}
		case protocol.StateRejectedWhitelist:
			if report.Action != existing.Action {
				return reject("action_mismatch")
			}
			d, transitionedNow, err := s.transitionDecisionRejectedTx(ctx, tx, existing)
			if err != nil {
				return err
			}
			if d.ID != "" {
				detail += " status=" + d.Status
			}
			if transitionedNow && d.Scope == protocol.ScopeGlobal {
				out := d
				result.Effect = &Effect{
					Kind:             EffectBroadcastUnbanExceptReporter,
					Decision:         out,
					Reason:           report.Reason,
					ReporterServerID: serverID,
				}
			}
		default:
			if report.Action != existing.Action {
				return reject("action_mismatch")
			}
		}
		return s.appendAuditTx(ctx, tx, actor, audit.AuditActionDecisionReport, audit.AuditTargetDecision, report.DecisionID, detail)
	})
	if err != nil {
		return ReportResult{}, err
	}
	return result, nil
}

// CreateManualBan validates input, normalizes the IP and duration, checks that
// a local target server exists and that the address is not whitelist-protected,
// then creates the center decision and its ban.create audit entry in one store
// transaction.
func (s *DecisionService) CreateManualBan(ctx context.Context, input ManualBanInput) (protocol.Decision, error) {
	ip := strings.TrimSpace(input.IP)
	addr, err := protocol.ParseIP(ip)
	if err != nil {
		return protocol.Decision{}, validationError(err)
	}
	ip = addr.String()
	if err := protocol.ValidateScope(input.Scope); err != nil {
		return protocol.Decision{}, validationError(err)
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" {
		return protocol.Decision{}, validationErrorf("reason is required")
	}
	duration := protocol.NormalizeManualBanDuration(input.DurationSeconds)
	if err := protocol.ValidateManualBanDuration(duration); err != nil {
		return protocol.Decision{}, validationError(err)
	}

	scope := input.Scope
	serverID := strings.TrimSpace(input.ServerID)
	if scope == protocol.ScopeGlobal {
		serverID = ""
	} else if serverID == "" {
		return protocol.Decision{}, validationErrorf("server_id is required for local bans")
	}
	actor := strings.TrimSpace(input.Actor)
	if actor == "" {
		actor = "center"
	}

	var createdDecision protocol.Decision
	err = s.withTx(ctx, func(tx *store.Tx) error {
		if scope == protocol.ScopeLocal {
			if _, err := tx.GetServer(ctx, serverID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return notFoundError("server not found", err)
				}
				return err
			}
		}

		settings, err := tx.GetSettings(ctx)
		if err != nil {
			return err
		}
		protected, err := protocol.IsProtectedIP(ip, settings.GlobalWhitelist)
		if err != nil {
			return validationError(err)
		}
		if protected {
			return &apperr.Error{
				Code:    protocol.ErrCodeWhitelistProtected,
				Message: fmt.Sprintf("ip %s is protected by loopback or global whitelist", ip),
			}
		}

		now := s.now()
		decision := protocol.Decision{
			ID:              protocol.NewID(),
			Scope:           scope,
			ServerID:        serverID,
			IP:              ip,
			Action:          protocol.ActionBan,
			RuleID:          strings.TrimSpace(input.RuleID),
			Reason:          reason,
			DurationSeconds: duration,
			ExpiresAt:       now + int64(duration)*1000,
			Status:          protocol.StatusActive,
			Source:          protocol.SourceCenter,
			CreatedBy:       actor,
			CreatedAt:       now,
		}
		out, created, err := tx.CreateDecision(ctx, decision)
		if err != nil {
			return err
		}
		if !created {
			return ErrConflict
		}
		if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionBanCreate, audit.AuditTargetDecision, out.ID,
			fmt.Sprintf("ip=%s scope=%s duration_seconds=%d expires_at=%d", out.IP, out.Scope, out.DurationSeconds, out.ExpiresAt)); err != nil {
			return err
		}
		createdDecision = out
		return nil
	})
	if err != nil {
		return protocol.Decision{}, err
	}
	return createdDecision, nil
}

// PreparePolicyPublish reads settings and all active decisions, marks every
// decision whose IP is protected by loopback or the global whitelist as
// removed with its unban audit entry, and increments the policy revision, all
// inside one store transaction.
func (s *DecisionService) PreparePolicyPublish(ctx context.Context) (PolicyPublishResult, error) {
	var result PolicyPublishResult
	err := s.withTx(ctx, func(tx *store.Tx) error {
		settings, err := tx.GetSettings(ctx)
		if err != nil {
			return err
		}
		now := s.now()
		active, err := tx.ListAllActiveDecisions(ctx, now)
		if err != nil {
			return err
		}
		protected := make([]protocol.Decision, 0)
		for _, d := range active {
			// Collect first so the protection check and the revocations share
			// the transaction's snapshot of active decisions.
			hit, err := protocol.IsProtectedIP(d.IP, settings.GlobalWhitelist)
			if err != nil {
				return validationError(err)
			}
			if hit {
				protected = append(protected, d)
			}
		}
		result.Revoked = make([]protocol.Decision, 0, len(protected))
		for _, d := range protected {
			out, err := tx.UpdateDecisionStatus(ctx, d.ID, protocol.StatusRemoved)
			if err != nil {
				if errors.Is(err, store.ErrDecisionFinalized) {
					continue
				}
				return err
			}
			if out.Status != protocol.StatusRemoved {
				continue
			}
			if err := s.appendAuditTx(ctx, tx, "center", audit.AuditActionUnban, audit.AuditTargetDecision, out.ID,
				fmt.Sprintf("ip=%s scope=%s reason=whitelist_protected", out.IP, out.Scope)); err != nil {
				return err
			}
			result.Revoked = append(result.Revoked, out)
		}
		rev, err := tx.BumpPolicyRevision(ctx)
		if err != nil {
			return err
		}
		result.Revision = rev
		return nil
	})
	if err != nil {
		return PolicyPublishResult{}, err
	}
	return result, nil
}

// Unban marks an active decision removed and writes its unban audit entry in
// one store transaction. Unbanning an already removed or expired decision is
// idempotent: the existing decision is returned with Broadcast=false.
func (s *DecisionService) Unban(ctx context.Context, decisionID, actor string) (UnbanResult, error) {
	id := strings.TrimSpace(decisionID)
	if id == "" {
		return UnbanResult{}, validationErrorf("decision_id is required")
	}
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "center"
	}

	var result UnbanResult
	err := s.withTx(ctx, func(tx *store.Tx) error {
		existing, err := tx.GetDecision(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrDecisionNotFound) {
				return notFoundError("decision not found", err)
			}
			return err
		}
		if existing.Status != protocol.StatusActive {
			result.Decision = existing
			return nil
		}
		out, err := tx.UpdateDecisionStatus(ctx, id, protocol.StatusRemoved)
		if err != nil {
			if errors.Is(err, store.ErrDecisionFinalized) {
				result.Decision = existing
				return nil
			}
			return err
		}
		if err := s.appendAuditTx(ctx, tx, actor, audit.AuditActionUnban, audit.AuditTargetDecision, out.ID,
			fmt.Sprintf("ip=%s scope=%s", out.IP, out.Scope)); err != nil {
			return err
		}
		result = UnbanResult{Decision: out, Broadcast: true}
		return nil
	})
	if err != nil {
		return UnbanResult{}, err
	}
	return result, nil
}

// ExpireDecisions marks every active decision whose expires_at is at or before
// nowMS as expired and writes a decision.expired audit entry for each changed
// decision in the same store transaction. Decisions already in a terminal
// status are skipped, and the number of changed decisions is returned.
func (s *DecisionService) ExpireDecisions(ctx context.Context, nowMS int64) (int64, error) {
	if nowMS <= 0 {
		return 0, validationErrorf("now must be a positive Unix millisecond timestamp")
	}
	var count int64
	err := s.coord.WithLock(func() error {
		return s.withTx(ctx, func(tx *store.Tx) error {
			ids, err := tx.ListExpiredDecisionIDs(ctx, nowMS)
			if err != nil {
				return err
			}
			for _, id := range ids {
				updated, err := tx.UpdateDecisionStatus(ctx, id, protocol.StatusExpired)
				if err != nil {
					if errors.Is(err, store.ErrDecisionFinalized) {
						continue
					}
					return err
				}
				if err := s.appendAuditTx(ctx, tx, "center", audit.AuditActionDecisionExpired, audit.AuditTargetDecision, updated.ID,
					fmt.Sprintf("ip=%s scope=%s expires_at=%d", updated.IP, updated.Scope, updated.ExpiresAt)); err != nil {
					return err
				}
				count++
			}
			return nil
		})
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}
