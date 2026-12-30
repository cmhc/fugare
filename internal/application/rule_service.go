package application

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/rulewire"
	"github.com/fugare/fugare/internal/store"
)

// CreateRuleInput describes a rule creation. Pointer fields let callers pass
// only the fields present in the request. ID is optional: when empty a new id
// is generated.
type CreateRuleInput struct {
	rulewire.Fields
	ID       string
	Actor    string
	RemoteIP string
}

// UpdateRuleInput describes a partial rule update. ID is the rule id from the
// request path. BodyID, when set to a non-empty value, must match ID.
type UpdateRuleInput struct {
	rulewire.Fields
	ID       string
	BodyID   *string
	Actor    string
	RemoteIP string
	// ExpectedVersion, when non-nil, requires the stored rule version to match.
	// Concurrent updates based on a stale version return a conflict.
	ExpectedVersion *int
}

// RuleService creates and updates rules. Business writes and audit entries run
// in one transaction; policy is published only after that transaction commits.
type RuleService struct {
	serviceBase
	publisher PolicyPublisher
}

// NewRuleService constructs a RuleService. publisher and logger may be nil.
func NewRuleService(st *store.Store, publisher PolicyPublisher, logger Logger) *RuleService {
	if isnil.IsNil(publisher) {
		publisher = nil
	}
	return &RuleService{
		serviceBase: newServiceBase(st, logger),
		publisher:   publisher,
	}
}

// applyRulePatch overlays the provided fields onto dst. Version is managed by
// the store and ignored here.
func applyRulePatch(dst *protocol.Rule, fields rulewire.Fields) error {
	if fields.Name != nil {
		dst.Name = strings.TrimSpace(*fields.Name)
	}
	if fields.Enabled != nil {
		dst.Enabled = *fields.Enabled
	}
	if fields.Parser != nil {
		dst.Parser = strings.TrimSpace(*fields.Parser)
	}
	if fields.Conditions != nil {
		conds, err := rulewire.NormalizeConditions(*fields.Conditions, rulewire.ConditionPolicy{
			TrimField:    true,
			TrimOperator: true,
			TrimValue:    false,
			NormalizeIn:  false,
		})
		if err != nil {
			return validationError(err)
		}
		dst.Conditions = conds
	}
	if fields.Threshold != nil {
		dst.Threshold = *fields.Threshold
	}
	if fields.WindowSeconds != nil {
		dst.WindowSeconds = *fields.WindowSeconds
	}
	if fields.BanSeconds != nil {
		dst.BanSeconds = *fields.BanSeconds
	}
	if fields.Scope != nil {
		dst.Scope = strings.TrimSpace(*fields.Scope)
	}
	if fields.MaxBansPerMinute != nil {
		dst.MaxBansPerMinute = *fields.MaxBansPerMinute
	}
	return nil
}

// rulesEqualContent compares every mutable rule field including enabled and
// conditions. Version is not part of the comparison.
func rulesEqualContent(a, b protocol.Rule) bool {
	return a.Name == b.Name &&
		a.Enabled == b.Enabled &&
		a.Parser == b.Parser &&
		a.Threshold == b.Threshold &&
		a.WindowSeconds == b.WindowSeconds &&
		a.BanSeconds == b.BanSeconds &&
		a.Scope == b.Scope &&
		a.MaxBansPerMinute == b.MaxBansPerMinute &&
		slices.Equal(a.Conditions, b.Conditions)
}

// rulesEqualIgnoringEnabled reports whether a and b are identical apart from
// the enabled flag.
func rulesEqualIgnoringEnabled(a, b protocol.Rule) bool {
	a.Enabled = b.Enabled
	return rulesEqualContent(a, b)
}

func mapRuleError(err error) error {
	if err == nil {
		return nil
	}
	var appErr *apperr.Error
	if errors.As(err, &appErr) {
		return err
	}
	switch {
	case protocol.IsValidationError(err):
		return validationError(err)
	case errors.Is(err, store.ErrRuleExists):
		return conflictError("rule already exists", err)
	case errors.Is(err, store.ErrRuleNotFound):
		return notFoundError("rule not found", err)
	default:
		return internalError(err)
	}
}

// Create validates and creates a rule with version 1, writes the rule.create
// audit entry in the same transaction, and publishes policy after commit.
func (s *RuleService) Create(ctx context.Context, input CreateRuleInput) (protocol.Rule, error) {
	rule := protocol.Rule{
		ID: strings.TrimSpace(input.ID),
	}
	if rule.ID == "" {
		rule.ID = protocol.NewID()
	}
	if err := applyRulePatch(&rule, input.Fields); err != nil {
		return protocol.Rule{}, err
	}
	if rule.Conditions == nil {
		rule.Conditions = []protocol.Condition{}
	}

	var (
		created  protocol.Rule
		outboxID int64
	)
	err := s.withTx(ctx, func(tx *store.Tx) error {
		out, err := tx.CreateRule(ctx, rule, input.Actor)
		if err != nil {
			return mapRuleError(err)
		}
		detail := fmt.Sprintf("name=%s version=%d enabled=%t", out.Name, out.Version, out.Enabled)
		if err := appendAuditTx(ctx, tx, audit.Record{
			Actor:      input.Actor,
			RemoteIP:   input.RemoteIP,
			Action:     audit.AuditActionRuleCreate,
			TargetType: audit.AuditTargetRule,
			TargetID:   out.ID,
			Detail:     detail,
		}); err != nil {
			return err
		}
		if !isnil.IsNil(s.publisher) {
			id, err := s.enqueueOutboxTx(ctx, tx, store.OutboxKindPolicy, "")
			if err != nil {
				return err
			}
			outboxID = id
		}
		created = out
		return nil
	})
	if err != nil {
		return protocol.Rule{}, err
	}
	outbox.PublishPolicyOnce(ctx, s.store, outboxID, s.publisher, s.logger,
		fmt.Sprintf("rule create %q", created.ID))
	return created, nil
}

// Update applies a partial update to an existing rule. An identical update is
// a no-op with no new version, audit entry, or publish. A pure enabled toggle,
// including a no-op toggle, uses the store's enable/disable operation; any
// content change writes a new rule version. Audit and business writes share
// one transaction, and policy is published only after commit.
func (s *RuleService) Update(ctx context.Context, input UpdateRuleInput) (protocol.Rule, error) {
	id := strings.TrimSpace(input.ID)
	if id == "" {
		return protocol.Rule{}, notFoundError("rule not found", store.ErrRuleNotFound)
	}

	var (
		out      protocol.Rule
		publish  bool
		outboxID int64
	)
	err := s.withTx(ctx, func(tx *store.Tx) error {
		existing, err := tx.GetRule(ctx, id)
		if err != nil {
			return mapRuleError(err)
		}
		if input.ExpectedVersion != nil && *input.ExpectedVersion != existing.Version {
			return conflictError("rule was modified by another request", nil)
		}
		if input.BodyID != nil {
			if bodyID := strings.TrimSpace(*input.BodyID); bodyID != "" && bodyID != id {
				return validationErrorf("rule id in body must match path id")
			}
		}

		updated := existing
		updated.Conditions = append([]protocol.Condition(nil), existing.Conditions...)
		if err := applyRulePatch(&updated, input.Fields); err != nil {
			return err
		}
		updated.ID = id
		updated.Version = existing.Version

		// An identical body is a no-op: no new version, audit entry, or
		// policy publish.
		if rulesEqualContent(updated, existing) {
			out = existing
			return nil
		}

		if rulesEqualIgnoringEnabled(updated, existing) {
			toggled, err := tx.SetRuleEnabled(ctx, id, updated.Enabled, input.Actor)
			if err != nil {
				return mapRuleError(err)
			}
			if toggled.Version == existing.Version {
				out = toggled
				return nil
			}
			action := audit.AuditActionRuleDisable
			if toggled.Enabled {
				action = audit.AuditActionRuleEnable
			}
			if err := appendAuditTx(ctx, tx, audit.Record{
				Actor:      input.Actor,
				RemoteIP:   input.RemoteIP,
				Action:     action,
				TargetType: audit.AuditTargetRule,
				TargetID:   toggled.ID,
				Detail:     fmt.Sprintf("version=%d", toggled.Version),
			}); err != nil {
				return err
			}
			if !isnil.IsNil(s.publisher) {
				id, err := s.enqueueOutboxTx(ctx, tx, store.OutboxKindPolicy, "")
				if err != nil {
					return err
				}
				outboxID = id
			}
			out = toggled
			publish = true
			return nil
		}

		updatedOut, err := tx.UpdateRule(ctx, updated, input.Actor)
		if err != nil {
			return mapRuleError(err)
		}
		if err := appendAuditTx(ctx, tx, audit.Record{
			Actor:      input.Actor,
			RemoteIP:   input.RemoteIP,
			Action:     audit.AuditActionRuleUpdate,
			TargetType: audit.AuditTargetRule,
			TargetID:   updatedOut.ID,
			Detail:     fmt.Sprintf("version=%d enabled=%t", updatedOut.Version, updatedOut.Enabled),
		}); err != nil {
			return err
		}
		if !isnil.IsNil(s.publisher) {
			id, err := s.enqueueOutboxTx(ctx, tx, store.OutboxKindPolicy, "")
			if err != nil {
				return err
			}
			outboxID = id
		}
		out = updatedOut
		publish = true
		return nil
	})
	if err != nil {
		return protocol.Rule{}, err
	}
	if publish {
		outbox.PublishPolicyOnce(ctx, s.store, outboxID, s.publisher, s.logger,
			fmt.Sprintf("rule update %q", out.ID))
	}
	return out, nil
}
