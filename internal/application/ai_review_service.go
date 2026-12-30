package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/fugare/fugare/internal/isnil"
	"strings"
	"sync"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// AIReviewServiceOptions configures AIReviewService.
type AIReviewServiceOptions struct {
	// Publisher dispatches policy snapshots after a draft is approved. It is
	// required for Approve; Reject works without it.
	Publisher PolicyPublisher
	// Now returns the current Unix millisecond timestamp. Defaults to
	// protocol.NowMS.
	Now func() int64
	// Logger receives outbox delivery failures. Nil uses the default logger.
	Logger Logger
}

// AIReviewService owns the human review write use cases for AI drafts:
// approving a draft creates or updates an enabled rule version, transitions
// the draft, writes an audit entry, enqueues a policy outbox row in the same
// transaction, and publishes policy after commit; rejecting only transitions
// the draft and writes the audit entry.
type AIReviewService struct {
	serviceBase
	publisher PolicyPublisher
	now       func() int64

	// reviewMu serializes Approve and Reject so the pending check and the
	// draft state transition cannot interleave across concurrent requests.
	reviewMu sync.Mutex
}

// NewAIReviewService constructs an AIReviewService. A nil logger uses the
// default logger; a nil Now uses protocol.NowMS.
func NewAIReviewService(st *store.Store, opts AIReviewServiceOptions) *AIReviewService {
	if isnil.IsNil(opts.Publisher) {
		opts.Publisher = nil
	}
	now := opts.Now
	if now == nil {
		now = protocol.NowMS
	}
	return &AIReviewService{
		serviceBase: newServiceBase(st, opts.Logger),
		publisher:   opts.Publisher,
		now:         now,
	}
}

func (s *AIReviewService) nowMS() int64 {
	if s != nil && s.now != nil {
		return s.now()
	}
	return protocol.NowMS()
}

// mapAIReviewError translates review transaction failures while preserving the
// not-found, conflict, and validation categories of the legacy workflow.
func mapAIReviewError(err error, draftID string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrAIDraftNotFound) {
		return fmt.Errorf("%w: %s", ErrAIDraftNotFound, draftID)
	}
	if errors.Is(err, store.ErrDraftNotPending) {
		return aiDraftConflict(err)
	}
	if protocol.IsValidationError(err) {
		return &protocol.ValidationError{Message: err.Error()}
	}
	return err
}

// Approve validates the draft's rule schema, creates or updates the rule with
// an enabled new version, marks the draft approved, writes an audit entry, and
// enqueues a policy outbox row in the same transaction. Policy is published
// only after commit; a publish failure is logged and leaves the pending outbox
// row for the dispatcher to retry without turning the committed approval into
// an error.
func (s *AIReviewService) Approve(ctx context.Context, draftID, reviewer, remoteIP string) (AIDraft, error) {
	draftID = strings.TrimSpace(draftID)
	reviewer = strings.TrimSpace(reviewer)
	if draftID == "" {
		return AIDraft{}, ErrAIDraftNotFound
	}
	if reviewer == "" {
		return AIDraft{}, &protocol.ValidationError{Message: "reviewer is required"}
	}
	// The publisher is a hard dependency of approval; fail before touching
	// any state so a configuration error never leaves a rule without policy.
	if s == nil || isnil.IsNil(s.publisher) {
		return AIDraft{}, &apperr.Error{Code: protocol.ErrCodeInternal, Message: "policy publisher is not configured"}
	}

	s.reviewMu.Lock()
	defer s.reviewMu.Unlock()

	var (
		approved store.AIDraft
		saved    protocol.Rule
		outboxID int64
	)
	nowMS := s.nowMS()
	err := s.withTx(ctx, func(tx *store.Tx) error {
		draft, err := tx.GetAIDraft(ctx, draftID)
		if err != nil {
			return err
		}
		if draft.Status != store.DraftStatusPending {
			return fmt.Errorf("%w: draft %s is %s", store.ErrDraftNotPending, draft.ID, draft.Status)
		}
		rule := draft.Rule
		if err := rule.Validate(); err != nil {
			return &protocol.ValidationError{Message: "draft rule: " + err.Error()}
		}
		rule.Enabled = true
		if _, err := tx.GetRule(ctx, rule.ID); err != nil {
			if !errors.Is(err, store.ErrRuleNotFound) {
				return err
			}
			saved, err = tx.CreateRule(ctx, rule, reviewer)
			if err != nil {
				return err
			}
		} else {
			saved, err = tx.UpdateRule(ctx, rule, reviewer)
			if err != nil {
				return err
			}
		}
		approved, err = tx.TransitionAIDraftApproved(ctx, draftID, reviewer, saved.ID, nowMS)
		if err != nil {
			return err
		}
		if err := appendAuditTx(ctx, tx, audit.Record{
			Actor:      reviewer,
			RemoteIP:   remoteIP,
			Action:     audit.AuditActionDraftApprove,
			TargetType: audit.AuditTargetAIDraft,
			TargetID:   draftID,
			Detail:     fmt.Sprintf("rule_id=%s version=%d", saved.ID, saved.Version),
		}); err != nil {
			return err
		}
		outboxID, err = s.enqueueOutboxTx(ctx, tx, store.OutboxKindPolicy, "")
		return err
	})
	if err != nil {
		return AIDraft{}, mapAIReviewError(err, draftID)
	}
	// The approval is already committed; a publish failure must not turn it
	// into an error. The durable outbox row stays pending for the dispatcher
	// to retry, and row-level claiming prevents duplicate concurrent delivery.
	outbox.PublishPolicyOnce(ctx, s.store, outboxID, s.publisher, s.logger,
		fmt.Sprintf("approving draft %q (rule %s version %d)", approved.ID, saved.ID, saved.Version))
	return toAIDraft(approved), nil
}

// Reject marks a pending draft rejected and writes an audit entry in the same
// transaction. It never creates a rule and never publishes policy.
func (s *AIReviewService) Reject(ctx context.Context, draftID, reviewer, remoteIP string) (AIDraft, error) {
	draftID = strings.TrimSpace(draftID)
	reviewer = strings.TrimSpace(reviewer)
	if draftID == "" {
		return AIDraft{}, ErrAIDraftNotFound
	}
	if reviewer == "" {
		return AIDraft{}, &protocol.ValidationError{Message: "reviewer is required"}
	}

	s.reviewMu.Lock()
	defer s.reviewMu.Unlock()

	var rejected store.AIDraft
	nowMS := s.nowMS()
	err := s.withTx(ctx, func(tx *store.Tx) error {
		draft, err := tx.GetAIDraft(ctx, draftID)
		if err != nil {
			return err
		}
		if draft.Status != store.DraftStatusPending {
			return fmt.Errorf("%w: draft %s is %s", store.ErrDraftNotPending, draft.ID, draft.Status)
		}
		rejected, err = tx.TransitionAIDraftRejected(ctx, draftID, reviewer, nowMS)
		if err != nil {
			return err
		}
		return appendAuditTx(ctx, tx, audit.Record{
			Actor:      reviewer,
			RemoteIP:   remoteIP,
			Action:     audit.AuditActionDraftReject,
			TargetType: audit.AuditTargetAIDraft,
			TargetID:   draftID,
			Detail:     fmt.Sprintf("rule_id=%s", draft.Rule.ID),
		})
	})
	if err != nil {
		return AIDraft{}, mapAIReviewError(err, draftID)
	}
	return toAIDraft(rejected), nil
}
