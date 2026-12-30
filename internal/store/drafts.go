package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// AI draft statuses.
const (
	DraftStatusPending  = "pending"
	DraftStatusApproved = "approved"
	DraftStatusRejected = "rejected"
)

// AI draft listing defaults.
const (
	DefaultDraftLimit = protocol.DefaultDraftLimit
	MaxDraftLimit     = protocol.MaxDraftLimit
)

// ErrDraftNotPending is returned when a draft operation requires pending
// status (replay storage, approval, or rejection) but the draft has already
// been approved or rejected.
var ErrDraftNotPending = errors.New("store: AI draft is not pending")

const draftColumns = `id, status, rule_json, summary, created_by, created_at,
	reviewed_by, reviewed_at, rule_id, replay_json`

// DraftReplay is the stored replay result of an AI draft. Timestamps are Unix
// milliseconds.
type DraftReplay struct {
	ScannedLines int                 `json:"scanned_lines"`
	MatchCount   int                 `json:"match_count"`
	SampleIPs    []string            `json:"sample_ips"`
	Samples      []protocol.Evidence `json:"samples"`
	ReplayedAt   int64               `json:"replayed_at,omitempty"`
}

// AIDraft is an AI-proposed rule awaiting human review. Rule is stored as
// JSON in ai_drafts.rule_json. Replay is populated once a replay result has
// been saved for the draft.
type AIDraft struct {
	ID         string        `json:"id"`
	Status     string        `json:"status"`
	Rule       protocol.Rule `json:"rule"`
	Summary    string        `json:"summary"`
	CreatedBy  string        `json:"created_by"`
	CreatedAt  int64         `json:"created_at"`
	ReviewedBy string        `json:"reviewed_by,omitempty"`
	ReviewedAt int64         `json:"reviewed_at,omitempty"`
	RuleID     string        `json:"rule_id,omitempty"`
	Replay     *DraftReplay  `json:"replay,omitempty"`
}

// ValidateDraftStatus checks that status is one of the fixed draft statuses.
func ValidateDraftStatus(status string) error {
	switch status {
	case DraftStatusPending, DraftStatusApproved, DraftStatusRejected:
		return nil
	default:
		return fmt.Errorf("store: invalid AI draft status %q", status)
	}
}

// CreateAIDraft validates and inserts a new AI draft. Only pending drafts can
// be created: a non-empty status other than pending is rejected, and any
// pre-filled review fields or replay result are cleared so callers such as
// the AI draft_rule tool can never insert an approved draft. ID and CreatedAt
// are generated when empty/zero.
func (s *Store) CreateAIDraft(ctx context.Context, draft AIDraft) (AIDraft, error) {
	db, err := s.conn()
	if err != nil {
		return AIDraft{}, err
	}
	if draft.Status == "" {
		draft.Status = DraftStatusPending
	}
	if draft.Status != DraftStatusPending {
		return AIDraft{}, fmt.Errorf("store: AI draft must be created with status %q, got %q", DraftStatusPending, draft.Status)
	}
	if strings.TrimSpace(draft.ID) == "" {
		draft.ID = protocol.NewID()
	}
	if strings.TrimSpace(draft.CreatedBy) == "" {
		return AIDraft{}, errors.New("store: AI draft created_by is required")
	}
	if draft.CreatedAt < 0 {
		return AIDraft{}, errors.New("store: AI draft created_at must not be negative")
	}
	if draft.CreatedAt == 0 {
		draft.CreatedAt = protocol.NowMS()
	}
	if err := draft.Rule.Validate(); err != nil {
		return AIDraft{}, fmt.Errorf("store: AI draft rule: %w", err)
	}

	// Review state and replay results only come from approve/reject and
	// SaveDraftReplay on an existing pending draft.
	draft.Status = DraftStatusPending
	draft.ReviewedBy = ""
	draft.ReviewedAt = 0
	draft.RuleID = ""
	draft.Replay = nil

	ruleJSON, err := json.Marshal(draft.Rule)
	if err != nil {
		return AIDraft{}, fmt.Errorf("store: marshal AI draft rule: %w", err)
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO ai_drafts (id, status, rule_json, summary, created_by, created_at,
			reviewed_by, reviewed_at, rule_id, replay_json)
		 VALUES (?, ?, ?, ?, ?, ?, '', 0, '', '')`,
		draft.ID, draft.Status, string(ruleJSON), draft.Summary, draft.CreatedBy, draft.CreatedAt)
	if err != nil {
		return AIDraft{}, fmt.Errorf("store: create AI draft %q: %w", draft.ID, err)
	}
	return draft, nil
}

func scanAIDraft(scan func(dest ...any) error) (AIDraft, error) {
	var d AIDraft
	var ruleJSON, replayJSON string
	if err := scan(&d.ID, &d.Status, &ruleJSON, &d.Summary, &d.CreatedBy,
		&d.CreatedAt, &d.ReviewedBy, &d.ReviewedAt, &d.RuleID, &replayJSON); err != nil {
		return AIDraft{}, err
	}
	if err := json.Unmarshal([]byte(ruleJSON), &d.Rule); err != nil {
		return AIDraft{}, fmt.Errorf("store: decode AI draft %q rule: %w", d.ID, err)
	}
	if strings.TrimSpace(replayJSON) != "" && replayJSON != "null" {
		var replay DraftReplay
		if err := json.Unmarshal([]byte(replayJSON), &replay); err != nil {
			return AIDraft{}, fmt.Errorf("store: decode AI draft %q replay: %w", d.ID, err)
		}
		if replay.SampleIPs == nil {
			replay.SampleIPs = []string{}
		}
		if replay.Samples == nil {
			replay.Samples = []protocol.Evidence{}
		}
		d.Replay = &replay
	}
	return d, nil
}

func getAIDraft(ctx context.Context, q dbtx, id string) (AIDraft, error) {
	row := q.QueryRowContext(ctx, `SELECT `+draftColumns+` FROM ai_drafts WHERE id = ?`, id)
	d, err := scanAIDraft(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AIDraft{}, sql.ErrNoRows
		}
		return AIDraft{}, fmt.Errorf("store: get AI draft %q: %w", id, err)
	}
	return d, nil
}

// GetAIDraft returns the draft with the given ID, or sql.ErrNoRows when it
// does not exist.
func (s *Store) GetAIDraft(ctx context.Context, id string) (AIDraft, error) {
	if strings.TrimSpace(id) == "" {
		return AIDraft{}, errors.New("store: AI draft id is required")
	}
	db, err := s.conn()
	if err != nil {
		return AIDraft{}, err
	}
	return getAIDraft(ctx, db, id)
}

// AIDraftFilter selects and paginates AI drafts. Status filters by exact
// status when non-empty. Limit <= 0 uses DefaultDraftLimit and larger values
// are capped at MaxDraftLimit.
type AIDraftFilter struct {
	Status string
	Limit  int
	Offset int
}

// ListAIDrafts returns drafts matching filter, newest first (created_at DESC,
// id DESC).
func (s *Store) ListAIDrafts(ctx context.Context, filter AIDraftFilter) ([]AIDraft, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	var where string
	var args []any
	if filter.Status != "" {
		if err := ValidateDraftStatus(filter.Status); err != nil {
			return nil, err
		}
		where = " WHERE status = ?"
		args = append(args, filter.Status)
	}
	if filter.Limit <= 0 {
		filter.Limit = DefaultDraftLimit
	}
	if filter.Limit > MaxDraftLimit {
		filter.Limit = MaxDraftLimit
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}
	args = append(args, filter.Limit, filter.Offset)

	rows, err := db.QueryContext(ctx,
		`SELECT `+draftColumns+` FROM ai_drafts`+where+
			` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list AI drafts: %w", err)
	}
	defer rows.Close()
	drafts := make([]AIDraft, 0)
	for rows.Next() {
		d, err := scanAIDraft(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan AI draft: %w", err)
		}
		drafts = append(drafts, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate AI drafts: %w", err)
	}
	return drafts, nil
}

func normalizeDraftReplay(replay DraftReplay) (DraftReplay, error) {
	if replay.ScannedLines < 0 {
		return DraftReplay{}, errors.New("store: AI draft replay scanned_lines must not be negative")
	}
	if replay.MatchCount < 0 {
		return DraftReplay{}, errors.New("store: AI draft replay match_count must not be negative")
	}
	if replay.ReplayedAt < 0 {
		return DraftReplay{}, errors.New("store: AI draft replay replayed_at must not be negative")
	}
	if replay.ReplayedAt == 0 {
		replay.ReplayedAt = protocol.NowMS()
	}
	sampleIPs := make([]string, len(replay.SampleIPs))
	for i, ip := range replay.SampleIPs {
		if err := protocol.ValidateIP(ip); err != nil {
			return DraftReplay{}, fmt.Errorf("store: AI draft replay sample_ips %d: %w", i, err)
		}
		sampleIPs[i] = ip
	}
	replay.SampleIPs = sampleIPs

	samples := make([]protocol.Evidence, len(replay.Samples))
	for i, sample := range replay.Samples {
		if err := sample.Validate(); err != nil {
			return DraftReplay{}, fmt.Errorf("store: AI draft replay sample %d: %w", i, err)
		}
		samples[i] = sample
		if sample.Fields == nil {
			samples[i].Fields = map[string]string{}
		}
	}
	replay.Samples = samples
	return replay, nil
}

// SaveDraftReplay stores the replay result for a pending draft. Only pending
// drafts may receive replay results; otherwise ErrDraftNotPending is returned.
func (s *Store) SaveDraftReplay(ctx context.Context, id string, replay DraftReplay) (AIDraft, error) {
	if strings.TrimSpace(id) == "" {
		return AIDraft{}, errors.New("store: AI draft id is required")
	}
	replay, err := normalizeDraftReplay(replay)
	if err != nil {
		return AIDraft{}, err
	}
	payload, err := json.Marshal(replay)
	if err != nil {
		return AIDraft{}, fmt.Errorf("store: marshal AI draft replay: %w", err)
	}
	var out AIDraft
	err = s.WithTx(ctx, func(tx *Tx) error {
		d, err := getAIDraft(ctx, tx, id)
		if err != nil {
			return err
		}
		if d.Status != DraftStatusPending {
			return fmt.Errorf("store: AI draft %q: %w", id, ErrDraftNotPending)
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE ai_drafts SET replay_json = ? WHERE id = ? AND status = ?`,
			string(payload), id, DraftStatusPending)
		if err != nil {
			return fmt.Errorf("store: save AI draft replay: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("store: save AI draft replay rows affected: %w", err)
		} else if n != 1 {
			return fmt.Errorf("store: AI draft %q: %w", id, ErrDraftNotPending)
		}
		d.Replay = &replay
		out = d
		return nil
	})
	if err != nil {
		return AIDraft{}, err
	}
	return out, nil
}

// GetAIDraft returns the draft with the given ID using the transaction.
func (t *Tx) GetAIDraft(ctx context.Context, id string) (AIDraft, error) {
	if t == nil || t.tx == nil {
		return AIDraft{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return AIDraft{}, errors.New("store: AI draft id is required")
	}
	return getAIDraft(ctx, t, id)
}

// TransitionAIDraftApproved moves a pending draft to approved inside the
// transaction, recording the reviewer, timestamp, and rule ID. An empty ruleID
// defaults to the draft rule's own ID. A zero reviewedAtMS uses the current
// time. Non-pending drafts return ErrDraftNotPending.
func (t *Tx) TransitionAIDraftApproved(ctx context.Context, id, reviewerID, ruleID string, reviewedAtMS int64) (AIDraft, error) {
	if t == nil || t.tx == nil {
		return AIDraft{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return AIDraft{}, errors.New("store: AI draft id is required")
	}
	if strings.TrimSpace(reviewerID) == "" {
		return AIDraft{}, errors.New("store: AI draft reviewer is required")
	}
	if reviewedAtMS < 0 {
		return AIDraft{}, errors.New("store: AI draft reviewed_at must not be negative")
	}
	if reviewedAtMS == 0 {
		reviewedAtMS = protocol.NowMS()
	}
	d, err := getAIDraft(ctx, t, id)
	if err != nil {
		return AIDraft{}, err
	}
	if d.Status != DraftStatusPending {
		return AIDraft{}, fmt.Errorf("store: AI draft %q: %w", id, ErrDraftNotPending)
	}
	if strings.TrimSpace(ruleID) == "" {
		ruleID = d.Rule.ID
	}
	res, err := t.ExecContext(ctx,
		`UPDATE ai_drafts
		 SET status = ?, reviewed_by = ?, reviewed_at = ?, rule_id = ?
		 WHERE id = ? AND status = ?`,
		DraftStatusApproved, reviewerID, reviewedAtMS, ruleID, id, DraftStatusPending)
	if err != nil {
		return AIDraft{}, fmt.Errorf("store: approve AI draft %q: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return AIDraft{}, fmt.Errorf("store: approve AI draft rows affected: %w", err)
	} else if n != 1 {
		return AIDraft{}, fmt.Errorf("store: AI draft %q: %w", id, ErrDraftNotPending)
	}
	d.Status = DraftStatusApproved
	d.ReviewedBy = reviewerID
	d.ReviewedAt = reviewedAtMS
	d.RuleID = ruleID
	return d, nil
}

// ApproveAIDraft moves a pending draft to approved, recording the reviewer,
// timestamp, and the rule ID created from the draft. An empty ruleID defaults
// to the draft rule's own ID. A zero reviewedAtMS uses the current time.
func (s *Store) ApproveAIDraft(ctx context.Context, id, reviewerID, ruleID string, reviewedAtMS int64) (AIDraft, error) {
	var out AIDraft
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.TransitionAIDraftApproved(ctx, id, reviewerID, ruleID, reviewedAtMS)
		return err
	})
	if err != nil {
		return AIDraft{}, err
	}
	return out, nil
}

// TransitionAIDraftRejected moves a pending draft to rejected inside the
// transaction, recording the reviewer and timestamp. A zero reviewedAtMS uses
// the current time. Non-pending drafts return ErrDraftNotPending.
func (t *Tx) TransitionAIDraftRejected(ctx context.Context, id, reviewerID string, reviewedAtMS int64) (AIDraft, error) {
	if t == nil || t.tx == nil {
		return AIDraft{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return AIDraft{}, errors.New("store: AI draft id is required")
	}
	if strings.TrimSpace(reviewerID) == "" {
		return AIDraft{}, errors.New("store: AI draft reviewer is required")
	}
	if reviewedAtMS < 0 {
		return AIDraft{}, errors.New("store: AI draft reviewed_at must not be negative")
	}
	if reviewedAtMS == 0 {
		reviewedAtMS = protocol.NowMS()
	}
	d, err := getAIDraft(ctx, t, id)
	if err != nil {
		return AIDraft{}, err
	}
	if d.Status != DraftStatusPending {
		return AIDraft{}, fmt.Errorf("store: AI draft %q: %w", id, ErrDraftNotPending)
	}
	res, err := t.ExecContext(ctx,
		`UPDATE ai_drafts
		 SET status = ?, reviewed_by = ?, reviewed_at = ?
		 WHERE id = ? AND status = ?`,
		DraftStatusRejected, reviewerID, reviewedAtMS, id, DraftStatusPending)
	if err != nil {
		return AIDraft{}, fmt.Errorf("store: reject AI draft %q: %w", id, err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return AIDraft{}, fmt.Errorf("store: reject AI draft rows affected: %w", err)
	} else if n != 1 {
		return AIDraft{}, fmt.Errorf("store: AI draft %q: %w", id, ErrDraftNotPending)
	}
	d.Status = DraftStatusRejected
	d.ReviewedBy = reviewerID
	d.ReviewedAt = reviewedAtMS
	return d, nil
}

// RejectAIDraft moves a pending draft to rejected, recording the reviewer and
// timestamp. A zero reviewedAtMS uses the current time.
func (s *Store) RejectAIDraft(ctx context.Context, id, reviewerID string, reviewedAtMS int64) (AIDraft, error) {
	var out AIDraft
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.TransitionAIDraftRejected(ctx, id, reviewerID, reviewedAtMS)
		return err
	})
	if err != nil {
		return AIDraft{}, err
	}
	return out, nil
}
