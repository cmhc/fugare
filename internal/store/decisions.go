package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

// ErrDecisionNotFound is returned when a decision id does not exist.
var ErrDecisionNotFound error = apperr.Sentinel(protocol.ErrCodeNotFound, "store: decision not found")

// Decision store errors.
var (
	// ErrDecisionFinalized is returned when attempting to transition a
	// removed or expired decision to another status.
	ErrDecisionFinalized = errors.New("store: decision is finalized")
)

// Decision pagination defaults.
const (
	DefaultDecisionLimit = protocol.DefaultDecisionLimit
	MaxDecisionLimit     = protocol.MaxDecisionLimit
)

const decisionSelectColumns = `id, scope, server_id, ip, action, rule_id, reason,
	duration_seconds, expires_at, status, source, created_by, created_at`

func scanDecision(sc rowScanner) (protocol.Decision, error) {
	var d protocol.Decision
	if err := sc.Scan(
		&d.ID, &d.Scope, &d.ServerID, &d.IP, &d.Action, &d.RuleID, &d.Reason,
		&d.DurationSeconds, &d.ExpiresAt, &d.Status, &d.Source, &d.CreatedBy, &d.CreatedAt,
	); err != nil {
		return protocol.Decision{}, err
	}
	return d, nil
}

func getDecisionQ(ctx context.Context, q dbtx, id string) (protocol.Decision, error) {
	if strings.TrimSpace(id) == "" {
		return protocol.Decision{}, errors.New("store: decision id is required")
	}
	row := q.QueryRowContext(ctx, `SELECT `+decisionSelectColumns+` FROM decisions WHERE id = ?`, id)
	d, err := scanDecision(row)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return protocol.Decision{}, ErrDecisionNotFound
	case err != nil:
		return protocol.Decision{}, fmt.Errorf("store: get decision %q: %w", id, err)
	default:
		return d, nil
	}
}

// CreateDecision validates and inserts d idempotently by decision id. When a
// decision with the same id already exists (in any status, including removed
// or expired) it is returned unchanged with created=false; an existing row is
// never overwritten or revived.
func (s *Store) CreateDecision(ctx context.Context, d protocol.Decision) (protocol.Decision, bool, error) {
	if err := d.Validate(); err != nil {
		return protocol.Decision{}, false, err
	}
	var (
		out     protocol.Decision
		created bool
	)
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, created, err = tx.CreateDecision(ctx, d)
		return err
	})
	if err != nil {
		return protocol.Decision{}, false, err
	}
	return out, created, nil
}

// CreateDecision validates and inserts d idempotently by decision id using
// the transaction, with the same semantics as Store.CreateDecision.
func (t *Tx) CreateDecision(ctx context.Context, d protocol.Decision) (protocol.Decision, bool, error) {
	if t == nil || t.tx == nil {
		return protocol.Decision{}, false, errors.New("store: nil transaction")
	}
	if err := d.Validate(); err != nil {
		return protocol.Decision{}, false, err
	}
	res, err := t.ExecContext(ctx,
		`INSERT INTO decisions (
			id, scope, server_id, ip, action, rule_id, reason,
			duration_seconds, expires_at, status, source, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO NOTHING`,
		d.ID, d.Scope, d.ServerID, d.IP, d.Action, d.RuleID, d.Reason,
		d.DurationSeconds, d.ExpiresAt, d.Status, d.Source, d.CreatedBy, d.CreatedAt,
	)
	if err != nil {
		return protocol.Decision{}, false, fmt.Errorf("store: insert decision %q: %w", d.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return protocol.Decision{}, false, fmt.Errorf("store: insert decision %q rows: %w", d.ID, err)
	}
	if n == 1 {
		return d, true, nil
	}
	existing, err := getDecisionQ(ctx, t, d.ID)
	if err != nil {
		return protocol.Decision{}, false, err
	}
	return existing, false, nil
}

// GetDecision loads a decision by ID using the transaction. It returns
// ErrDecisionNotFound when missing.
func (t *Tx) GetDecision(ctx context.Context, id string) (protocol.Decision, error) {
	if t == nil || t.tx == nil {
		return protocol.Decision{}, errors.New("store: nil transaction")
	}
	return getDecisionQ(ctx, t, id)
}

// UpdateDecisionStatus transitions an active decision to removed or expired.
// Setting the current status is an idempotent no-op. Removed and expired
// decisions are final and cannot transition to another status (so an old
// event can never revive them).
func (s *Store) UpdateDecisionStatus(ctx context.Context, id, status string) (protocol.Decision, error) {
	if strings.TrimSpace(id) == "" {
		return protocol.Decision{}, errors.New("store: decision id is required")
	}
	switch status {
	case protocol.StatusActive, protocol.StatusExpired, protocol.StatusRemoved:
	default:
		return protocol.Decision{}, fmt.Errorf("store: invalid decision status %q", status)
	}
	var out protocol.Decision
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.UpdateDecisionStatus(ctx, id, status)
		return err
	})
	if err != nil {
		return protocol.Decision{}, err
	}
	return out, nil
}

// UpdateDecisionStatus transitions a decision status using the transaction,
// with the same semantics as Store.UpdateDecisionStatus.
func (t *Tx) UpdateDecisionStatus(ctx context.Context, id, status string) (protocol.Decision, error) {
	if t == nil || t.tx == nil {
		return protocol.Decision{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return protocol.Decision{}, errors.New("store: decision id is required")
	}
	switch status {
	case protocol.StatusActive, protocol.StatusExpired, protocol.StatusRemoved:
	default:
		return protocol.Decision{}, fmt.Errorf("store: invalid decision status %q", status)
	}
	existing, err := getDecisionQ(ctx, t, id)
	if err != nil {
		return protocol.Decision{}, err
	}
	if existing.Status == status {
		return existing, nil
	}
	if existing.Status != protocol.StatusActive {
		return protocol.Decision{}, fmt.Errorf("%w: decision %q is %s", ErrDecisionFinalized, id, existing.Status)
	}
	res, err := t.ExecContext(ctx,
		`UPDATE decisions SET status = ? WHERE id = ? AND status = ?`,
		status, id, protocol.StatusActive)
	if err != nil {
		return protocol.Decision{}, fmt.Errorf("store: update decision %q status: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return protocol.Decision{}, fmt.Errorf("store: update decision %q rows: %w", id, err)
	}
	if n != 1 {
		return protocol.Decision{}, ErrDecisionNotFound
	}
	existing.Status = status
	return existing, nil
}

func (s *Store) MarkDecisionRemoved(ctx context.Context, id string) (protocol.Decision, error) {
	return s.UpdateDecisionStatus(ctx, id, protocol.StatusRemoved)
}

func (s *Store) MarkDecisionExpired(ctx context.Context, id string) (protocol.Decision, error) {
	return s.UpdateDecisionStatus(ctx, id, protocol.StatusExpired)
}

func listExpiredDecisionIDsQ(ctx context.Context, q dbtx, nowMS int64) ([]string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT id FROM decisions WHERE status = ? AND expires_at <= ?`,
		protocol.StatusActive, nowMS)
	if err != nil {
		return nil, fmt.Errorf("store: list expired decisions: %w", err)
	}
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: scan expired decision: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("store: iterate expired decisions: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("store: close expired decisions: %w", err)
	}
	return ids, nil
}

// ListExpiredDecisionIDs returns the ids of active decisions whose expires_at
// is at or before nowMS.
func (s *Store) ListExpiredDecisionIDs(ctx context.Context, nowMS int64) ([]string, error) {
	if nowMS <= 0 {
		return nil, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return listExpiredDecisionIDsQ(ctx, db, nowMS)
}

// ListExpiredDecisionIDs returns the ids of active decisions whose expires_at
// is at or before nowMS using the transaction.
func (t *Tx) ListExpiredDecisionIDs(ctx context.Context, nowMS int64) ([]string, error) {
	if t == nil || t.tx == nil {
		return nil, errors.New("store: nil transaction")
	}
	if nowMS <= 0 {
		return nil, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	return listExpiredDecisionIDsQ(ctx, t, nowMS)
}

func (s *Store) GetDecision(ctx context.Context, id string) (protocol.Decision, error) {
	db, err := s.conn()
	if err != nil {
		return protocol.Decision{}, err
	}
	return getDecisionQ(ctx, db, id)
}

// DecisionFilter selects and paginates decisions. SinceMS and UntilMS are
// inclusive Unix millisecond bounds on created_at; zero means unbounded.
// Limit <= 0 uses DefaultDecisionLimit and larger values are capped at
// MaxDecisionLimit.
type DecisionFilter struct {
	ServerID string
	Scope    string
	Status   string
	Source   string
	Action   string
	RuleID   string
	IP       string
	SinceMS  int64
	UntilMS  int64
	Limit    int
	Offset   int
}

func decisionWhere(f DecisionFilter) (string, []any) {
	var clauses []string
	var args []any
	add := func(clause string, arg any) {
		clauses = append(clauses, clause)
		args = append(args, arg)
	}
	if f.ServerID != "" {
		add("server_id = ?", f.ServerID)
	}
	if f.Scope != "" {
		add("scope = ?", f.Scope)
	}
	if f.Status != "" {
		add("status = ?", f.Status)
	}
	if f.Source != "" {
		add("source = ?", f.Source)
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	if f.RuleID != "" {
		add("rule_id = ?", f.RuleID)
	}
	if f.IP != "" {
		ip := f.IP
		if addr, err := protocol.ParseIP(ip); err == nil {
			ip = addr.String()
		}
		add("ip = ?", ip)
	}
	if f.SinceMS > 0 {
		add("created_at >= ?", f.SinceMS)
	}
	if f.UntilMS > 0 {
		add("created_at <= ?", f.UntilMS)
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func normalizeDecisionFilter(f DecisionFilter) DecisionFilter {
	if f.Limit <= 0 {
		f.Limit = DefaultDecisionLimit
	}
	if f.Limit > MaxDecisionLimit {
		f.Limit = MaxDecisionLimit
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	return f
}

// ListDecisions returns decisions matching filter, newest created first.
func (s *Store) ListDecisions(ctx context.Context, filter DecisionFilter) ([]protocol.Decision, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	filter = normalizeDecisionFilter(filter)
	where, args := decisionWhere(filter)
	query := `SELECT ` + decisionSelectColumns + ` FROM decisions` + where +
		` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.Limit, filter.Offset)

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list decisions: %w", err)
	}
	defer rows.Close()
	decisions := make([]protocol.Decision, 0)
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan decision: %w", err)
		}
		decisions = append(decisions, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate decisions: %w", err)
	}
	return decisions, nil
}

// CountDecisions returns the number of decisions matching filter, ignoring
// Limit and Offset.
func (s *Store) CountDecisions(ctx context.Context, filter DecisionFilter) (int64, error) {
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	where, args := decisionWhere(filter)
	var total int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM decisions`+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("store: count decisions: %w", err)
	}
	return total, nil
}

func activeCenterDecisionsQ(ctx context.Context, q dbtx, serverID string, nowMS int64) ([]protocol.Decision, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT `+decisionSelectColumns+` FROM decisions
		 WHERE status = ? AND expires_at > ? AND (scope = ? OR (server_id = ? AND server_id <> ''))
		 ORDER BY created_at ASC, id ASC`,
		protocol.StatusActive, nowMS, protocol.ScopeGlobal, serverID)
	if err != nil {
		return nil, fmt.Errorf("store: list active center decisions: %w", err)
	}
	defer rows.Close()
	decisions := make([]protocol.Decision, 0)
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan active center decision: %w", err)
		}
		decisions = append(decisions, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active center decisions: %w", err)
	}
	return decisions, nil
}

// ListActiveCenterDecisions returns every active, unexpired decision relevant
// to serverID: status=active, expires_at > nowMS, and scope=global or
// server_id=serverID. Results are ordered by created_at then id.
func (s *Store) ListActiveCenterDecisions(ctx context.Context, serverID string, nowMS int64) ([]protocol.Decision, error) {
	if nowMS <= 0 {
		return nil, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return activeCenterDecisionsQ(ctx, db, serverID, nowMS)
}

// ListAllActiveDecisions returns every active, unexpired decision across all
// scopes and servers ordered by created_at then id.
func (s *Store) ListAllActiveDecisions(ctx context.Context, nowMS int64) ([]protocol.Decision, error) {
	if nowMS <= 0 {
		return nil, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT `+decisionSelectColumns+` FROM decisions
		 WHERE status = ? AND expires_at > ?
		 ORDER BY created_at ASC, id ASC`,
		protocol.StatusActive, nowMS)
	if err != nil {
		return nil, fmt.Errorf("store: list all active decisions: %w", err)
	}
	defer rows.Close()
	decisions := make([]protocol.Decision, 0)
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan active decision: %w", err)
		}
		decisions = append(decisions, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active decisions: %w", err)
	}
	return decisions, nil
}

// ListAllActiveDecisions returns every active, unexpired decision across all
// scopes and servers using the transaction, ordered by created_at then id.
func (t *Tx) ListAllActiveDecisions(ctx context.Context, nowMS int64) ([]protocol.Decision, error) {
	if t == nil || t.tx == nil {
		return nil, errors.New("store: nil transaction")
	}
	if nowMS <= 0 {
		return nil, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	rows, err := t.QueryContext(ctx,
		`SELECT `+decisionSelectColumns+` FROM decisions
		 WHERE status = ? AND expires_at > ?
		 ORDER BY created_at ASC, id ASC`,
		protocol.StatusActive, nowMS)
	if err != nil {
		return nil, fmt.Errorf("store: list all active decisions: %w", err)
	}
	defer rows.Close()
	decisions := make([]protocol.Decision, 0)
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan active decision: %w", err)
		}
		decisions = append(decisions, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active decisions: %w", err)
	}
	return decisions, nil
}

// ActiveCenterDecisionIDs returns the ids of ListActiveCenterDecisions in the
// same order.
func (s *Store) ActiveCenterDecisionIDs(ctx context.Context, serverID string, nowMS int64) ([]string, error) {
	decisions, err := s.ListActiveCenterDecisions(ctx, serverID, nowMS)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(decisions))
	for i, d := range decisions {
		ids[i] = d.ID
	}
	return ids, nil
}
