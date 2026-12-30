package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

const decisionColumns = `id, scope, server_id, ip, action, rule_id, reason,
	duration_seconds, expires_at, status, source, created_by, created_at`

type rowScanner interface {
	Scan(dest ...any) error
}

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

func queryDecisions(ctx context.Context, q dbtx, query string, args ...any) ([]protocol.Decision, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("state: list decisions: %w", err)
	}
	defer rows.Close()
	out := make([]protocol.Decision, 0)
	for rows.Next() {
		d, err := scanDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("state: scan decision: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("state: iterate decisions: %w", err)
	}
	return out, nil
}

// UpsertDecision validates and inserts d, replacing any existing row with the
// same id (including refreshing expires_at and source).
func (s *Store) UpsertDecision(ctx context.Context, d protocol.Decision) error {
	if err := d.Validate(); err != nil {
		return err
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO decisions (
			id, scope, server_id, ip, action, rule_id, reason,
			duration_seconds, expires_at, status, source, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			scope = excluded.scope,
			server_id = excluded.server_id,
			ip = excluded.ip,
			action = excluded.action,
			rule_id = excluded.rule_id,
			reason = excluded.reason,
			duration_seconds = excluded.duration_seconds,
			expires_at = excluded.expires_at,
			status = excluded.status,
			source = excluded.source,
			created_by = excluded.created_by,
			created_at = excluded.created_at`,
		d.ID, d.Scope, d.ServerID, d.IP, d.Action, d.RuleID, d.Reason,
		d.DurationSeconds, d.ExpiresAt, d.Status, d.Source, d.CreatedBy, d.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("state: upsert decision %q: %w", d.ID, err)
	}
	return nil
}

func (s *Store) GetDecision(ctx context.Context, id string) (protocol.Decision, error) {
	if strings.TrimSpace(id) == "" {
		return protocol.Decision{}, errors.New("state: decision id is required")
	}
	db, err := s.conn()
	if err != nil {
		return protocol.Decision{}, err
	}
	row := db.QueryRowContext(ctx, `SELECT `+decisionColumns+` FROM decisions WHERE id = ?`, id)
	d, err := scanDecision(row)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return protocol.Decision{}, ErrDecisionNotFound
	case err != nil:
		return protocol.Decision{}, fmt.Errorf("state: get decision %q: %w", id, err)
	default:
		return d, nil
	}
}

func (s *Store) DeleteDecision(ctx context.Context, id string) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, errors.New("state: decision id is required")
	}
	var deleted bool
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM decisions WHERE id = ?`, id)
		if err != nil {
			return fmt.Errorf("state: delete decision %q: %w", id, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("state: delete decision %q rows: %w", id, err)
		}
		deleted = n > 0
		if _, err := tx.ExecContext(ctx, `DELETE FROM reported_decisions WHERE decision_id = ?`, id); err != nil {
			return fmt.Errorf("state: clear reported decision %q: %w", id, err)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return deleted, nil
}

// MarkDecisionReported records that the center acknowledged the rule_match
// event for decisionID. Marking a decision that no longer exists is a no-op.
func (s *Store) MarkDecisionReported(ctx context.Context, decisionID string) error {
	decisionID = strings.TrimSpace(decisionID)
	if decisionID == "" {
		return errors.New("state: decision id is required")
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT OR IGNORE INTO reported_decisions (decision_id)
		 SELECT ? WHERE EXISTS (SELECT 1 FROM decisions WHERE id = ?)`,
		decisionID, decisionID)
	if err != nil {
		return fmt.Errorf("state: mark decision %q reported: %w", decisionID, err)
	}
	return nil
}

// ReportedDecisionIDs returns the ids of decisions whose rule_match event was
// acknowledged by the center, ordered by decision id.
func (s *Store) ReportedDecisionIDs(ctx context.Context) ([]string, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT decision_id FROM reported_decisions ORDER BY decision_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("state: list reported decisions: %w", err)
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("state: scan reported decision: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("state: iterate reported decisions: %w", err)
	}
	return ids, nil
}

// ListDecisions returns every decision ordered by created_at then id.
func (s *Store) ListDecisions(ctx context.Context) ([]protocol.Decision, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return queryDecisions(ctx, db,
		`SELECT `+decisionColumns+` FROM decisions ORDER BY created_at ASC, id ASC`)
}

// ListDecisionsBySource returns decisions with the given source ordered by
// created_at then id.
func (s *Store) ListDecisionsBySource(ctx context.Context, source string) ([]protocol.Decision, error) {
	if source != protocol.SourceAgentRule && source != protocol.SourceCenter {
		return nil, fmt.Errorf("state: invalid decision source %q", source)
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return queryDecisions(ctx, db,
		`SELECT `+decisionColumns+` FROM decisions WHERE source = ? ORDER BY created_at ASC, id ASC`, source)
}

// ListDecisionsByScope returns decisions with the given scope ordered by
// created_at then id.
func (s *Store) ListDecisionsByScope(ctx context.Context, scope string) ([]protocol.Decision, error) {
	if scope != protocol.ScopeLocal && scope != protocol.ScopeGlobal {
		return nil, fmt.Errorf("state: invalid decision scope %q", scope)
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return queryDecisions(ctx, db,
		`SELECT `+decisionColumns+` FROM decisions WHERE scope = ? ORDER BY created_at ASC, id ASC`, scope)
}

// ListCenterManagedDecisions returns decisions managed by the center:
// source=center or scope=global (global rule decisions are reconciled against
// the center's active_center_decision_ids).
func (s *Store) ListCenterManagedDecisions(ctx context.Context) ([]protocol.Decision, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return queryDecisions(ctx, db,
		`SELECT `+decisionColumns+` FROM decisions
		 WHERE source = ? OR scope = ?
		 ORDER BY created_at ASC, id ASC`,
		protocol.SourceCenter, protocol.ScopeGlobal)
}

// ActiveDecisions returns decisions that are active bans with expires_at after
// nowMS, ordered by expires_at then id.
func (s *Store) ActiveDecisions(ctx context.Context, nowMS int64) ([]protocol.Decision, error) {
	if nowMS <= 0 {
		return nil, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return queryDecisions(ctx, db,
		`SELECT `+decisionColumns+` FROM decisions
		 WHERE status = ? AND action = ? AND expires_at > ?
		 ORDER BY expires_at ASC, id ASC`,
		protocol.StatusActive, protocol.ActionBan, nowMS)
}

// ActiveBanIPs returns the distinct IPs with an active, unexpired ban decision.
func (s *Store) ActiveBanIPs(ctx context.Context, nowMS int64) ([]string, error) {
	if nowMS <= 0 {
		return nil, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT DISTINCT ip FROM decisions
		 WHERE status = ? AND action = ? AND expires_at > ?
		 ORDER BY ip ASC`,
		protocol.StatusActive, protocol.ActionBan, nowMS)
	if err != nil {
		return nil, fmt.Errorf("state: list active ban ips: %w", err)
	}
	defer rows.Close()
	ips := make([]string, 0)
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, fmt.Errorf("state: scan active ban ip: %w", err)
		}
		ips = append(ips, ip)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("state: iterate active ban ips: %w", err)
	}
	return ips, nil
}

// HasActiveDecisionForIP reports whether ip still has any active, unexpired
// ban decision.
func (s *Store) HasActiveDecisionForIP(ctx context.Context, ip string, nowMS int64) (bool, error) {
	if err := protocol.ValidateIP(ip); err != nil {
		return false, err
	}
	if nowMS <= 0 {
		return false, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return false, err
	}
	var one int
	err = db.QueryRowContext(ctx,
		`SELECT 1 FROM decisions
		 WHERE ip = ? AND status = ? AND action = ? AND expires_at > ?
		 LIMIT 1`,
		ip, protocol.StatusActive, protocol.ActionBan, nowMS).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("state: query active decision for %q: %w", ip, err)
	default:
		return true, nil
	}
}

// ExpiredDecisions returns active ban decisions whose expires_at is at or
// before nowMS, ordered by expires_at then id.
func (s *Store) ExpiredDecisions(ctx context.Context, nowMS int64) ([]protocol.Decision, error) {
	if nowMS <= 0 {
		return nil, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return queryDecisions(ctx, db,
		`SELECT `+decisionColumns+` FROM decisions
		 WHERE status = ? AND action = ? AND expires_at <= ?
		 ORDER BY expires_at ASC, id ASC`,
		protocol.StatusActive, protocol.ActionBan, nowMS)
}

// RemoveExpiredDecisions deletes active ban decisions whose expires_at is at
// or before nowMS and returns the removed rows.
func (s *Store) RemoveExpiredDecisions(ctx context.Context, nowMS int64) ([]protocol.Decision, error) {
	if nowMS <= 0 {
		return nil, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	var removed []protocol.Decision
	err := s.WithTx(ctx, func(tx *sql.Tx) error {
		expired, err := queryDecisions(ctx, tx,
			`SELECT `+decisionColumns+` FROM decisions
			 WHERE status = ? AND action = ? AND expires_at <= ?
			 ORDER BY expires_at ASC, id ASC`,
			protocol.StatusActive, protocol.ActionBan, nowMS)
		if err != nil {
			return err
		}
		for _, d := range expired {
			if _, err := tx.ExecContext(ctx, `DELETE FROM decisions WHERE id = ?`, d.ID); err != nil {
				return fmt.Errorf("state: delete expired decision %q: %w", d.ID, err)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM reported_decisions WHERE decision_id = ?`, d.ID); err != nil {
				return fmt.Errorf("state: clear reported expired decision %q: %w", d.ID, err)
			}
		}
		removed = expired
		return nil
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}
