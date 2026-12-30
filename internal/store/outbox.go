package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/fugare/fugare/internal/protocol"
)

// Outbox kinds processed after the enclosing business transaction commits.
const (
	OutboxKindPolicy     = "policy"
	OutboxKindLogSources = "log_sources"
)

// OutboxEntry is one pending post-commit delivery task.
type OutboxEntry struct {
	ID           int64
	Kind         string
	ServerID     string
	ClaimedUntil int64
}

// EnqueueOutbox inserts a delivery task using tx so it commits atomically with
// the business change and audit entry. It returns the row id used to
// acknowledge (delete) the task after successful delivery.
func (t *Tx) EnqueueOutbox(ctx context.Context, kind, serverID string) (int64, error) {
	if t == nil || t.tx == nil {
		return 0, errors.New("store: nil transaction")
	}
	if kind == "" {
		return 0, errors.New("store: outbox kind is required")
	}
	res, err := t.ExecContext(ctx,
		`INSERT INTO outbox (kind, server_id, created_at) VALUES (?, ?, ?)`,
		kind, serverID, protocol.NowMS())
	if err != nil {
		return 0, fmt.Errorf("store: enqueue outbox %q: %w", kind, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: outbox id: %w", err)
	}
	return id, nil
}

// ClaimOutbox attempts to lease outbox task id until leaseUntilMS. It returns
// true only when the row existed and was claimable at nowMS (claimed_until <=
// nowMS), so at most one publisher works on a row at a time.
func (s *Store) ClaimOutbox(ctx context.Context, id, nowMS, leaseUntilMS int64) (bool, error) {
	if leaseUntilMS <= nowMS {
		return false, errors.New("store: outbox lease must end in the future")
	}
	db, err := s.conn()
	if err != nil {
		return false, err
	}
	res, err := db.ExecContext(ctx,
		`UPDATE outbox SET claimed_until = ? WHERE id = ? AND claimed_until <= ?`,
		leaseUntilMS, id, nowMS)
	if err != nil {
		return false, fmt.Errorf("store: claim outbox %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: claim outbox %d rows: %w", id, err)
	}
	return n == 1, nil
}

// ReleaseOutboxClaim clears a lease only if the row is still held by the same
// lease timestamp, so a stale publisher cannot release another worker's claim.
func (s *Store) ReleaseOutboxClaim(ctx context.Context, id, claimedUntilMS int64) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE outbox SET claimed_until = 0 WHERE id = ? AND claimed_until = ?`,
		id, claimedUntilMS); err != nil {
		return fmt.Errorf("store: release outbox %d: %w", id, err)
	}
	return nil
}

// DeleteOutboxClaimed acknowledges a delivered task only if the row is still
// held by the same lease timestamp.
func (s *Store) DeleteOutboxClaimed(ctx context.Context, id, claimedUntilMS int64) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx,
		`DELETE FROM outbox WHERE id = ? AND claimed_until = ?`,
		id, claimedUntilMS); err != nil {
		return fmt.Errorf("store: delete outbox %d: %w", id, err)
	}
	return nil
}

func (s *Store) DeleteOutbox(ctx context.Context, id int64) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM outbox WHERE id = ?`, id); err != nil {
		return fmt.Errorf("store: delete outbox %d: %w", id, err)
	}
	return nil
}

func normalizeOutboxLimit(limit int) int {
	if limit <= 0 || limit > 1000 {
		return 100
	}
	return limit
}

// ListOutbox returns pending delivery tasks in insertion order, bounded to
// limit rows so a large backlog is processed in chunks.
func (s *Store) ListOutbox(ctx context.Context, limit int) ([]OutboxEntry, error) {
	return s.listOutbox(ctx,
		`SELECT id, kind, server_id, claimed_until FROM outbox ORDER BY id ASC LIMIT ?`,
		normalizeOutboxLimit(limit))
}

// ListClaimableOutbox returns outbox tasks whose lease is free or expired at
// nowMS, in insertion order, bounded to limit rows.
func (s *Store) ListClaimableOutbox(ctx context.Context, nowMS int64, limit int) ([]OutboxEntry, error) {
	return s.listOutbox(ctx,
		`SELECT id, kind, server_id, claimed_until FROM outbox WHERE claimed_until <= ? ORDER BY id ASC LIMIT ?`,
		nowMS, normalizeOutboxLimit(limit))
}

func (s *Store) listOutbox(ctx context.Context, query string, args ...any) ([]OutboxEntry, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list outbox: %w", err)
	}
	defer rows.Close()
	out := make([]OutboxEntry, 0)
	for rows.Next() {
		var e OutboxEntry
		if err := rows.Scan(&e.ID, &e.Kind, &e.ServerID, &e.ClaimedUntil); err != nil {
			return nil, fmt.Errorf("store: scan outbox: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate outbox: %w", err)
	}
	return out, nil
}
