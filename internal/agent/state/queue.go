package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fugare/fugare/internal/protocol"
)

// EnqueueResult reports the outcome of EnqueueEvent. Events may be removed
// both because they are older than EventRetention and because the queue was at
// capacity.
type EnqueueResult struct {
	// DroppedExpired is the number of events removed by the 24-hour cleanup.
	DroppedExpired int
	// DroppedOldest is the number of oldest events evicted to respect the
	// 10000-event cap.
	DroppedOldest int
	// QueueDepth is the number of events in the queue after the operation.
	QueueDepth int
}

func (r EnqueueResult) Dropped() int {
	return r.DroppedExpired + r.DroppedOldest
}

// EnqueueEvent persists ev at the tail of the offline event queue, then
// removes events older than EventRetention (24h) relative to nowMS and, if the
// queue still exceeds its capacity (10000), discards the oldest events to make
// room. Enqueuing an event whose id is already queued is a no-op (the existing
// row is kept). The returned result reports how many events were dropped.
func (s *Store) EnqueueEvent(ctx context.Context, ev protocol.Event, nowMS int64) (EnqueueResult, error) {
	if nowMS <= 0 {
		return EnqueueResult{}, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	if err := ev.Validate(); err != nil {
		return EnqueueResult{}, err
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return EnqueueResult{}, fmt.Errorf("state: marshal event: %w", err)
	}
	cutoff := nowMS - EventRetentionMS
	var res EnqueueResult
	err = s.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO event_queue (id, payload, ts) VALUES (?, ?, ?)
			 ON CONFLICT(id) DO NOTHING`,
			ev.ID, string(payload), ev.TS); err != nil {
			return fmt.Errorf("state: insert queued event %q: %w", ev.ID, err)
		}

		del, err := tx.ExecContext(ctx, `DELETE FROM event_queue WHERE ts < ?`, cutoff)
		if err != nil {
			return fmt.Errorf("state: cleanup expired events: %w", err)
		}
		expired, err := del.RowsAffected()
		if err != nil {
			return fmt.Errorf("state: count expired events: %w", err)
		}
		res.DroppedExpired = int(expired)

		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_queue`).Scan(&count); err != nil {
			return fmt.Errorf("state: count queued events: %w", err)
		}
		if count > s.queueMax {
			evict := count - s.queueMax
			del, err := tx.ExecContext(ctx,
				`DELETE FROM event_queue WHERE rowid IN (
					SELECT rowid FROM event_queue ORDER BY ts ASC, rowid ASC LIMIT ?
				)`, evict)
			if err != nil {
				return fmt.Errorf("state: evict oldest events: %w", err)
			}
			n, err := del.RowsAffected()
			if err != nil {
				return fmt.Errorf("state: count evicted events: %w", err)
			}
			res.DroppedOldest = int(n)
			count -= int(n)
		}
		res.QueueDepth = count
		return nil
	})
	if err != nil {
		return EnqueueResult{}, err
	}
	return res, nil
}

// CleanupEvents deletes queued events whose ts is older than EventRetention
// (24h) relative to nowMS and returns the number of removed events.
func (s *Store) CleanupEvents(ctx context.Context, nowMS int64) (int64, error) {
	if nowMS <= 0 {
		return 0, errors.New("state: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	res, err := db.ExecContext(ctx,
		`DELETE FROM event_queue WHERE ts < ?`, nowMS-EventRetentionMS)
	if err != nil {
		return 0, fmt.Errorf("state: cleanup expired events: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("state: count cleaned events: %w", err)
	}
	return n, nil
}

// PeekEvent returns the oldest queued event in FIFO order (ts then insertion
// order). The second return value is false when the queue is empty.
func (s *Store) PeekEvent(ctx context.Context) (protocol.Event, bool, error) {
	db, err := s.conn()
	if err != nil {
		return protocol.Event{}, false, err
	}
	var payload string
	err = db.QueryRowContext(ctx,
		`SELECT payload FROM event_queue ORDER BY ts ASC, rowid ASC LIMIT 1`).Scan(&payload)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return protocol.Event{}, false, nil
	case err != nil:
		return protocol.Event{}, false, fmt.Errorf("state: peek event: %w", err)
	}
	ev, err := decodeQueuedEvent(payload)
	if err != nil {
		return protocol.Event{}, false, err
	}
	return ev, true, nil
}

// PeekEvents returns up to limit queued events in FIFO order (ts then
// insertion order). A limit <= 0 returns every queued event.
func (s *Store) PeekEvents(ctx context.Context, limit int) ([]protocol.Event, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	query := `SELECT payload FROM event_queue ORDER BY ts ASC, rowid ASC`
	var args []any
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("state: list queued events: %w", err)
	}
	defer rows.Close()
	out := make([]protocol.Event, 0)
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, fmt.Errorf("state: scan queued event: %w", err)
		}
		ev, err := decodeQueuedEvent(payload)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("state: iterate queued events: %w", err)
	}
	return out, nil
}

// AckEvent removes the queued event with id after the center acknowledged it
// (or after a permanent error). It reports whether a row was deleted.
func (s *Store) AckEvent(ctx context.Context, id string) (bool, error) {
	if id == "" {
		return false, errors.New("state: event id is required")
	}
	db, err := s.conn()
	if err != nil {
		return false, err
	}
	res, err := db.ExecContext(ctx, `DELETE FROM event_queue WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("state: ack queued event %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("state: ack queued event %q rows: %w", id, err)
	}
	return n > 0, nil
}

func (s *Store) EventQueueDepth(ctx context.Context) (int, error) {
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	return eventQueueDepthQ(ctx, db)
}

func eventQueueDepthQ(ctx context.Context, q dbtx) (int, error) {
	var depth int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_queue`).Scan(&depth); err != nil {
		return 0, fmt.Errorf("state: count queued events: %w", err)
	}
	return depth, nil
}

func decodeQueuedEvent(payload string) (protocol.Event, error) {
	var ev protocol.Event
	if err := json.Unmarshal([]byte(payload), &ev); err != nil {
		return protocol.Event{}, fmt.Errorf("state: decode queued event: %w", err)
	}
	return ev, nil
}
