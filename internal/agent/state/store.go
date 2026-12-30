// Package state implements the agent's local durable state: a single SQLite
// database in WAL mode holding local decisions, the latest policy snapshot,
// paused rules, the bounded offline event queue, and a key/value meta table,
// plus atomic 0600 credential storage.
package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// Sentinel errors returned by the local state store.
var (
	// ErrClosed is returned when an operation is attempted on a closed store.
	ErrClosed = errors.New("state: store is closed")
	// ErrDecisionNotFound is returned when a decision id does not exist.
	ErrDecisionNotFound = errors.New("state: decision not found")
	// ErrPolicyNotFound is returned when no policy snapshot has been stored yet.
	ErrPolicyNotFound = errors.New("state: policy snapshot not found")
)

const (
	busyTimeoutMS = 5000

	// MaxQueueEvents is the maximum number of events kept in the offline queue.
	MaxQueueEvents = 10000
	// EventRetention is how long a queued event is retained before cleanup.
	EventRetention = 24 * time.Hour
	// EventRetentionMS is EventRetention in Unix milliseconds.
	EventRetentionMS = int64(EventRetention / time.Millisecond)
)

// Store wraps the agent's local SQLite database.
type Store struct {
	db       *sql.DB
	closed   atomic.Bool
	queueMax int
}

// dbtx is the subset of *sql.DB and *sql.Tx used by shared query helpers.
type dbtx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Open opens (creating it if necessary) the agent database at path. It enables
// WAL journaling, sets busy_timeout to 5000 ms, uses synchronous=NORMAL, and
// applies the schema.
//
// The pool is limited to one connection so that connection-scoped PRAGMAs
// apply to every statement.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("state: database path is required")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("state: open database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: ping database: %w", err)
	}
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: enable WAL: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		_ = db.Close()
		return nil, fmt.Errorf("state: journal_mode is %q, want wal", mode)
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout=%d", busyTimeoutMS)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: set busy_timeout: %w", err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA synchronous=NORMAL"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: set synchronous: %w", err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: enable foreign_keys: %w", err)
	}
	st := &Store{db: db, queueMax: MaxQueueEvents}
	if err := st.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

// Close closes the underlying database. Subsequent operations return ErrClosed.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if s.closed.Swap(true) {
		return nil
	}
	return s.db.Close()
}

func (s *Store) conn() (*sql.DB, error) {
	if s == nil || s.db == nil || s.closed.Load() {
		return nil, ErrClosed
	}
	return s.db, nil
}

// WithTx runs fn in a transaction. It commits when fn returns nil and rolls
// back when fn returns an error or panics (the panic is re-raised).
func (s *Store) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("state: begin tx: %w", err)
	}
	done := false
	defer func() {
		if !done {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("state: commit tx: %w", err)
	}
	done = true
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	const schema = `
CREATE TABLE IF NOT EXISTS decisions (
	id TEXT PRIMARY KEY,
	scope TEXT NOT NULL,
	server_id TEXT NOT NULL DEFAULT '',
	ip TEXT NOT NULL,
	action TEXT NOT NULL,
	rule_id TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL,
	duration_seconds INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	status TEXT NOT NULL,
	source TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_state_decisions_source_scope ON decisions(source, scope);
CREATE INDEX IF NOT EXISTS idx_state_decisions_expires_at ON decisions(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_state_decisions_ip ON decisions(ip);

CREATE TABLE IF NOT EXISTS policy (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	revision INTEGER NOT NULL,
	generated_at INTEGER NOT NULL,
	rules_json TEXT NOT NULL,
	global_whitelist_json TEXT NOT NULL,
	active_center_decision_ids_json TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS paused_rules (
	rule_id TEXT PRIMARY KEY,
	rule_version INTEGER NOT NULL,
	paused_at INTEGER NOT NULL,
	reason TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS event_queue (
	id TEXT PRIMARY KEY,
	payload TEXT NOT NULL,
	ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_state_event_queue_ts ON event_queue(ts);

CREATE TABLE IF NOT EXISTS reported_decisions (
	decision_id TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
`
	if _, err := db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("state: migrate schema: %w", err)
	}
	return nil
}
