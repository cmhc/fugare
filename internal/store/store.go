// Package store implements the center's persistent storage on a single SQLite
// database file in WAL mode. It stores users and sessions, servers and
// enrollment tokens, rules and versions, decisions, events, AI drafts, audit
// log entries, and settings.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// ErrClosed is returned when an operation is attempted on a closed store.
var ErrClosed = errors.New("store: closed")

// IsBusy reports whether err is a SQLite busy/locked error (including wrapped
// driver errors). It inspects the driver error code instead of matching error
// strings so it stays stable across driver and message changes.
func IsBusy(err error) bool {
	if err == nil {
		return false
	}
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return false
	}
	switch sqliteErr.Code() & 0xff {
	case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED:
		return true
	default:
		return false
	}
}

const (
	busyTimeoutMS = 5000
	msPerDay      = int64(24 * time.Hour / time.Millisecond)
)

type Store struct {
	db     *sql.DB
	closed atomic.Bool
}

// dbtx is the subset of *sql.DB and *sql.Tx used by shared query helpers.
type dbtx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// execer is the subset of *sql.DB and *sql.Tx used by single statements.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Open opens (creating it if necessary) the center database at path. It
// enables WAL journaling, enforces foreign keys, sets busy_timeout to 5000 ms,
// and applies pending migrations plus default settings.
//
// Connection-scoped PRAGMAs (foreign_keys, busy_timeout) and immediate write
// transactions are configured through the DSN so every pooled connection
// inherits them; concurrent reads can proceed while writes serialize in WAL.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("store: database path is required")
	}
	// Per-connection PRAGMAs and immediate transactions are part of the DSN so
	// they apply to every pooled connection. Immediate transactions acquire the
	// write lock up front (waiting via busy_timeout) instead of failing with
	// SQLITE_BUSY_SNAPSHOT when a deferred read transaction later writes.
	dsn := path + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open database: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: ping database: %w", err)
	}
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: enable WAL: %w", err)
	}
	if !strings.EqualFold(mode, "wal") {
		_ = db.Close()
		return nil, fmt.Errorf("store: journal_mode is %q, want wal", mode)
	}
	if _, err := db.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout=%d", busyTimeoutMS)); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: set busy_timeout: %w", err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: enable foreign_keys: %w", err)
	}
	st := &Store{db: db}
	if err := st.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := st.seedSettings(ctx); err != nil {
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

// Tx wraps a SQL transaction and provides transaction-scoped store helpers.
type Tx struct {
	tx *sql.Tx
}

// ExecContext executes a statement within the transaction.
func (t *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if t == nil || t.tx == nil {
		return nil, errors.New("store: nil transaction")
	}
	return t.tx.ExecContext(ctx, query, args...)
}

// QueryContext executes a query within the transaction.
func (t *Tx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if t == nil || t.tx == nil {
		return nil, errors.New("store: nil transaction")
	}
	return t.tx.QueryContext(ctx, query, args...)
}

// QueryRowContext executes a query returning a single row within the
// transaction.
func (t *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if t == nil || t.tx == nil {
		return &sql.Row{}
	}
	return t.tx.QueryRowContext(ctx, query, args...)
}

// WithTx runs fn in a transaction. It commits when fn returns nil and rolls
// back when fn returns an error or panics (the panic is re-raised).
func (s *Store) WithTx(ctx context.Context, fn func(tx *Tx) error) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	rawTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin tx: %w", err)
	}
	done := false
	defer func() {
		if !done {
			_ = rawTx.Rollback()
		}
	}()
	if err := fn(&Tx{tx: rawTx}); err != nil {
		return err
	}
	if err := rawTx.Commit(); err != nil {
		return fmt.Errorf("store: commit tx: %w", err)
	}
	done = true
	return nil
}

type PurgeResult struct {
	EventsDeleted    int64
	AuditDeleted     int64
	DecisionsDeleted int64
}

// PurgeOlderThan deletes events and audit log entries whose timestamps are
// older than days before nowMS, plus decisions whose expires_at is older than
// the same cutoff. nowMS is a Unix millisecond timestamp. Decisions that are
// still in effect (expires_at in the future) are never deleted.
func (s *Store) PurgeOlderThan(ctx context.Context, nowMS int64, days int) (PurgeResult, error) {
	if nowMS <= 0 {
		return PurgeResult{}, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	if days <= 0 {
		return PurgeResult{}, errors.New("store: retention days must be greater than 0")
	}
	cutoff := nowMS - int64(days)*msPerDay
	var res PurgeResult
	err := s.WithTx(ctx, func(tx *Tx) error {
		r, err := tx.ExecContext(ctx, `DELETE FROM events WHERE ts < ?`, cutoff)
		if err != nil {
			return fmt.Errorf("store: purge events: %w", err)
		}
		if res.EventsDeleted, err = r.RowsAffected(); err != nil {
			return fmt.Errorf("store: purge events count: %w", err)
		}
		r, err = tx.ExecContext(ctx, `DELETE FROM audit_log WHERE ts < ?`, cutoff)
		if err != nil {
			return fmt.Errorf("store: purge audit_log: %w", err)
		}
		if res.AuditDeleted, err = r.RowsAffected(); err != nil {
			return fmt.Errorf("store: purge audit_log count: %w", err)
		}
		r, err = tx.ExecContext(ctx, `DELETE FROM decisions WHERE expires_at < ?`, cutoff)
		if err != nil {
			return fmt.Errorf("store: purge decisions: %w", err)
		}
		if res.DecisionsDeleted, err = r.RowsAffected(); err != nil {
			return fmt.Errorf("store: purge decisions count: %w", err)
		}
		return nil
	})
	if err != nil {
		return PurgeResult{}, err
	}
	return res, nil
}
