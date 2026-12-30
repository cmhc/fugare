package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// Audit pagination defaults.
const (
	DefaultAuditLimit = protocol.DefaultAuditLimit
	MaxAuditLimit     = protocol.MaxAuditLimit
)

// AuditEntry is one row of the administrative audit log.
type AuditEntry struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	TargetType string `json:"target_type,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Detail     string `json:"detail,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
}

// AuditFilter selects and paginates audit entries. SinceMS and UntilMS are
// inclusive Unix millisecond bounds; zero means unbounded. Limit <= 0 uses
// DefaultAuditLimit and larger values are capped at MaxAuditLimit.
type AuditFilter struct {
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	SinceMS    int64
	UntilMS    int64
	Limit      int
	Offset     int
}

func (e AuditEntry) validate() error {
	if strings.TrimSpace(e.Actor) == "" {
		return errors.New("store: audit actor is required")
	}
	if strings.TrimSpace(e.Action) == "" {
		return errors.New("store: audit action is required")
	}
	if e.TS < 0 {
		return errors.New("store: audit ts must not be negative")
	}
	return nil
}

func appendAudit(ctx context.Context, q execer, entry AuditEntry) (AuditEntry, error) {
	if err := entry.validate(); err != nil {
		return AuditEntry{}, err
	}
	if entry.TS == 0 {
		entry.TS = protocol.NowMS()
	}
	res, err := q.ExecContext(ctx,
		`INSERT INTO audit_log (ts, actor, action, target_type, target_id, detail, remote_ip)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.TS, entry.Actor, entry.Action, entry.TargetType, entry.TargetID, entry.Detail, entry.RemoteIP)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("store: append audit: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AuditEntry{}, fmt.Errorf("store: append audit id: %w", err)
	}
	entry.ID = id
	return entry, nil
}

// AppendAudit inserts an audit entry and returns it with ID and TS populated.
func (s *Store) AppendAudit(ctx context.Context, entry AuditEntry) (AuditEntry, error) {
	db, err := s.conn()
	if err != nil {
		return AuditEntry{}, err
	}
	return appendAudit(ctx, db, entry)
}

// AppendAudit inserts an audit entry using the transaction.
func (t *Tx) AppendAudit(ctx context.Context, entry AuditEntry) (AuditEntry, error) {
	if t == nil || t.tx == nil {
		return AuditEntry{}, errors.New("store: nil transaction")
	}
	return appendAudit(ctx, t, entry)
}

// AppendAuditOnce inserts an audit entry using the transaction unless an
// identical entry (same actor, action, target type, target id, and detail)
// already exists. It returns created=false when the entry was already present,
// which makes audit writes for retried events idempotent.
func (t *Tx) AppendAuditOnce(ctx context.Context, entry AuditEntry) (AuditEntry, bool, error) {
	if t == nil || t.tx == nil {
		return AuditEntry{}, false, errors.New("store: nil transaction")
	}
	if err := entry.validate(); err != nil {
		return AuditEntry{}, false, err
	}
	var one int
	err := t.QueryRowContext(ctx,
		`SELECT 1 FROM audit_log
		 WHERE actor = ? AND action = ? AND target_type = ? AND target_id = ? AND detail = ?
		 LIMIT 1`,
		entry.Actor, entry.Action, entry.TargetType, entry.TargetID, entry.Detail,
	).Scan(&one)
	switch {
	case err == nil:
		return entry, false, nil
	case !errors.Is(err, sql.ErrNoRows):
		return AuditEntry{}, false, fmt.Errorf("store: check audit duplicate: %w", err)
	}
	out, err := appendAudit(ctx, t, entry)
	if err != nil {
		return AuditEntry{}, false, err
	}
	return out, true, nil
}

func auditWhere(f AuditFilter) (string, []any) {
	var clauses []string
	var args []any
	add := func(clause string, arg any) {
		clauses = append(clauses, clause)
		args = append(args, arg)
	}
	if f.Actor != "" {
		add("actor = ?", f.Actor)
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	if f.TargetType != "" {
		add("target_type = ?", f.TargetType)
	}
	if f.TargetID != "" {
		add("target_id = ?", f.TargetID)
	}
	if f.SinceMS > 0 {
		add("ts >= ?", f.SinceMS)
	}
	if f.UntilMS > 0 {
		add("ts <= ?", f.UntilMS)
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func normalizeAuditFilter(f AuditFilter) AuditFilter {
	if f.Limit <= 0 {
		f.Limit = DefaultAuditLimit
	}
	if f.Limit > MaxAuditLimit {
		f.Limit = MaxAuditLimit
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	return f
}

// ListAudit returns audit entries matching filter, newest first.
func (s *Store) ListAudit(ctx context.Context, filter AuditFilter) ([]AuditEntry, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	filter = normalizeAuditFilter(filter)
	where, args := auditWhere(filter)
	query := `SELECT id, ts, actor, action, target_type, target_id, detail, remote_ip FROM audit_log` +
		where + ` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.Limit, filter.Offset)

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list audit: %w", err)
	}
	defer rows.Close()
	entries := make([]AuditEntry, 0)
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &e.Detail, &e.RemoteIP); err != nil {
			return nil, fmt.Errorf("store: scan audit: %w", err)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate audit: %w", err)
	}
	return entries, nil
}

// CountAudit returns the number of audit entries matching filter, ignoring
// Limit and Offset.
func (s *Store) CountAudit(ctx context.Context, filter AuditFilter) (int64, error) {
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	where, args := auditWhere(filter)
	var total int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("store: count audit: %w", err)
	}
	return total, nil
}
