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

// Event listing and overview constants.
const (
	DefaultEventLimit      = protocol.DefaultEventLimit
	MaxEventLimit          = protocol.MaxEventLimit
	OverviewHours          = 24
	DefaultTopSourcesLimit = 5
	msPerHour              = int64(3_600_000)
)

const eventColumns = `id, server_id, ts, kind, rule_id, ip, scope, action, reason,
	decision_id, ban_seconds, expires_at, evidence`

// EventFilter selects and paginates events. String fields match exact column
// values when non-empty. SinceMS and UntilMS are inclusive Unix millisecond
// bounds; zero means unbounded. Limit <= 0 uses DefaultEventLimit and larger
// values are capped at MaxEventLimit.
type EventFilter struct {
	ServerID string
	Kind     string
	RuleID   string
	IP       string
	SinceMS  int64
	UntilMS  int64
	Limit    int
	Offset   int
}

// HourlyEventCount is one hourly bucket of the overview's 24-hour event
// series. Hour is the Unix millisecond timestamp of the start of the hour
// (UTC-aligned).
type HourlyEventCount struct {
	Hour  int64 `json:"hour"`
	Count int64 `json:"count"`
}

// TopSource is one entry in the overview's most active source IP ranking.
type TopSource struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

// Overview matches the GET /api/overview response shape. ActiveBans counts
// distinct IPs with an active, unexpired ban decision. Events24h always holds
// OverviewHours ascending hourly buckets (zero-filled) covering the start of
// the hour 23 hours before now through now. TopSources ranks event source IPs
// in the same window by event count descending, then IP ascending.
type Overview struct {
	ServersTotal  int64              `json:"servers_total"`
	ServersOnline int64              `json:"servers_online"`
	ActiveBans    int64              `json:"active_bans"`
	Events24h     []HourlyEventCount `json:"events_24h"`
	TopSources    []TopSource        `json:"top_sources"`
}

func marshalEvidence(in []protocol.Evidence) ([]byte, error) {
	if len(in) == 0 {
		return []byte("[]"), nil
	}
	out := make([]protocol.Evidence, len(in))
	for i, ev := range in {
		out[i] = ev
		if ev.Fields == nil {
			out[i].Fields = map[string]string{}
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("store: marshal event evidence: %w", err)
	}
	return b, nil
}

func insertEvent(ctx context.Context, q execer, ev protocol.Event) (bool, error) {
	if err := ev.Validate(); err != nil {
		return false, fmt.Errorf("store: insert event: %w", err)
	}
	evidence, err := marshalEvidence(ev.Evidence)
	if err != nil {
		return false, err
	}
	res, err := q.ExecContext(ctx,
		`INSERT INTO events (id, server_id, ts, kind, rule_id, ip, scope, action,
			reason, decision_id, ban_seconds, expires_at, evidence)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO NOTHING`,
		ev.ID, ev.ServerID, ev.TS, ev.Kind, ev.RuleID, ev.IP, ev.Scope, ev.Action,
		ev.Reason, ev.DecisionID, ev.BanSeconds, ev.ExpiresAt, string(evidence))
	if err != nil {
		return false, fmt.Errorf("store: insert event %q: %w", ev.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: insert event %q rows affected: %w", ev.ID, err)
	}
	return affected > 0, nil
}

// InsertEvent validates and idempotently inserts an event by ID. It returns
// created=true when a new row was written and created=false when an event
// with the same ID already exists; the existing row is left unchanged.
func (s *Store) InsertEvent(ctx context.Context, ev protocol.Event) (bool, error) {
	db, err := s.conn()
	if err != nil {
		return false, err
	}
	return insertEvent(ctx, db, ev)
}

// InsertEvent inserts an event using the transaction, with the same
// idempotency semantics as Store.InsertEvent.
func (t *Tx) InsertEvent(ctx context.Context, ev protocol.Event) (bool, error) {
	if t == nil || t.tx == nil {
		return false, errors.New("store: nil transaction")
	}
	return insertEvent(ctx, t, ev)
}

func scanEvent(scan func(dest ...any) error) (protocol.Event, error) {
	var ev protocol.Event
	var evidence string
	if err := scan(&ev.ID, &ev.ServerID, &ev.TS, &ev.Kind, &ev.RuleID, &ev.IP,
		&ev.Scope, &ev.Action, &ev.Reason, &ev.DecisionID, &ev.BanSeconds,
		&ev.ExpiresAt, &evidence); err != nil {
		return protocol.Event{}, err
	}
	if strings.TrimSpace(evidence) != "" && evidence != "null" {
		if err := json.Unmarshal([]byte(evidence), &ev.Evidence); err != nil {
			return protocol.Event{}, fmt.Errorf("store: decode event %q evidence: %w", ev.ID, err)
		}
	}
	return ev, nil
}

func getEventQ(ctx context.Context, q dbtx, id string) (protocol.Event, error) {
	if strings.TrimSpace(id) == "" {
		return protocol.Event{}, errors.New("store: event id is required")
	}
	row := q.QueryRowContext(ctx, `SELECT `+eventColumns+` FROM events WHERE id = ?`, id)
	ev, err := scanEvent(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.Event{}, sql.ErrNoRows
		}
		return protocol.Event{}, fmt.Errorf("store: get event %q: %w", id, err)
	}
	return ev, nil
}

// GetEvent returns the event with the given ID, or sql.ErrNoRows when it does
// not exist.
func (s *Store) GetEvent(ctx context.Context, id string) (protocol.Event, error) {
	if strings.TrimSpace(id) == "" {
		return protocol.Event{}, errors.New("store: event id is required")
	}
	db, err := s.conn()
	if err != nil {
		return protocol.Event{}, err
	}
	row := db.QueryRowContext(ctx, `SELECT `+eventColumns+` FROM events WHERE id = ?`, id)
	ev, err := scanEvent(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.Event{}, sql.ErrNoRows
		}
		return protocol.Event{}, fmt.Errorf("store: get event %q: %w", id, err)
	}
	return ev, nil
}

// GetEvent returns the event with the given ID using the transaction, or
// sql.ErrNoRows when it does not exist.
func (t *Tx) GetEvent(ctx context.Context, id string) (protocol.Event, error) {
	if t == nil || t.tx == nil {
		return protocol.Event{}, errors.New("store: nil transaction")
	}
	return getEventQ(ctx, t, id)
}

func eventWhere(f EventFilter) (string, []any) {
	var clauses []string
	var args []any
	add := func(clause string, arg any) {
		clauses = append(clauses, clause)
		args = append(args, arg)
	}
	if f.ServerID != "" {
		add("server_id = ?", f.ServerID)
	}
	if f.Kind != "" {
		add("kind = ?", f.Kind)
	}
	if f.RuleID != "" {
		add("rule_id = ?", f.RuleID)
	}
	if f.IP != "" {
		add("ip = ?", f.IP)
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

func normalizeEventFilter(f EventFilter) EventFilter {
	if f.Limit <= 0 {
		f.Limit = DefaultEventLimit
	}
	if f.Limit > MaxEventLimit {
		f.Limit = MaxEventLimit
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	return f
}

// ListEvents returns events matching filter, newest first (ts DESC, id DESC).
func (s *Store) ListEvents(ctx context.Context, filter EventFilter) ([]protocol.Event, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	filter = normalizeEventFilter(filter)
	where, args := eventWhere(filter)
	query := `SELECT ` + eventColumns + ` FROM events` + where +
		` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, filter.Limit, filter.Offset)

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list events: %w", err)
	}
	defer rows.Close()
	events := make([]protocol.Event, 0)
	for rows.Next() {
		ev, err := scanEvent(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan event: %w", err)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate events: %w", err)
	}
	return events, nil
}

// CountEvents returns the number of events matching filter, ignoring Limit
// and Offset.
func (s *Store) CountEvents(ctx context.Context, filter EventFilter) (int64, error) {
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	where, args := eventWhere(filter)
	var total int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`+where, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("store: count events: %w", err)
	}
	return total, nil
}

func (s *Store) Overview(ctx context.Context, nowMS int64) (Overview, error) {
	if nowMS <= 0 {
		return Overview{}, errors.New("store: overview now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return Overview{}, err
	}

	out := Overview{
		Events24h:  make([]HourlyEventCount, 0, OverviewHours),
		TopSources: make([]TopSource, 0),
	}

	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(CASE WHEN online <> 0 THEN 1 ELSE 0 END), 0) FROM servers`,
	).Scan(&out.ServersTotal, &out.ServersOnline); err != nil {
		return Overview{}, fmt.Errorf("store: overview servers: %w", err)
	}

	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT ip) FROM decisions
		 WHERE action = ? AND status = ? AND expires_at > ?`,
		protocol.ActionBan, protocol.StatusActive, nowMS,
	).Scan(&out.ActiveBans); err != nil {
		return Overview{}, fmt.Errorf("store: overview active bans: %w", err)
	}

	hourStart := nowMS - (nowMS % msPerHour)
	windowStart := hourStart - int64(OverviewHours-1)*msPerHour

	buckets, err := hourlyEventCounts(ctx, db, windowStart, nowMS)
	if err != nil {
		return Overview{}, err
	}
	for i := 0; i < OverviewHours; i++ {
		hour := windowStart + int64(i)*msPerHour
		out.Events24h = append(out.Events24h, HourlyEventCount{
			Hour:  hour,
			Count: buckets[hour],
		})
	}

	sources, err := topEventSources(ctx, db, windowStart, nowMS, DefaultTopSourcesLimit)
	if err != nil {
		return Overview{}, err
	}
	out.TopSources = sources
	return out, nil
}

func hourlyEventCounts(ctx context.Context, q dbtx, startMS, endMS int64) (map[int64]int64, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT (ts / ?) * ? AS hour, COUNT(*) FROM events
		 WHERE ts >= ? AND ts <= ? GROUP BY hour`,
		msPerHour, msPerHour, startMS, endMS)
	if err != nil {
		return nil, fmt.Errorf("store: overview hourly events: %w", err)
	}
	defer rows.Close()
	buckets := make(map[int64]int64)
	for rows.Next() {
		var hour, count int64
		if err := rows.Scan(&hour, &count); err != nil {
			return nil, fmt.Errorf("store: overview scan hourly events: %w", err)
		}
		buckets[hour] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: overview iterate hourly events: %w", err)
	}
	return buckets, nil
}

func topEventSources(ctx context.Context, q dbtx, startMS, endMS int64, limit int) ([]TopSource, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT ip, COUNT(*) AS count FROM events
		 WHERE ts >= ? AND ts <= ? GROUP BY ip
		 ORDER BY count DESC, ip ASC LIMIT ?`,
		startMS, endMS, limit)
	if err != nil {
		return nil, fmt.Errorf("store: overview top sources: %w", err)
	}
	defer rows.Close()
	sources := make([]TopSource, 0)
	for rows.Next() {
		var src TopSource
		if err := rows.Scan(&src.IP, &src.Count); err != nil {
			return nil, fmt.Errorf("store: overview scan top sources: %w", err)
		}
		sources = append(sources, src)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: overview iterate top sources: %w", err)
	}
	return sources, nil
}
