package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

const (
	// AgentTokenBytes is the number of random bytes in each per-server agent
	// bearer token.
	AgentTokenBytes = 32
	// ServerOnlineWindowMS is how recently a server must have been seen (in
	// milliseconds) to count as online.
	ServerOnlineWindowMS = int64(45_000)
)

// ErrInvalidAgentToken is returned when an agent token to look up is empty.
var ErrInvalidAgentToken = errors.New("store: invalid agent token")

// Server is an enrolled agent host and its latest reported state. Online is
// derived from the stored connection flag and last_seen_at being within
// ServerOnlineWindowMS of the current time.
type Server struct {
	ID                   string                  `json:"id"`
	Hostname             string                  `json:"hostname"`
	Version              string                  `json:"version"`
	OS                   string                  `json:"os"`
	Arch                 string                  `json:"arch"`
	EnforcerMode         string                  `json:"enforcer_mode"`
	AgentTokenHash       string                  `json:"-"`
	Online               bool                    `json:"online"`
	LastSeenAt           int64                   `json:"last_seen_at"`
	QueueDepth           int                     `json:"queue_depth"`
	ActiveBans           []string                `json:"active_bans"`
	PausedRules          []string                `json:"paused_rules"`
	NginxLogs            []protocol.NginxLogInfo `json:"nginx_logs"`
	NginxLogsHash        string                  `json:"nginx_logs_hash"`
	AgentUpdateSupported bool                    `json:"agent_update_supported"`

	LogSourcesSupported         bool                 `json:"log_sources_supported"`
	LogSourcesDesiredRevision   int64                `json:"log_sources_desired_revision"`
	LogSourcesDesired           []protocol.LogSource `json:"log_sources_desired"`
	LogSourcesReportedManaged   bool                 `json:"log_sources_reported_managed"`
	LogSourcesReportedRevision  int64                `json:"log_sources_reported_revision"`
	LogSourcesReportedStatus    string               `json:"log_sources_reported_status"`
	LogSourcesReportedErrorCode string               `json:"log_sources_reported_error_code"`
	LogSourcesReportedError     string               `json:"log_sources_reported_error"`
	LogSourcesReportedSources   []protocol.LogSource `json:"log_sources_reported_sources"`

	CreatedAt int64 `json:"created_at"`
}

// GenerateAgentToken creates a random 32-byte agent token and its SHA-256
// storage hash. The plaintext token is returned once and never stored.
func GenerateAgentToken() (token, hash string, err error) {
	token, err = randomToken(AgentTokenBytes)
	if err != nil {
		return "", "", fmt.Errorf("store: generate agent token: %w", err)
	}
	return token, HashToken(token), nil
}

// VerifyAgentToken constant-time compares the hash of token against the stored
// agent token hash.
func VerifyAgentToken(token, storedHash string) bool {
	if token == "" || storedHash == "" {
		return false
	}
	expected := HashToken(token)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(storedHash)) == 1
}

// IsServerOnline reports whether lastSeenAtMS is within ServerOnlineWindowMS
// (45 seconds) of nowMS.
func IsServerOnline(lastSeenAtMS, nowMS int64) bool {
	if lastSeenAtMS <= 0 || nowMS <= 0 {
		return false
	}
	return nowMS-lastSeenAtMS <= ServerOnlineWindowMS
}

const serverColumns = `id, hostname, version, os, arch, enforcer_mode, agent_token_hash, online, last_seen_at, queue_depth, active_bans, paused_rules, nginx_logs, nginx_logs_hash, agent_update_supported, log_sources_supported, log_sources_desired_revision, log_sources_desired, log_sources_reported_managed, log_sources_reported_revision, log_sources_reported_status, log_sources_reported_error_code, log_sources_reported_error, log_sources_reported_sources, created_at`

func scanServer(scanner rowScanner, nowMS int64) (Server, error) {
	var srv Server
	var online, agentUpdateSupported, logSourcesSupported, logSourcesReportedManaged int
	var activeBans, pausedRules, nginxLogs, logSourcesDesired, logSourcesReportedSources string
	if err := scanner.Scan(
		&srv.ID, &srv.Hostname, &srv.Version, &srv.OS, &srv.Arch, &srv.EnforcerMode,
		&srv.AgentTokenHash, &online, &srv.LastSeenAt, &srv.QueueDepth,
		&activeBans, &pausedRules, &nginxLogs, &srv.NginxLogsHash, &agentUpdateSupported,
		&logSourcesSupported, &srv.LogSourcesDesiredRevision, &logSourcesDesired,
		&logSourcesReportedManaged, &srv.LogSourcesReportedRevision, &srv.LogSourcesReportedStatus,
		&srv.LogSourcesReportedErrorCode, &srv.LogSourcesReportedError, &logSourcesReportedSources,
		&srv.CreatedAt,
	); err != nil {
		return Server{}, err
	}
	srv.AgentUpdateSupported = agentUpdateSupported != 0
	srv.LogSourcesSupported = logSourcesSupported != 0
	srv.LogSourcesReportedManaged = logSourcesReportedManaged != 0
	if err := json.Unmarshal([]byte(activeBans), &srv.ActiveBans); err != nil {
		return Server{}, fmt.Errorf("store: decode server active_bans: %w", err)
	}
	if srv.ActiveBans == nil {
		srv.ActiveBans = []string{}
	}
	if err := json.Unmarshal([]byte(pausedRules), &srv.PausedRules); err != nil {
		return Server{}, fmt.Errorf("store: decode server paused_rules: %w", err)
	}
	if srv.PausedRules == nil {
		srv.PausedRules = []string{}
	}
	if err := json.Unmarshal([]byte(nginxLogs), &srv.NginxLogs); err != nil {
		return Server{}, fmt.Errorf("store: decode server nginx_logs: %w", err)
	}
	if srv.NginxLogs == nil {
		srv.NginxLogs = []protocol.NginxLogInfo{}
	}
	if err := json.Unmarshal([]byte(logSourcesDesired), &srv.LogSourcesDesired); err != nil {
		return Server{}, fmt.Errorf("store: decode server log_sources_desired: %w", err)
	}
	if srv.LogSourcesDesired == nil {
		srv.LogSourcesDesired = []protocol.LogSource{}
	}
	if err := json.Unmarshal([]byte(logSourcesReportedSources), &srv.LogSourcesReportedSources); err != nil {
		return Server{}, fmt.Errorf("store: decode server log_sources_reported_sources: %w", err)
	}
	if srv.LogSourcesReportedSources == nil {
		srv.LogSourcesReportedSources = []protocol.LogSource{}
	}
	srv.Online = online != 0 && IsServerOnline(srv.LastSeenAt, nowMS)
	return srv, nil
}

// GetServer loads a server by ID. It returns sql.ErrNoRows when missing.
func (s *Store) GetServer(ctx context.Context, id string) (Server, error) {
	db, err := s.conn()
	if err != nil {
		return Server{}, err
	}
	if strings.TrimSpace(id) == "" {
		return Server{}, errors.New("store: server id is required")
	}
	srv, err := scanServer(db.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE id = ?`, id), protocol.NowMS())
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, sql.ErrNoRows
	}
	if err != nil {
		return Server{}, fmt.Errorf("store: get server: %w", err)
	}
	return srv, nil
}

// GetServer loads a server by ID using the transaction. It returns
// sql.ErrNoRows when missing.
func (t *Tx) GetServer(ctx context.Context, id string) (Server, error) {
	if t == nil || t.tx == nil {
		return Server{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return Server{}, errors.New("store: server id is required")
	}
	srv, err := scanServer(t.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE id = ?`, id), protocol.NowMS())
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, sql.ErrNoRows
	}
	if err != nil {
		return Server{}, fmt.Errorf("store: get server: %w", err)
	}
	return srv, nil
}

// GetServerByAgentToken finds a server by its plaintext agent bearer token. It
// returns ErrInvalidAgentToken for an empty token and sql.ErrNoRows when no
// server matches.
func (s *Store) GetServerByAgentToken(ctx context.Context, token string) (Server, error) {
	if strings.TrimSpace(token) == "" {
		return Server{}, ErrInvalidAgentToken
	}
	db, err := s.conn()
	if err != nil {
		return Server{}, err
	}
	srv, err := scanServer(db.QueryRowContext(ctx,
		`SELECT `+serverColumns+` FROM servers WHERE agent_token_hash = ?`, HashToken(token)), protocol.NowMS())
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, sql.ErrNoRows
	}
	if err != nil {
		return Server{}, fmt.Errorf("store: get server by agent token: %w", err)
	}
	return srv, nil
}

// ListServers returns all enrolled servers ordered by creation time.
func (s *Store) ListServers(ctx context.Context) ([]Server, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT `+serverColumns+` FROM servers ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list servers: %w", err)
	}
	defer rows.Close()
	now := protocol.NowMS()
	servers := make([]Server, 0)
	for rows.Next() {
		srv, err := scanServer(rows, now)
		if err != nil {
			return nil, fmt.Errorf("store: scan server: %w", err)
		}
		servers = append(servers, srv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate servers: %w", err)
	}
	return servers, nil
}

func createServerTx(ctx context.Context, tx *Tx, input EnrollInput) (Server, string, error) {
	agentToken, agentHash, err := GenerateAgentToken()
	if err != nil {
		return Server{}, "", err
	}
	srv := Server{
		ID:                        protocol.NewID(),
		Hostname:                  input.Hostname,
		Version:                   input.Version,
		OS:                        input.OS,
		Arch:                      input.Arch,
		AgentTokenHash:            agentHash,
		Online:                    false,
		LastSeenAt:                0,
		QueueDepth:                0,
		ActiveBans:                []string{},
		PausedRules:               []string{},
		NginxLogs:                 []protocol.NginxLogInfo{},
		LogSourcesDesired:         []protocol.LogSource{},
		LogSourcesReportedSources: []protocol.LogSource{},
		CreatedAt:                 protocol.NowMS(),
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO servers (id, hostname, version, os, arch, enforcer_mode, agent_token_hash, online, last_seen_at, queue_depth, active_bans, paused_rules, nginx_logs, nginx_logs_hash, created_at)
		 VALUES (?, ?, ?, ?, ?, '', ?, 0, 0, 0, '[]', '[]', '[]', '', ?)`,
		srv.ID, srv.Hostname, srv.Version, srv.OS, srv.Arch, srv.AgentTokenHash, srv.CreatedAt)
	if err != nil {
		return Server{}, "", fmt.Errorf("store: create server: %w", err)
	}
	return srv, agentToken, nil
}

// UpdateServerHello records an agent hello: hostname, version, OS, arch,
// enforcer mode, last_seen_at, and marks the server online. It returns
// sql.ErrNoRows when the server does not exist.
func (s *Store) UpdateServerHello(ctx context.Context, serverID string, hello protocol.AgentHello) error {
	if strings.TrimSpace(serverID) == "" {
		return errors.New("store: server id is required")
	}
	if err := hello.Validate(); err != nil {
		return fmt.Errorf("store: invalid agent hello: %w", err)
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx,
		`UPDATE servers SET hostname = ?, version = ?, os = ?, arch = ?, enforcer_mode = ?, last_seen_at = ?, online = 1 WHERE id = ?`,
		strings.TrimSpace(hello.Hostname), hello.Version, hello.OS, hello.Arch, hello.EnforcerMode, protocol.NowMS(), serverID)
	if err != nil {
		return fmt.Errorf("store: update server hello: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update server hello rows affected: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdateServerState records a report_state payload: hostname, version,
// enforcer mode, active bans, paused rules, queue depth, online flag, and
// last_seen_at. It returns sql.ErrNoRows when the server does not exist.
func (s *Store) UpdateServerState(ctx context.Context, serverID string, state protocol.ReportState) error {
	if strings.TrimSpace(serverID) == "" {
		return errors.New("store: server id is required")
	}
	if err := state.Validate(); err != nil {
		return fmt.Errorf("store: invalid report state: %w", err)
	}
	activeBans := state.ActiveBans
	if activeBans == nil {
		activeBans = []string{}
	}
	pausedRules := state.PausedRules
	if pausedRules == nil {
		pausedRules = []string{}
	}
	bansJSON, err := json.Marshal(activeBans)
	if err != nil {
		return fmt.Errorf("store: marshal active_bans: %w", err)
	}
	pausedJSON, err := json.Marshal(pausedRules)
	if err != nil {
		return fmt.Errorf("store: marshal paused_rules: %w", err)
	}
	online := 0
	if state.Online {
		online = 1
	}
	updateSupported := 0
	if state.AgentUpdateSupported {
		updateSupported = 1
	}
	logSourcesSupported := 0
	if state.LogSourcesSupported {
		logSourcesSupported = 1
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	setClause := `hostname = ?, version = ?, enforcer_mode = ?, online = ?, last_seen_at = ?, queue_depth = ?, active_bans = ?, paused_rules = ?, agent_update_supported = ?, log_sources_supported = ?`
	args := []any{
		state.Hostname, state.Version, state.EnforcerMode, online, protocol.NowMS(),
		state.QueueDepth, string(bansJSON), string(pausedJSON), updateSupported, logSourcesSupported,
	}
	switch {
	case state.NginxLogs != nil:
		nginxLogs := state.NginxLogs
		if len(nginxLogs) == 0 {
			nginxLogs = []protocol.NginxLogInfo{}
		}
		nginxJSON, err := json.Marshal(nginxLogs)
		if err != nil {
			return fmt.Errorf("store: marshal nginx_logs: %w", err)
		}
		setClause += `, nginx_logs = ?, nginx_logs_hash = ?`
		args = append(args, string(nginxJSON), state.NginxLogsHash)
	case state.NginxLogsHash != "":
		// The agent reports only the hash when the discovered list is unchanged.
		setClause += `, nginx_logs_hash = ?`
		args = append(args, state.NginxLogsHash)
	default:
		// Older agents omit nginx_logs and its hash; keep the last result.
	}
	if state.LogSources != nil {
		managed := 0
		if state.LogSources.Managed {
			managed = 1
		}
		reportedSources := state.LogSources.Sources
		if reportedSources == nil {
			reportedSources = []protocol.LogSource{}
		}
		reportedSourcesJSON, err := json.Marshal(reportedSources)
		if err != nil {
			return fmt.Errorf("store: marshal log_sources_reported_sources: %w", err)
		}
		setClause += `, log_sources_reported_managed = ?, log_sources_reported_revision = ?, log_sources_reported_status = ?, log_sources_reported_error_code = ?, log_sources_reported_error = ?, log_sources_reported_sources = ?`
		args = append(args, managed, state.LogSources.Revision, state.LogSources.Status,
			state.LogSources.ErrorCode, state.LogSources.Error, string(reportedSourcesJSON))
	}
	args = append(args, serverID)
	res, err := db.ExecContext(ctx, `UPDATE servers SET `+setClause+` WHERE id = ?`, args...)
	if err != nil {
		return fmt.Errorf("store: update server state: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update server state rows affected: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SaveServerLogSources validates a center-managed log source list, stores it as
// the desired configuration for the server, and atomically increments the
// desired revision. It returns the updated server and sql.ErrNoRows when the
// server does not exist.
func (s *Store) SaveServerLogSources(ctx context.Context, serverID string, sources []protocol.LogSource) (Server, error) {
	var out Server
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.SaveServerLogSources(ctx, serverID, sources)
		return err
	})
	if err != nil {
		return Server{}, err
	}
	return out, nil
}

// SaveServerLogSources validates a center-managed log source list, stores it as
// the desired configuration for the server, and atomically increments the
// desired revision using the transaction. It returns the updated server and
// sql.ErrNoRows when the server does not exist.
func (t *Tx) SaveServerLogSources(ctx context.Context, serverID string, sources []protocol.LogSource) (Server, error) {
	if t == nil || t.tx == nil {
		return Server{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(serverID) == "" {
		return Server{}, errors.New("store: server id is required")
	}
	if sources == nil {
		sources = []protocol.LogSource{}
	}
	if err := (protocol.LogSourcesConfig{Revision: 1, Sources: sources}).Validate(); err != nil {
		return Server{}, fmt.Errorf("store: invalid log sources: %w", err)
	}
	desiredJSON, err := json.Marshal(sources)
	if err != nil {
		return Server{}, fmt.Errorf("store: marshal log_sources_desired: %w", err)
	}
	res, err := t.ExecContext(ctx,
		`UPDATE servers SET log_sources_desired = ?, log_sources_desired_revision = log_sources_desired_revision + 1 WHERE id = ?`,
		string(desiredJSON), serverID)
	if err != nil {
		return Server{}, fmt.Errorf("store: save server log sources: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Server{}, fmt.Errorf("store: save server log sources rows affected: %w", err)
	}
	if n == 0 {
		return Server{}, sql.ErrNoRows
	}
	srv, err := scanServer(t.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE id = ?`, serverID), protocol.NowMS())
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, sql.ErrNoRows
	}
	if err != nil {
		return Server{}, fmt.Errorf("store: load server after log sources save: %w", err)
	}
	return srv, nil
}

// UpdateServerLastSeen refreshes last_seen_at to now and marks the server
// online.
func (s *Store) UpdateServerLastSeen(ctx context.Context, serverID string) error {
	if strings.TrimSpace(serverID) == "" {
		return errors.New("store: server id is required")
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `UPDATE servers SET last_seen_at = ?, online = 1 WHERE id = ?`, protocol.NowMS(), serverID)
	if err != nil {
		return fmt.Errorf("store: update server last_seen: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update server last_seen rows affected: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SetServerOffline marks a server offline immediately. The last_seen_at value
// is preserved for display and auditing.
func (s *Store) SetServerOffline(ctx context.Context, serverID string) error {
	if strings.TrimSpace(serverID) == "" {
		return errors.New("store: server id is required")
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	res, err := db.ExecContext(ctx, `UPDATE servers SET online = 0 WHERE id = ?`, serverID)
	if err != nil {
		return fmt.Errorf("store: set server offline: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: set server offline rows affected: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
