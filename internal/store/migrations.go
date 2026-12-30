package store

import (
	"context"
	"fmt"
)

// migration is one ordered schema version. Statements run inside a single
// transaction and the version is recorded in PRAGMA user_version.
type migration struct {
	version    int
	statements []string
}

// migrations defines the center schema. Columns mirror the JSON fields of the
// shared types in internal/protocol; JSON columns hold marshaled slices such
// as conditions, evidence, active_bans, and paused_rules.
var migrations = []migration{
	{
		version: 1,
		statements: []string{
			// Admin users and cookie sessions.
			`CREATE TABLE users (
				id TEXT PRIMARY KEY,
				username TEXT NOT NULL UNIQUE,
				password_hash TEXT NOT NULL,
				created_at INTEGER NOT NULL
			)`,
			`CREATE TABLE sessions (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				csrf_token TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL
			)`,
			`CREATE INDEX idx_sessions_user_id ON sessions(user_id)`,
			`CREATE INDEX idx_sessions_expires_at ON sessions(expires_at)`,

			// Enrolled servers and their latest reported state.
			`CREATE TABLE servers (
				id TEXT PRIMARY KEY,
				hostname TEXT NOT NULL,
				version TEXT NOT NULL DEFAULT '',
				os TEXT NOT NULL DEFAULT '',
				arch TEXT NOT NULL DEFAULT '',
				enforcer_mode TEXT NOT NULL DEFAULT '',
				agent_token_hash TEXT NOT NULL UNIQUE,
				online INTEGER NOT NULL DEFAULT 0,
				last_seen_at INTEGER NOT NULL DEFAULT 0,
				queue_depth INTEGER NOT NULL DEFAULT 0,
				active_bans TEXT NOT NULL DEFAULT '[]',
				paused_rules TEXT NOT NULL DEFAULT '[]',
				created_at INTEGER NOT NULL
			)`,
			`CREATE INDEX idx_servers_online ON servers(online)`,

			// One-time enrollment tokens.
			`CREATE TABLE enrollment_tokens (
				id TEXT PRIMARY KEY,
				token_hash TEXT NOT NULL UNIQUE,
				created_by TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL,
				used_at INTEGER,
				used_by_server_id TEXT
			)`,
			`CREATE INDEX idx_enrollment_tokens_expires_at ON enrollment_tokens(expires_at)`,

			// Rules and their immutable version history.
			`CREATE TABLE rules (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				version INTEGER NOT NULL DEFAULT 0,
				parser TEXT NOT NULL,
				conditions TEXT NOT NULL,
				threshold INTEGER NOT NULL,
				window_seconds INTEGER NOT NULL,
				ban_seconds INTEGER NOT NULL,
				scope TEXT NOT NULL,
				max_bans_per_minute INTEGER NOT NULL,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL
			)`,
			`CREATE TABLE rule_versions (
				rule_id TEXT NOT NULL,
				version INTEGER NOT NULL,
				rule_json TEXT NOT NULL,
				created_by TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				PRIMARY KEY (rule_id, version),
				FOREIGN KEY (rule_id) REFERENCES rules(id) ON DELETE CASCADE
			)`,
			`CREATE INDEX idx_rule_versions_rule_id ON rule_versions(rule_id)`,

			// Ban/unban decisions.
			`CREATE TABLE decisions (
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
			)`,
			`CREATE INDEX idx_decisions_status_expires_at ON decisions(status, expires_at)`,
			`CREATE INDEX idx_decisions_ip ON decisions(ip)`,
			`CREATE INDEX idx_decisions_server_id ON decisions(server_id)`,

			// Event timeline reported by agents.
			`CREATE TABLE events (
				id TEXT PRIMARY KEY,
				server_id TEXT NOT NULL,
				ts INTEGER NOT NULL,
				kind TEXT NOT NULL,
				rule_id TEXT NOT NULL DEFAULT '',
				ip TEXT NOT NULL,
				scope TEXT NOT NULL,
				action TEXT NOT NULL,
				reason TEXT NOT NULL,
				decision_id TEXT NOT NULL DEFAULT '',
				ban_seconds INTEGER NOT NULL DEFAULT 0,
				expires_at INTEGER NOT NULL DEFAULT 0,
				evidence TEXT NOT NULL DEFAULT '[]'
			)`,
			`CREATE INDEX idx_events_ts ON events(ts)`,
			`CREATE INDEX idx_events_server_ts ON events(server_id, ts)`,
			`CREATE INDEX idx_events_kind ON events(kind)`,
			`CREATE INDEX idx_events_ip ON events(ip)`,
			`CREATE INDEX idx_events_decision_id ON events(decision_id)`,

			// AI rule drafts awaiting human approval.
			`CREATE TABLE ai_drafts (
				id TEXT PRIMARY KEY,
				status TEXT NOT NULL DEFAULT 'pending',
				rule_json TEXT NOT NULL,
				summary TEXT NOT NULL DEFAULT '',
				created_by TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				reviewed_by TEXT NOT NULL DEFAULT '',
				reviewed_at INTEGER NOT NULL DEFAULT 0,
				rule_id TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX idx_ai_drafts_status ON ai_drafts(status)`,

			// Administrative audit trail.
			`CREATE TABLE audit_log (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				ts INTEGER NOT NULL,
				actor TEXT NOT NULL,
				action TEXT NOT NULL,
				target_type TEXT NOT NULL DEFAULT '',
				target_id TEXT NOT NULL DEFAULT '',
				detail TEXT NOT NULL DEFAULT '',
				remote_ip TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX idx_audit_log_ts ON audit_log(ts)`,
			`CREATE INDEX idx_audit_log_action ON audit_log(action)`,
			`CREATE INDEX idx_audit_log_actor ON audit_log(actor)`,

			// Key/value settings.
			`CREATE TABLE settings (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL,
				updated_at INTEGER NOT NULL
			)`,
		},
	},
	{
		version: 2,
		statements: []string{
			// Replay results attached to AI drafts. Empty string means no
			// replay has been stored for the draft yet.
			`ALTER TABLE ai_drafts ADD COLUMN replay_json TEXT NOT NULL DEFAULT ''`,
		},
	},
	{
		version: 3,
		statements: []string{
			// Enrollment tokens can be revoked before use; NULL means active.
			`ALTER TABLE enrollment_tokens ADD COLUMN revoked_at INTEGER`,
		},
	},
	{
		version: 4,
		statements: []string{
			// Nginx access log paths discovered by the agent.
			`ALTER TABLE servers ADD COLUMN nginx_logs TEXT NOT NULL DEFAULT '[]'`,
		},
	},
	{
		version: 5,
		statements: []string{
			// Hash of the latest reported nginx_logs list.
			`ALTER TABLE servers ADD COLUMN nginx_logs_hash TEXT NOT NULL DEFAULT ''`,
		},
	},
	{
		version: 6,
		statements: []string{
			// Agents that support center-requested self-update.
			`ALTER TABLE servers ADD COLUMN agent_update_supported INTEGER NOT NULL DEFAULT 0`,
		},
	},
	{
		version: 7,
		statements: []string{
			// Center-managed log sources: capability flag, desired config with
			// a monotonic revision, and the latest reported application status.
			`ALTER TABLE servers ADD COLUMN log_sources_supported INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE servers ADD COLUMN log_sources_desired_revision INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE servers ADD COLUMN log_sources_desired TEXT NOT NULL DEFAULT '[]'`,
			`ALTER TABLE servers ADD COLUMN log_sources_reported_managed INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE servers ADD COLUMN log_sources_reported_revision INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE servers ADD COLUMN log_sources_reported_status TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE servers ADD COLUMN log_sources_reported_error_code TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE servers ADD COLUMN log_sources_reported_error TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE servers ADD COLUMN log_sources_reported_sources TEXT NOT NULL DEFAULT '[]'`,
		},
	},
	{
		version: 8,
		statements: []string{
			// Durable post-commit publish queue. Application services enqueue a
			// row in the same transaction as the business write and audit entry;
			// the dispatcher retries policy/log-source delivery until it succeeds.
			`CREATE TABLE outbox (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				kind TEXT NOT NULL,
				server_id TEXT NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL
			)`,
			`CREATE INDEX idx_outbox_created_at ON outbox(created_at)`,
		},
	},
	{
		version: 9,
		statements: []string{
			// Lease timestamp for row-level claiming. A row is claimable when
			// claimed_until <= now; claimers use a conditional UPDATE so the
			// immediate post-commit publish and the background dispatcher never
			// deliver the same row concurrently. Expired leases become
			// claimable again after a crash.
			`ALTER TABLE outbox ADD COLUMN claimed_until INTEGER NOT NULL DEFAULT 0`,
			`CREATE INDEX idx_outbox_claimed_until ON outbox(claimed_until)`,
		},
	},
}

// migrate applies every migration newer than PRAGMA user_version.
func (s *Store) migrate(ctx context.Context) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	var current int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		err := s.WithTx(ctx, func(tx *Tx) error {
			for _, stmt := range m.statements {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return fmt.Errorf("store: migration %d: %w", m.version, err)
				}
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", m.version)); err != nil {
				return fmt.Errorf("store: set schema version %d: %w", m.version, err)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}
