package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// Rule store errors.
var (
	// ErrRuleNotFound is returned when a rule id does not exist.
	ErrRuleNotFound = errors.New("store: rule not found")
	// ErrRuleExists is returned when creating a rule with an existing id.
	ErrRuleExists = errors.New("store: rule already exists")
)

// RuleVersion is one immutable snapshot written on every rule mutation.
type RuleVersion struct {
	RuleID    string        `json:"rule_id"`
	Version   int           `json:"version"`
	Rule      protocol.Rule `json:"rule"`
	CreatedBy string        `json:"created_by"`
	CreatedAt int64         `json:"created_at"`
}

const ruleSelectColumns = `id, name, enabled, version, parser, conditions, threshold,
	window_seconds, ban_seconds, scope, max_bans_per_minute`

func scanRule(sc rowScanner) (protocol.Rule, error) {
	var (
		r        protocol.Rule
		enabled  int
		condJSON string
	)
	if err := sc.Scan(
		&r.ID, &r.Name, &enabled, &r.Version, &r.Parser, &condJSON,
		&r.Threshold, &r.WindowSeconds, &r.BanSeconds, &r.Scope, &r.MaxBansPerMinute,
	); err != nil {
		return protocol.Rule{}, err
	}
	r.Enabled = enabled != 0
	if err := json.Unmarshal([]byte(condJSON), &r.Conditions); err != nil {
		return protocol.Rule{}, fmt.Errorf("store: decode rule %q conditions: %w", r.ID, err)
	}
	if r.Conditions == nil {
		r.Conditions = []protocol.Condition{}
	}
	return r, nil
}

func ruleExistsQ(ctx context.Context, q dbtx, id string) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM rules WHERE id = ?`, id).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("store: check rule %q: %w", id, err)
	default:
		return true, nil
	}
}

func getRuleQ(ctx context.Context, q dbtx, id string) (protocol.Rule, error) {
	if strings.TrimSpace(id) == "" {
		return protocol.Rule{}, errors.New("store: rule id is required")
	}
	row := q.QueryRowContext(ctx, `SELECT `+ruleSelectColumns+` FROM rules WHERE id = ?`, id)
	rule, err := scanRule(row)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return protocol.Rule{}, ErrRuleNotFound
	case err != nil:
		return protocol.Rule{}, fmt.Errorf("store: get rule %q: %w", id, err)
	default:
		return rule, nil
	}
}

func listRulesQ(ctx context.Context, q dbtx) ([]protocol.Rule, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+ruleSelectColumns+` FROM rules ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list rules: %w", err)
	}
	defer rows.Close()
	rules := make([]protocol.Rule, 0)
	for rows.Next() {
		rule, err := scanRule(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan rule: %w", err)
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate rules: %w", err)
	}
	return rules, nil
}

func insertRuleVersionQ(ctx context.Context, q dbtx, rule protocol.Rule, createdBy string, nowMS int64) error {
	raw, err := json.Marshal(rule)
	if err != nil {
		return fmt.Errorf("store: marshal rule %q version %d: %w", rule.ID, rule.Version, err)
	}
	if _, err := q.ExecContext(ctx,
		`INSERT INTO rule_versions (rule_id, version, rule_json, created_by, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		rule.ID, rule.Version, string(raw), createdBy, nowMS,
	); err != nil {
		return fmt.Errorf("store: insert rule %q version %d: %w", rule.ID, rule.Version, err)
	}
	return nil
}

// bumpPolicyRevisionQ atomically increments and returns policy_revision using
// the caller's transaction or connection.
func bumpPolicyRevisionQ(ctx context.Context, q dbtx) (int64, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingPolicyRevision).Scan(&raw)
	var rev int64
	switch {
	case errors.Is(err, sql.ErrNoRows):
		rev = 1
	case err != nil:
		return 0, fmt.Errorf("store: read policy_revision: %w", err)
	default:
		n, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil {
			return 0, fmt.Errorf("store: invalid policy_revision value %q: %w", raw, parseErr)
		}
		rev = n + 1
	}
	if _, err := q.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		SettingPolicyRevision, strconv.FormatInt(rev, 10), protocol.NowMS(),
	); err != nil {
		return 0, fmt.Errorf("store: save policy_revision: %w", err)
	}
	return rev, nil
}

func writeRuleVersionTx(ctx context.Context, tx *Tx, rule protocol.Rule, createdBy string, nowMS int64) error {
	condJSON, err := json.Marshal(rule.Conditions)
	if err != nil {
		return fmt.Errorf("store: marshal rule %q conditions: %w", rule.ID, err)
	}
	enabled := 0
	if rule.Enabled {
		enabled = 1
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE rules SET
			name = ?, enabled = ?, version = ?, parser = ?, conditions = ?,
			threshold = ?, window_seconds = ?, ban_seconds = ?, scope = ?,
			max_bans_per_minute = ?, updated_at = ?
		 WHERE id = ?`,
		rule.Name, enabled, rule.Version, rule.Parser, string(condJSON),
		rule.Threshold, rule.WindowSeconds, rule.BanSeconds, rule.Scope,
		rule.MaxBansPerMinute, nowMS, rule.ID,
	); err != nil {
		return fmt.Errorf("store: update rule %q: %w", rule.ID, err)
	}
	if err := insertRuleVersionQ(ctx, tx, rule, createdBy, nowMS); err != nil {
		return err
	}
	if _, err := bumpPolicyRevisionQ(ctx, tx); err != nil {
		return err
	}
	return nil
}

// CreateRule validates rule, inserts it with version 1, writes the first
// rule_versions snapshot, and bumps policy_revision in the same transaction.
// Any provided rule.Version is replaced with 1.
func (s *Store) CreateRule(ctx context.Context, rule protocol.Rule, createdBy string) (protocol.Rule, error) {
	var out protocol.Rule
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.CreateRule(ctx, rule, createdBy)
		return err
	})
	if err != nil {
		return protocol.Rule{}, err
	}
	return out, nil
}

// CreateRule validates rule, inserts it with version 1, writes the first
// rule_versions snapshot, and bumps policy_revision using the transaction.
// Any provided rule.Version is replaced with 1.
// insertRuleRowTx inserts a new rule row, writes its first rule_versions
// snapshot, and bumps policy_revision in the transaction.
func insertRuleRowTx(ctx context.Context, tx *Tx, rule protocol.Rule, createdBy string, nowMS int64) error {
	condJSON, err := json.Marshal(rule.Conditions)
	if err != nil {
		return fmt.Errorf("store: marshal rule %q conditions: %w", rule.ID, err)
	}
	enabled := 0
	if rule.Enabled {
		enabled = 1
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO rules (
			id, name, enabled, version, parser, conditions, threshold,
			window_seconds, ban_seconds, scope, max_bans_per_minute,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.ID, rule.Name, enabled, rule.Version, rule.Parser, string(condJSON),
		rule.Threshold, rule.WindowSeconds, rule.BanSeconds, rule.Scope,
		rule.MaxBansPerMinute, nowMS, nowMS,
	); err != nil {
		return fmt.Errorf("store: insert rule %q: %w", rule.ID, err)
	}
	if err := insertRuleVersionQ(ctx, tx, rule, createdBy, nowMS); err != nil {
		return err
	}
	if _, err := bumpPolicyRevisionQ(ctx, tx); err != nil {
		return err
	}
	return nil
}

func (t *Tx) CreateRule(ctx context.Context, rule protocol.Rule, createdBy string) (protocol.Rule, error) {
	if t == nil || t.tx == nil {
		return protocol.Rule{}, errors.New("store: nil transaction")
	}
	if err := rule.Validate(); err != nil {
		return protocol.Rule{}, err
	}
	createdBy = strings.TrimSpace(createdBy)
	if createdBy == "" {
		return protocol.Rule{}, errors.New("store: rule created_by is required")
	}
	rule.Version = 1
	now := protocol.NowMS()
	exists, err := ruleExistsQ(ctx, t, rule.ID)
	if err != nil {
		return protocol.Rule{}, err
	}
	if exists {
		return protocol.Rule{}, ErrRuleExists
	}
	if err := insertRuleRowTx(ctx, t, rule, createdBy, now); err != nil {
		return protocol.Rule{}, err
	}
	return rule, nil
}

// UpdateRule validates rule, increments its version, writes a new
// rule_versions snapshot, and bumps policy_revision in the transaction.
func (s *Store) UpdateRule(ctx context.Context, rule protocol.Rule, createdBy string) (protocol.Rule, error) {
	var out protocol.Rule
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.UpdateRule(ctx, rule, createdBy)
		return err
	})
	if err != nil {
		return protocol.Rule{}, err
	}
	return out, nil
}

// UpdateRule validates rule, increments its version, writes a new
// rule_versions snapshot, and bumps policy_revision using the transaction.
func (t *Tx) UpdateRule(ctx context.Context, rule protocol.Rule, createdBy string) (protocol.Rule, error) {
	if t == nil || t.tx == nil {
		return protocol.Rule{}, errors.New("store: nil transaction")
	}
	if err := rule.Validate(); err != nil {
		return protocol.Rule{}, err
	}
	createdBy = strings.TrimSpace(createdBy)
	if createdBy == "" {
		return protocol.Rule{}, errors.New("store: rule created_by is required")
	}
	now := protocol.NowMS()
	existing, err := getRuleQ(ctx, t, rule.ID)
	if err != nil {
		return protocol.Rule{}, err
	}
	updated := rule
	updated.Version = existing.Version + 1
	if err := writeRuleVersionTx(ctx, t, updated, createdBy, now); err != nil {
		return protocol.Rule{}, err
	}
	return updated, nil
}

// SetRuleEnabled enables or disables a rule. When the state actually changes
// it increments the rule version, writes a snapshot, and bumps
// policy_revision in the same transaction. Setting the current state is a
// no-op that returns the existing rule unchanged.
func (s *Store) SetRuleEnabled(ctx context.Context, id string, enabled bool, createdBy string) (protocol.Rule, error) {
	var out protocol.Rule
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.SetRuleEnabled(ctx, id, enabled, createdBy)
		return err
	})
	if err != nil {
		return protocol.Rule{}, err
	}
	return out, nil
}

// SetRuleEnabled enables or disables a rule using the transaction, with the
// same versioning and policy_revision semantics as Store.SetRuleEnabled.
func (t *Tx) SetRuleEnabled(ctx context.Context, id string, enabled bool, createdBy string) (protocol.Rule, error) {
	if t == nil || t.tx == nil {
		return protocol.Rule{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return protocol.Rule{}, errors.New("store: rule id is required")
	}
	createdBy = strings.TrimSpace(createdBy)
	if createdBy == "" {
		return protocol.Rule{}, errors.New("store: rule created_by is required")
	}
	now := protocol.NowMS()
	existing, err := getRuleQ(ctx, t, id)
	if err != nil {
		return protocol.Rule{}, err
	}
	if existing.Enabled == enabled {
		return existing, nil
	}
	updated := existing
	updated.Enabled = enabled
	updated.Version = existing.Version + 1
	if err := writeRuleVersionTx(ctx, t, updated, createdBy, now); err != nil {
		return protocol.Rule{}, err
	}
	return updated, nil
}

func (s *Store) GetRule(ctx context.Context, id string) (protocol.Rule, error) {
	db, err := s.conn()
	if err != nil {
		return protocol.Rule{}, err
	}
	return getRuleQ(ctx, db, id)
}

func (t *Tx) GetRule(ctx context.Context, id string) (protocol.Rule, error) {
	if t == nil || t.tx == nil {
		return protocol.Rule{}, errors.New("store: nil transaction")
	}
	return getRuleQ(ctx, t, id)
}

// ListRules returns all rules ordered by creation time then id.
func (s *Store) ListRules(ctx context.Context) ([]protocol.Rule, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	return listRulesQ(ctx, db)
}

// ListRuleVersions returns the immutable version history of a rule, newest
// version first. It returns ErrRuleNotFound when the rule does not exist.
func (s *Store) ListRuleVersions(ctx context.Context, ruleID string) ([]RuleVersion, error) {
	if strings.TrimSpace(ruleID) == "" {
		return nil, errors.New("store: rule id is required")
	}
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	exists, err := ruleExistsQ(ctx, db, ruleID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrRuleNotFound
	}
	rows, err := db.QueryContext(ctx,
		`SELECT rule_id, version, rule_json, created_by, created_at
		 FROM rule_versions WHERE rule_id = ? ORDER BY version DESC`, ruleID)
	if err != nil {
		return nil, fmt.Errorf("store: list rule %q versions: %w", ruleID, err)
	}
	defer rows.Close()
	versions := make([]RuleVersion, 0)
	for rows.Next() {
		var (
			v        RuleVersion
			ruleJSON string
		)
		if err := rows.Scan(&v.RuleID, &v.Version, &ruleJSON, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan rule version: %w", err)
		}
		if err := json.Unmarshal([]byte(ruleJSON), &v.Rule); err != nil {
			return nil, fmt.Errorf("store: decode rule %q version %d: %w", v.RuleID, v.Version, err)
		}
		if v.Rule.Conditions == nil {
			v.Rule.Conditions = []protocol.Condition{}
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate rule %q versions: %w", ruleID, err)
	}
	return versions, nil
}
func policySettingsQ(ctx context.Context, q dbtx) (int64, []string, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT key, value FROM settings WHERE key IN (?, ?)`,
		SettingPolicyRevision, SettingGlobalWhitelist)
	if err != nil {
		return 0, nil, fmt.Errorf("store: read policy settings: %w", err)
	}
	defer rows.Close()
	var (
		revision  int64
		whitelist = []string{}
	)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return 0, nil, fmt.Errorf("store: scan policy setting: %w", err)
		}
		switch key {
		case SettingPolicyRevision:
			n, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return 0, nil, fmt.Errorf("store: invalid %s value %q: %w", SettingPolicyRevision, value, err)
			}
			revision = n
		case SettingGlobalWhitelist:
			var list []string
			if err := json.Unmarshal([]byte(value), &list); err != nil {
				return 0, nil, fmt.Errorf("store: invalid %s value: %w", SettingGlobalWhitelist, err)
			}
			if list != nil {
				whitelist = list
			}
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("store: iterate policy settings: %w", err)
	}
	return revision, whitelist, nil
}

// PolicySnapshot assembles the policy snapshot for serverID at nowMS: the
// current policy revision and global whitelist, all rules in deterministic
// order, and the ids of every active unexpired center decision relevant to
// the server (scope=global or server_id=serverID with expires_at > nowMS).
func (s *Store) PolicySnapshot(ctx context.Context, serverID string, nowMS int64) (protocol.PolicySnapshot, error) {
	if nowMS <= 0 {
		return protocol.PolicySnapshot{}, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	var snap protocol.PolicySnapshot
	err := s.WithTx(ctx, func(tx *Tx) error {
		revision, whitelist, err := policySettingsQ(ctx, tx)
		if err != nil {
			return err
		}
		rules, err := listRulesQ(ctx, tx)
		if err != nil {
			return err
		}
		decisions, err := activeCenterDecisionsQ(ctx, tx, serverID, nowMS)
		if err != nil {
			return err
		}
		ids := make([]string, len(decisions))
		for i, d := range decisions {
			ids[i] = d.ID
		}
		snap = protocol.PolicySnapshot{
			Revision:                revision,
			GeneratedAt:             nowMS,
			Rules:                   rules,
			GlobalWhitelist:         whitelist,
			ActiveCenterDecisionIDs: ids,
		}
		if err := snap.Validate(); err != nil {
			return fmt.Errorf("store: invalid policy snapshot: %w", err)
		}
		return nil
	})
	if err != nil {
		return protocol.PolicySnapshot{}, err
	}
	return snap, nil
}
