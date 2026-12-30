package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// PausedRule is a persisted circuit-breaker pause for one rule.
type PausedRule struct {
	RuleID      string
	RuleVersion int
	PausedAt    int64
	Reason      string
}

// PauseRule persists (or refreshes) the paused state for ruleID at
// ruleVersion.
func (s *Store) PauseRule(ctx context.Context, ruleID string, ruleVersion int, pausedAt int64, reason string) error {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		return errors.New("state: paused rule id is required")
	}
	if ruleVersion < 0 {
		return errors.New("state: paused rule version must not be negative")
	}
	if pausedAt <= 0 {
		return errors.New("state: paused_at must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO paused_rules (rule_id, rule_version, paused_at, reason)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(rule_id) DO UPDATE SET
			rule_version = excluded.rule_version,
			paused_at = excluded.paused_at,
			reason = excluded.reason`,
		ruleID, ruleVersion, pausedAt, reason)
	if err != nil {
		return fmt.Errorf("state: pause rule %q: %w", ruleID, err)
	}
	return nil
}

// ResumeRule removes the paused state for ruleID and reports whether a row was
// deleted.
func (s *Store) ResumeRule(ctx context.Context, ruleID string) (bool, error) {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		return false, errors.New("state: paused rule id is required")
	}
	db, err := s.conn()
	if err != nil {
		return false, err
	}
	res, err := db.ExecContext(ctx, `DELETE FROM paused_rules WHERE rule_id = ?`, ruleID)
	if err != nil {
		return false, fmt.Errorf("state: resume rule %q: %w", ruleID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("state: resume rule %q rows: %w", ruleID, err)
	}
	return n > 0, nil
}

// PausedRules returns all paused rules ordered by rule_id.
func (s *Store) PausedRules(ctx context.Context) ([]PausedRule, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT rule_id, rule_version, paused_at, reason FROM paused_rules ORDER BY rule_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("state: list paused rules: %w", err)
	}
	defer rows.Close()
	out := make([]PausedRule, 0)
	for rows.Next() {
		var p PausedRule
		if err := rows.Scan(&p.RuleID, &p.RuleVersion, &p.PausedAt, &p.Reason); err != nil {
			return nil, fmt.Errorf("state: scan paused rule: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("state: iterate paused rules: %w", err)
	}
	return out, nil
}

// PausedRuleIDs returns the ids of paused rules ordered by rule_id.
func (s *Store) PausedRuleIDs(ctx context.Context) ([]string, error) {
	paused, err := s.PausedRules(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(paused))
	for i, p := range paused {
		ids[i] = p.RuleID
	}
	return ids, nil
}

func (s *Store) ClearPausedRules(ctx context.Context) error {
	db, err := s.conn()
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM paused_rules`); err != nil {
		return fmt.Errorf("state: clear paused rules: %w", err)
	}
	return nil
}

// ReconcilePausedRules resumes paused rules that are no longer present in
// rules or whose rule version changed, returning the resumed rule ids.
func (s *Store) ReconcilePausedRules(ctx context.Context, rules []protocol.Rule) ([]string, error) {
	versions := make(map[string]int, len(rules))
	for _, r := range rules {
		versions[r.ID] = r.Version
	}
	paused, err := s.PausedRules(ctx)
	if err != nil {
		return nil, err
	}
	resumed := make([]string, 0)
	err = s.WithTx(ctx, func(tx *sql.Tx) error {
		for _, p := range paused {
			version, ok := versions[p.RuleID]
			if ok && version == p.RuleVersion {
				continue
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM paused_rules WHERE rule_id = ?`, p.RuleID); err != nil {
				return fmt.Errorf("state: resume stale paused rule %q: %w", p.RuleID, err)
			}
			resumed = append(resumed, p.RuleID)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(resumed)
	return resumed, nil
}
