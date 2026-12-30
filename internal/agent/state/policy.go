package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fugare/fugare/internal/protocol"
)

// SavePolicySnapshot validates and stores p as the latest policy snapshot,
// replacing any previous snapshot.
func (s *Store) SavePolicySnapshot(ctx context.Context, p protocol.PolicySnapshot) error {
	if err := p.Validate(); err != nil {
		return err
	}
	rulesJSON, err := json.Marshal(p.Rules)
	if err != nil {
		return fmt.Errorf("state: marshal policy rules: %w", err)
	}
	whitelistJSON, err := json.Marshal(p.GlobalWhitelist)
	if err != nil {
		return fmt.Errorf("state: marshal policy whitelist: %w", err)
	}
	idsJSON, err := json.Marshal(p.ActiveCenterDecisionIDs)
	if err != nil {
		return fmt.Errorf("state: marshal policy active decisions: %w", err)
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO policy (
			id, revision, generated_at, rules_json, global_whitelist_json,
			active_center_decision_ids_json, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			revision = excluded.revision,
			generated_at = excluded.generated_at,
			rules_json = excluded.rules_json,
			global_whitelist_json = excluded.global_whitelist_json,
			active_center_decision_ids_json = excluded.active_center_decision_ids_json,
			updated_at = excluded.updated_at`,
		p.Revision, p.GeneratedAt, string(rulesJSON), string(whitelistJSON), string(idsJSON), p.GeneratedAt)
	if err != nil {
		return fmt.Errorf("state: save policy snapshot: %w", err)
	}
	return nil
}

// LoadPolicySnapshot returns the stored policy snapshot, or ErrPolicyNotFound
// when no snapshot has been saved.
func (s *Store) LoadPolicySnapshot(ctx context.Context) (protocol.PolicySnapshot, error) {
	db, err := s.conn()
	if err != nil {
		return protocol.PolicySnapshot{}, err
	}
	var (
		p                                 protocol.PolicySnapshot
		rulesJSON, whitelistJSON, idsJSON string
	)
	err = db.QueryRowContext(ctx,
		`SELECT revision, generated_at, rules_json, global_whitelist_json,
			active_center_decision_ids_json
		 FROM policy WHERE id = 1`).Scan(
		&p.Revision, &p.GeneratedAt, &rulesJSON, &whitelistJSON, &idsJSON)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return protocol.PolicySnapshot{}, ErrPolicyNotFound
	case err != nil:
		return protocol.PolicySnapshot{}, fmt.Errorf("state: load policy snapshot: %w", err)
	}
	if err := json.Unmarshal([]byte(rulesJSON), &p.Rules); err != nil {
		return protocol.PolicySnapshot{}, fmt.Errorf("state: decode policy rules: %w", err)
	}
	if err := json.Unmarshal([]byte(whitelistJSON), &p.GlobalWhitelist); err != nil {
		return protocol.PolicySnapshot{}, fmt.Errorf("state: decode policy whitelist: %w", err)
	}
	if err := json.Unmarshal([]byte(idsJSON), &p.ActiveCenterDecisionIDs); err != nil {
		return protocol.PolicySnapshot{}, fmt.Errorf("state: decode policy active decisions: %w", err)
	}
	if err := p.Validate(); err != nil {
		return protocol.PolicySnapshot{}, fmt.Errorf("state: stored policy snapshot is invalid: %w", err)
	}
	return p, nil
}
