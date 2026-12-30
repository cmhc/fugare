package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

// DefaultEnrollmentTokenTTL is the default lifetime of a one-time enrollment
// token.
const DefaultEnrollmentTokenTTL = 24 * time.Hour

// NeverExpiresTokenTTL is the sentinel TTL that creates an enrollment token
// without an expiration time. Such tokens are stored with expires_at = 0 and
// remain active until used or revoked.
const NeverExpiresTokenTTL time.Duration = -1

// Enrollment token lifecycle statuses returned by the store.
const (
	EnrollmentStatusActive  = "active"
	EnrollmentStatusUsed    = "used"
	EnrollmentStatusExpired = "expired"
	EnrollmentStatusRevoked = "revoked"
)

// Sentinel errors returned when consuming an enrollment token.
var (
	ErrEnrollTokenInvalid = errors.New("store: enrollment token is invalid")
	ErrEnrollTokenExpired = errors.New("store: enrollment token has expired")
	ErrEnrollTokenUsed    = errors.New("store: enrollment token has already been used")
	ErrEnrollTokenRevoked = errors.New("store: enrollment token has been revoked")
)

// EnrollmentToken is the metadata of an enrollment token. The plaintext token
// and its hash are never included; only IssuedEnrollmentToken carries the
// one-time plaintext.
type EnrollmentToken struct {
	ID             string `json:"id"`
	CreatedBy      string `json:"created_by"`
	CreatedAt      int64  `json:"created_at"`
	ExpiresAt      int64  `json:"expires_at"`
	UsedAt         int64  `json:"used_at,omitempty"`
	UsedByServerID string `json:"used_by_server_id,omitempty"`
	RevokedAt      int64  `json:"revoked_at,omitempty"`
	Status         string `json:"status"`
}

// IssuedEnrollmentToken is returned once when an enrollment token is created
// and includes the plaintext token.
type IssuedEnrollmentToken struct {
	EnrollmentToken
	Token string `json:"token"`
}

type EnrollInput struct {
	Token    string
	Hostname string
	Version  string
	OS       string
	Arch     string
}

// EnrollResult is returned when enrollment succeeds. AgentToken is the
// per-server bearer token plaintext; only its hash is stored in the database.
type EnrollResult struct {
	Server     Server
	AgentToken string
}

const enrollmentTokenColumns = `id, created_by, created_at, expires_at, COALESCE(used_at, 0), COALESCE(used_by_server_id, ''), COALESCE(revoked_at, 0)`

func enrollmentTokenStatus(usedAt, revokedAt, expiresAt, nowMS int64) string {
	switch {
	case revokedAt > 0:
		return EnrollmentStatusRevoked
	case usedAt > 0:
		return EnrollmentStatusUsed
	case expiresAt > 0 && expiresAt <= nowMS:
		return EnrollmentStatusExpired
	default:
		return EnrollmentStatusActive
	}
}

func scanEnrollmentToken(scanner rowScanner, nowMS int64) (EnrollmentToken, error) {
	var tok EnrollmentToken
	if err := scanner.Scan(
		&tok.ID, &tok.CreatedBy, &tok.CreatedAt, &tok.ExpiresAt,
		&tok.UsedAt, &tok.UsedByServerID, &tok.RevokedAt,
	); err != nil {
		return EnrollmentToken{}, err
	}
	tok.Status = enrollmentTokenStatus(tok.UsedAt, tok.RevokedAt, tok.ExpiresAt, nowMS)
	return tok, nil
}

// CreateEnrollmentToken creates a one-time enrollment token. A negative ttl
// (see NeverExpiresTokenTTL) creates a token that never expires and is stored
// with expires_at = 0. When ttl is zero, DefaultEnrollmentTokenTTL (24 hours)
// is used. Only the SHA-256 hash of the plaintext token is stored; the
// plaintext is returned once in IssuedEnrollmentToken.Token.
func (s *Store) CreateEnrollmentToken(ctx context.Context, createdBy string, ttl time.Duration) (IssuedEnrollmentToken, error) {
	var out IssuedEnrollmentToken
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.CreateEnrollmentToken(ctx, createdBy, ttl)
		return err
	})
	if err != nil {
		return IssuedEnrollmentToken{}, err
	}
	return out, nil
}

// CreateEnrollmentToken creates a one-time enrollment token using the
// transaction, with the same TTL and hashing semantics as
// Store.CreateEnrollmentToken.
func (t *Tx) CreateEnrollmentToken(ctx context.Context, createdBy string, ttl time.Duration) (IssuedEnrollmentToken, error) {
	if t == nil || t.tx == nil {
		return IssuedEnrollmentToken{}, errors.New("store: nil transaction")
	}
	createdBy = strings.TrimSpace(createdBy)
	if createdBy == "" {
		return IssuedEnrollmentToken{}, errors.New("store: enrollment token creator is required")
	}
	now := protocol.NowMS()
	var expiresAt int64
	switch {
	case ttl == NeverExpiresTokenTTL:
		expiresAt = 0
	case ttl < 0:
		return IssuedEnrollmentToken{}, fmt.Errorf("store: invalid enrollment token ttl %s", ttl)
	default:
		if ttl == 0 {
			ttl = DefaultEnrollmentTokenTTL
		}
		expiresAt = now + ttl.Milliseconds()
	}
	plain, err := randomToken(32)
	if err != nil {
		return IssuedEnrollmentToken{}, fmt.Errorf("store: generate enrollment token: %w", err)
	}
	tok := EnrollmentToken{
		ID:        protocol.NewID(),
		CreatedBy: createdBy,
		CreatedAt: now,
		ExpiresAt: expiresAt,
		Status:    EnrollmentStatusActive,
	}
	if _, err := t.ExecContext(ctx,
		`INSERT INTO enrollment_tokens (id, token_hash, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		tok.ID, HashToken(plain), tok.CreatedBy, tok.CreatedAt, tok.ExpiresAt); err != nil {
		return IssuedEnrollmentToken{}, fmt.Errorf("store: create enrollment token: %w", err)
	}
	return IssuedEnrollmentToken{EnrollmentToken: tok, Token: plain}, nil
}

// GetEnrollmentToken loads enrollment token metadata by ID. It returns
// sql.ErrNoRows when missing.
func (s *Store) GetEnrollmentToken(ctx context.Context, id string) (EnrollmentToken, error) {
	if strings.TrimSpace(id) == "" {
		return EnrollmentToken{}, errors.New("store: enrollment token id is required")
	}
	db, err := s.conn()
	if err != nil {
		return EnrollmentToken{}, err
	}
	tok, err := scanEnrollmentToken(db.QueryRowContext(ctx,
		`SELECT `+enrollmentTokenColumns+` FROM enrollment_tokens WHERE id = ?`, id), protocol.NowMS())
	if errors.Is(err, sql.ErrNoRows) {
		return EnrollmentToken{}, sql.ErrNoRows
	}
	if err != nil {
		return EnrollmentToken{}, fmt.Errorf("store: get enrollment token: %w", err)
	}
	return tok, nil
}

// GetEnrollmentToken loads enrollment token metadata by ID using the
// transaction. It returns sql.ErrNoRows when missing.
func (t *Tx) GetEnrollmentToken(ctx context.Context, id string) (EnrollmentToken, error) {
	if t == nil || t.tx == nil {
		return EnrollmentToken{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return EnrollmentToken{}, errors.New("store: enrollment token id is required")
	}
	tok, err := scanEnrollmentToken(t.QueryRowContext(ctx,
		`SELECT `+enrollmentTokenColumns+` FROM enrollment_tokens WHERE id = ?`, id), protocol.NowMS())
	if errors.Is(err, sql.ErrNoRows) {
		return EnrollmentToken{}, sql.ErrNoRows
	}
	if err != nil {
		return EnrollmentToken{}, fmt.Errorf("store: get enrollment token: %w", err)
	}
	return tok, nil
}

// ListEnrollmentTokens returns all enrollment token metadata, newest first.
// The plaintext tokens are never returned.
func (s *Store) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentToken, error) {
	db, err := s.conn()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx,
		`SELECT `+enrollmentTokenColumns+` FROM enrollment_tokens ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: list enrollment tokens: %w", err)
	}
	defer rows.Close()
	now := protocol.NowMS()
	tokens := make([]EnrollmentToken, 0)
	for rows.Next() {
		tok, err := scanEnrollmentToken(rows, now)
		if err != nil {
			return nil, fmt.Errorf("store: scan enrollment token: %w", err)
		}
		tokens = append(tokens, tok)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate enrollment tokens: %w", err)
	}
	return tokens, nil
}

// RevokeEnrollmentToken marks an enrollment token revoked so it can no longer
// be consumed. Revoking an already revoked token is a no-op. It returns
// sql.ErrNoRows when the token ID does not exist.
func (s *Store) RevokeEnrollmentToken(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		return tx.RevokeEnrollmentToken(ctx, id)
	})
}

// RevokeEnrollmentToken marks an enrollment token revoked using the
// transaction. Revoking an already revoked token is a no-op. It returns
// sql.ErrNoRows when the token ID does not exist.
func (t *Tx) RevokeEnrollmentToken(ctx context.Context, id string) error {
	if t == nil || t.tx == nil {
		return errors.New("store: nil transaction")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("store: enrollment token id is required")
	}
	res, err := t.ExecContext(ctx,
		`UPDATE enrollment_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		protocol.NowMS(), id)
	if err != nil {
		return fmt.Errorf("store: revoke enrollment token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: revoke enrollment token rows affected: %w", err)
	}
	if n > 0 {
		return nil
	}
	var exists int
	err = t.QueryRowContext(ctx, `SELECT 1 FROM enrollment_tokens WHERE id = ?`, id).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	if err != nil {
		return fmt.Errorf("store: check enrollment token existence: %w", err)
	}
	return nil
}

// ConsumeEnrollmentToken atomically validates and consumes a one-time
// enrollment token, creates a new server with its own random agent token, and
// marks the enrollment token used. It returns ErrEnrollTokenInvalid,
// ErrEnrollTokenExpired, ErrEnrollTokenUsed, or ErrEnrollTokenRevoked when the
// token cannot be used; in every failure case the transaction is rolled back
// and no server is created.
func (s *Store) ConsumeEnrollmentToken(ctx context.Context, input EnrollInput) (EnrollResult, error) {
	token := strings.TrimSpace(input.Token)
	if token == "" {
		return EnrollResult{}, ErrEnrollTokenInvalid
	}
	input.Token = token
	input.Hostname = strings.TrimSpace(input.Hostname)
	input.Version = strings.TrimSpace(input.Version)
	input.OS = strings.TrimSpace(input.OS)
	input.Arch = strings.TrimSpace(input.Arch)
	if input.Hostname == "" {
		return EnrollResult{}, errors.New("store: enrollment hostname is required")
	}
	if input.Version == "" {
		return EnrollResult{}, errors.New("store: enrollment version is required")
	}

	var result EnrollResult
	err := s.WithTx(ctx, func(tx *Tx) error {
		var (
			id        string
			expiresAt int64
			usedAt    int64
			revokedAt int64
		)
		err := tx.QueryRowContext(ctx,
			`SELECT id, expires_at, COALESCE(used_at, 0), COALESCE(revoked_at, 0)
			 FROM enrollment_tokens WHERE token_hash = ?`,
			HashToken(token)).Scan(&id, &expiresAt, &usedAt, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrEnrollTokenInvalid
		}
		if err != nil {
			return fmt.Errorf("store: lookup enrollment token: %w", err)
		}
		now := protocol.NowMS()
		switch {
		case revokedAt > 0:
			return ErrEnrollTokenRevoked
		case usedAt > 0:
			return ErrEnrollTokenUsed
		case expiresAt > 0 && expiresAt <= now:
			return ErrEnrollTokenExpired
		}
		srv, agentToken, err := createServerTx(ctx, tx, input)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE enrollment_tokens SET used_at = ?, used_by_server_id = ?
			 WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL`,
			now, srv.ID, id)
		if err != nil {
			return fmt.Errorf("store: mark enrollment token used: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("store: mark enrollment token used rows affected: %w", err)
		}
		if n != 1 {
			return ErrEnrollTokenUsed
		}
		result = EnrollResult{Server: srv, AgentToken: agentToken}
		return nil
	})
	if err != nil {
		return EnrollResult{}, err
	}
	return result, nil
}
