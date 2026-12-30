package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/store"
)

// MaxEnrollmentTokenTTLSeconds bounds the explicit TTL accepted when creating
// an enrollment token (30 days).
const MaxEnrollmentTokenTTLSeconds = 30 * 24 * 60 * 60

// CreateEnrollmentTokenInput describes an enrollment token creation. TTLSeconds
// nil uses the store default (24 hours), 0 means the token never expires, and
// values outside 1..2592000 are rejected as validation errors. Actor and
// RemoteIP are recorded unchanged in the audit entry.
type CreateEnrollmentTokenInput struct {
	TTLSeconds *int
	Actor      string
	RemoteIP   string
}

// CreateEnrollmentTokenCLIInput describes an enrollment token created by the
// CLI, which may use any positive TTL or the never-expire sentinel. CreatedBy
// is recorded on the token while Actor and RemoteIP are recorded in the audit
// entry.
type CreateEnrollmentTokenCLIInput struct {
	TTL       time.Duration
	CreatedBy string
	Actor     string
	RemoteIP  string
}

// RevokeEnrollmentTokenInput describes revoking an enrollment token by ID.
// Actor and RemoteIP are recorded unchanged in the audit entry.
type RevokeEnrollmentTokenInput struct {
	ID       string
	Actor    string
	RemoteIP string
}

// EnrollmentTokenService creates and revokes one-time enrollment tokens. The
// token write and its audit entry run in one transaction.
type EnrollmentTokenService struct {
	serviceBase
}

// NewEnrollmentTokenService constructs an EnrollmentTokenService. logger may be
// nil.
func NewEnrollmentTokenService(st *store.Store, logger Logger) *EnrollmentTokenService {
	return &EnrollmentTokenService{serviceBase: newServiceBase(st, logger)}
}

func mapEnrollmentTokenError(err error) error {
	if err == nil {
		return nil
	}
	var appErr *apperr.Error
	if errors.As(err, &appErr) {
		return err
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return notFoundError("enrollment token not found", err)
	default:
		return internalError(err)
	}
}

// Create validates the TTL, creates an enrollment token and writes the
// enrollment_token.create audit entry in the same transaction, and returns the
// issued token including its one-time plaintext.
func (s *EnrollmentTokenService) Create(ctx context.Context, input CreateEnrollmentTokenInput) (IssuedEnrollmentToken, error) {
	ttl := store.DefaultEnrollmentTokenTTL
	if input.TTLSeconds != nil {
		switch {
		case *input.TTLSeconds == 0:
			ttl = store.NeverExpiresTokenTTL
		case *input.TTLSeconds < 0 || *input.TTLSeconds > MaxEnrollmentTokenTTLSeconds:
			return IssuedEnrollmentToken{}, validationErrorf(
				"ttl_seconds must be 0 (never expires) or between 1 and %d", MaxEnrollmentTokenTTLSeconds)
		default:
			ttl = time.Duration(*input.TTLSeconds) * time.Second
		}
	}
	return s.create(ctx, ttl, input.Actor, input.Actor, input.RemoteIP)
}

// CreateCLI creates an enrollment token for an arbitrary positive TTL, zero
// for the default TTL, or the never-expire sentinel without the Web UI's 30-day
// bound. The token and its enrollment_token.create audit entry are written in
// one transaction.
func (s *EnrollmentTokenService) CreateCLI(ctx context.Context, input CreateEnrollmentTokenCLIInput) (IssuedEnrollmentToken, error) {
	switch {
	case input.TTL == store.NeverExpiresTokenTTL, input.TTL == 0, input.TTL > 0:
	default:
		return IssuedEnrollmentToken{}, validationErrorf("ttl must be a positive duration or never expire")
	}
	return s.create(ctx, input.TTL, input.CreatedBy, input.Actor, input.RemoteIP)
}

func (s *EnrollmentTokenService) create(ctx context.Context, ttl time.Duration, createdBy, actor, remoteIP string) (IssuedEnrollmentToken, error) {
	var issued store.IssuedEnrollmentToken
	err := s.withTx(ctx, func(tx *store.Tx) error {
		out, err := tx.CreateEnrollmentToken(ctx, createdBy, ttl)
		if err != nil {
			return internalError(err)
		}
		detail := fmt.Sprintf("expires_at=%d", out.ExpiresAt)
		if err := appendAuditTx(ctx, tx, audit.Record{
			Actor:      actor,
			RemoteIP:   remoteIP,
			Action:     audit.AuditActionEnrollmentTokenCreate,
			TargetType: audit.AuditTargetEnrollmentToken,
			TargetID:   out.ID,
			Detail:     detail,
		}); err != nil {
			return err
		}
		issued = out
		return nil
	})
	if err != nil {
		return IssuedEnrollmentToken{}, err
	}
	return toIssuedEnrollmentToken(issued), nil
}

// Revoke marks the enrollment token revoked and writes the
// enrollment_token.revoke audit entry in the same transaction only when the
// token was not already revoked. It returns the updated token. Missing tokens
// return not-found; revoking an already revoked token is a no-op with no audit
// entry.
func (s *EnrollmentTokenService) Revoke(ctx context.Context, input RevokeEnrollmentTokenInput) (EnrollmentToken, error) {
	id := strings.TrimSpace(input.ID)
	if id == "" {
		return EnrollmentToken{}, notFoundError("enrollment token not found", sql.ErrNoRows)
	}

	var after store.EnrollmentToken
	err := s.withTx(ctx, func(tx *store.Tx) error {
		before, err := tx.GetEnrollmentToken(ctx, id)
		if err != nil {
			return mapEnrollmentTokenError(err)
		}
		if err := tx.RevokeEnrollmentToken(ctx, id); err != nil {
			return mapEnrollmentTokenError(err)
		}
		updated, err := tx.GetEnrollmentToken(ctx, id)
		if err != nil {
			return mapEnrollmentTokenError(err)
		}
		if before.RevokedAt == 0 {
			if err := appendAuditTx(ctx, tx, audit.Record{
				Actor:      input.Actor,
				RemoteIP:   input.RemoteIP,
				Action:     audit.AuditActionEnrollmentTokenRevoke,
				TargetType: audit.AuditTargetEnrollmentToken,
				TargetID:   id,
			}); err != nil {
				return err
			}
		}
		after = updated
		return nil
	})
	if err != nil {
		return EnrollmentToken{}, err
	}
	return toEnrollmentToken(after), nil
}
