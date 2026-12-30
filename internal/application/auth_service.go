package application

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// DefaultSessionTTL is how long a login session remains valid.
const DefaultSessionTTL = store.DefaultSessionTTL

// AuthService owns login, session lookup, and logout state transitions so the
// API layer never calls the store directly.
type AuthService struct {
	serviceBase
}

func NewAuthService(st *store.Store, logger Logger) *AuthService {
	return &AuthService{serviceBase: newServiceBase(st, logger)}
}

// Authenticate verifies a username/password pair. Invalid credentials become
// an UNAUTHENTICATED application error.
func (s *AuthService) Authenticate(ctx context.Context, username, password string) (User, error) {
	if s.store == nil {
		return User{}, internalError(errors.New("application: store is not configured"))
	}
	user, err := s.store.Authenticate(ctx, username, password)
	if err != nil {
		if errors.Is(err, store.ErrInvalidCredentials) {
			return User{}, apperr.Wrap(protocol.ErrCodeUnauthenticated, "invalid username or password", err)
		}
		return User{}, internalError(err)
	}
	return toUser(user), nil
}

// CreateSession creates a login session for userID and records the login audit
// entry in the same transaction. verifiedPasswordHash must be the hash that was
// just verified by Authenticate; if the stored hash changed before the session
// transaction commits, the session creation is rejected so a password change
// or reset always invalidates in-flight logins.
func (s *AuthService) CreateSession(ctx context.Context, userID, verifiedPasswordHash, actor, remoteIP string) (string, Session, error) {
	var (
		token string
		sess  Session
	)
	err := s.withTx(ctx, func(tx *store.Tx) error {
		currentUser, err := tx.GetUserByID(ctx, userID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return apperr.Wrap(protocol.ErrCodeUnauthenticated, "user no longer exists", err)
			}
			return internalError(err)
		}
		if verifiedPasswordHash == "" || currentUser.PasswordHash != verifiedPasswordHash {
			return apperr.Wrap(protocol.ErrCodeUnauthenticated, "password changed during login", nil)
		}
		var storeSession store.Session
		token, storeSession, err = tx.CreateSession(ctx, userID)
		if err != nil {
			return internalError(err)
		}
		sess = toSession(storeSession)
		_, err = tx.AppendAudit(ctx, store.AuditEntry{
			Actor:      actor,
			Action:     audit.AuditActionLogin,
			TargetType: audit.AuditTargetUser,
			TargetID:   userID,
			RemoteIP:   remoteIP,
		})
		return err
	})
	if err != nil {
		return "", Session{}, err
	}
	return token, sess, nil
}

// DeleteSession removes the session identified by token and records the logout
// audit entry for actorUserID in the same transaction.
func (s *AuthService) DeleteSession(ctx context.Context, token, actor, actorUserID, remoteIP string) error {
	return s.withTx(ctx, func(tx *store.Tx) error {
		deleted, err := tx.DeleteSession(ctx, token)
		if err != nil {
			return internalError(err)
		}
		if deleted == 0 || strings.TrimSpace(actorUserID) == "" {
			return nil
		}
		_, err = tx.AppendAudit(ctx, store.AuditEntry{
			Actor:      actor,
			Action:     audit.AuditActionLogout,
			TargetType: audit.AuditTargetUser,
			TargetID:   actorUserID,
			RemoteIP:   remoteIP,
		})
		return err
	})
}

// GetSessionWithUser resolves a session cookie token. Invalid or expired
// sessions become UNAUTHENTICATED application errors.
func (s *AuthService) GetSessionWithUser(ctx context.Context, token string) (Session, User, error) {
	if s.store == nil {
		return Session{}, User{}, internalError(errors.New("application: store is not configured"))
	}
	sess, user, err := s.store.GetSessionWithUser(ctx, token)
	if err != nil {
		if errors.Is(err, store.ErrSessionInvalid) || errors.Is(err, store.ErrSessionExpired) {
			return Session{}, User{}, apperr.Wrap(protocol.ErrCodeUnauthenticated, "session is invalid or expired", err)
		}
		return Session{}, User{}, internalError(err)
	}
	return toSession(sess), toUser(user), nil
}

// ValidCSRF reports whether token matches the session's CSRF token using a
// constant-time comparison.
func ValidCSRF(session Session, token string) bool {
	if session.CSRFToken == "" || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(session.CSRFToken), []byte(token)) == 1
}

func (s Session) ValidCSRF(token string) bool {
	return ValidCSRF(s, token)
}
