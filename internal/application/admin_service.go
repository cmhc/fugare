package application

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/authpolicy"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const (
	// MinAdminPasswordLength and MaxAdminPasswordLength bound the new
	// administrator password. Lengths are counted in Unicode code points.
	MinAdminPasswordLength = authpolicy.MinAdminPasswordLength
	MaxAdminPasswordLength = authpolicy.MaxAdminPasswordLength
)

// ChangePasswordInput describes an administrator password change. Actor and
// RemoteIP are recorded unchanged in the audit entry.
type ChangePasswordInput struct {
	UserID          string
	CurrentPassword string
	NewPassword     string
	Actor           string
	RemoteIP        string
}

// ResetAdminPasswordInput describes a CLI administrator password reset for an
// existing account. Actor and RemoteIP are recorded unchanged in the audit
// entry.
type ResetAdminPasswordInput struct {
	UserID   string
	Password string
	Actor    string
	RemoteIP string
}

const adminPasswordResetAuditDetail = "管理员密码通过 fugarectl 重置"

// AdminService changes the administrator password. Password update, session
// invalidation, and the audit entry run in one transaction.
type AdminService struct {
	serviceBase
}

// NewAdminService constructs an AdminService. logger may be nil.
func NewAdminService(st *store.Store, logger Logger) *AdminService {
	return &AdminService{serviceBase: newServiceBase(st, logger)}
}

func validateChangePasswordInput(input ChangePasswordInput) error {
	if input.CurrentPassword == "" || input.NewPassword == "" {
		return validationErrorf("current_password and new_password are required")
	}
	if err := authpolicy.ValidatePassword(input.NewPassword); err != nil {
		if errors.Is(err, authpolicy.ErrTooShort) {
			return validationErrorf("new_password must be at least %d characters", MinAdminPasswordLength)
		}
		return validationErrorf("new_password must be at most %d characters", MaxAdminPasswordLength)
	}
	if input.NewPassword == input.CurrentPassword {
		return validationErrorf("new_password must differ from current_password")
	}
	return nil
}

// ChangePassword validates the new password, verifies the current password,
// updates the password hash, invalidates all of the user's sessions, and
// writes the auth.password_change audit entry in one transaction. A wrong
// current password returns ErrCurrentPasswordInvalid without writing anything.
// Any failure, including the audit write, rolls the whole change back.
func (s *AdminService) ChangePassword(ctx context.Context, input ChangePasswordInput) error {
	if err := validateChangePasswordInput(input); err != nil {
		return err
	}
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return notFoundError("user not found", sql.ErrNoRows)
	}

	return s.withTx(ctx, func(tx *store.Tx) error {
		storeUser, err := tx.GetUserByID(ctx, userID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return notFoundError("user not found", err)
			}
			return internalError(err)
		}
		user := toUser(storeUser)
		ok, err := store.VerifyPassword(user.PasswordHash, input.CurrentPassword)
		if err != nil {
			return internalError(err)
		}
		if !ok {
			return apperr.Wrap(protocol.ErrCodeCurrentPasswordInvalid, "current password is incorrect", store.ErrInvalidCredentials)
		}
		if err := tx.UpdateUserPassword(ctx, user.ID, input.NewPassword); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return notFoundError("user not found", err)
			}
			return internalError(err)
		}
		return appendAuditTx(ctx, tx, audit.Record{
			Actor:      input.Actor,
			RemoteIP:   input.RemoteIP,
			Action:     audit.AuditActionPasswordChange,
			TargetType: audit.AuditTargetUser,
			TargetID:   user.ID,
			Detail:     "administrator password changed",
		})
	})
}

// ResetPassword sets a new password for an existing administrator, invalidates
// every session of that user, and writes the auth.password_reset audit entry
// in one transaction. Missing users return not-found without writing an audit
// entry.
func (s *AdminService) ResetPassword(ctx context.Context, input ResetAdminPasswordInput) error {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return notFoundError("user not found", sql.ErrNoRows)
	}
	return s.withTx(ctx, func(tx *store.Tx) error {
		if err := tx.UpdateUserPassword(ctx, userID, input.Password); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return notFoundError("user not found", err)
			}
			return internalError(err)
		}
		return appendAuditTx(ctx, tx, audit.Record{
			Actor:      input.Actor,
			RemoteIP:   input.RemoteIP,
			Action:     audit.AuditActionPasswordReset,
			TargetType: audit.AuditTargetUser,
			TargetID:   userID,
			Detail:     adminPasswordResetAuditDetail,
		})
	})
}
