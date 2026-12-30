package application

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/store"
)

const (
	// AdminPasswordEnv supplies the initial administrator password on first
	// start. When empty, a random password is generated and printed once.
	AdminPasswordEnv = "FUGARE_ADMIN_PASSWORD"
	// AdminUsernameEnv optionally overrides the default "admin" username.
	AdminUsernameEnv = "FUGARE_ADMIN_USERNAME"
)

// AdminBootstrapResult reports the outcome of AdminBootstrapService. User is
// the stored administrator and GeneratedPassword is set only when a new admin
// was created with a randomly generated password.
type AdminBootstrapResult struct {
	User              User
	Created           bool
	GeneratedPassword string
}

// AdminBootstrapResetInput describes creating the administrator when none
// exists or resetting the existing one. Actor and RemoteIP are recorded
// unchanged in the audit entry.
type AdminBootstrapResetInput struct {
	Username string
	Password string
	Actor    string
	RemoteIP string
}

// AdminBootstrapService creates the single administrator account when none
// exists. Password generation, hashing, and the creation transaction are
// coordinated here using store row primitives.
type AdminBootstrapService struct {
	serviceBase
}

// NewAdminBootstrapService constructs an AdminBootstrapService. logger may be
// nil.
func NewAdminBootstrapService(st *store.Store, logger Logger) *AdminBootstrapService {
	return &AdminBootstrapService{serviceBase: newServiceBase(st, logger)}
}

func generateAdminPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// BootstrapAdmin creates the single administrator account when none exists.
// When password is empty a random password is generated, printed once to out,
// and returned in GeneratedPassword. An existing administrator is returned
// unchanged and nothing is printed.
func (s *AdminBootstrapService) BootstrapAdmin(ctx context.Context, username, password string, out io.Writer) (AdminBootstrapResult, error) {
	if s.store == nil {
		return AdminBootstrapResult{}, errors.New("application: store is required")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}

	existing, err := s.store.GetFirstUser(ctx)
	if err == nil {
		return AdminBootstrapResult{User: toUser(existing)}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return AdminBootstrapResult{}, internalError(err)
	}

	plain := password
	generated := false
	if plain == "" {
		plain, err = generateAdminPassword()
		if err != nil {
			return AdminBootstrapResult{}, fmt.Errorf("application: generate admin password: %w", err)
		}
		generated = true
	}
	hash, err := store.HashPassword(plain)
	if err != nil {
		return AdminBootstrapResult{}, internalError(err)
	}

	var (
		user    store.User
		created bool
	)
	err = s.withTx(ctx, func(tx *store.Tx) error {
		existing, err := tx.GetFirstUser(ctx)
		if err == nil {
			user = existing
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return internalError(err)
		}
		inserted, err := tx.CreateUser(ctx, username, hash)
		if err != nil {
			return internalError(err)
		}
		user = inserted
		created = true
		return nil
	})
	if err != nil {
		return AdminBootstrapResult{}, err
	}
	if !created {
		return AdminBootstrapResult{User: toUser(user)}, nil
	}

	res := AdminBootstrapResult{User: toUser(user), Created: true}
	if generated {
		res.GeneratedPassword = plain
	}
	if out != nil {
		if res.GeneratedPassword != "" {
			fmt.Fprintf(out, "fugare-center: created admin user %q with generated password: %s\n", res.User.Username, res.GeneratedPassword)
			fmt.Fprintln(out, "fugare-center: save this password now; it will not be shown again")
		} else {
			fmt.Fprintf(out, "fugare-center: created admin user %q from %s\n", res.User.Username, AdminPasswordEnv)
		}
	}
	return res, nil
}

// BootstrapAdminFromEnv creates the initial administrator using
// FUGARE_ADMIN_USERNAME (default "admin") and FUGARE_ADMIN_PASSWORD. If the
// password variable is unset or empty, a random password is generated and
// printed once to out.
func (s *AdminBootstrapService) BootstrapAdminFromEnv(ctx context.Context, out io.Writer) (AdminBootstrapResult, error) {
	username := strings.TrimSpace(os.Getenv(AdminUsernameEnv))
	password := os.Getenv(AdminPasswordEnv)
	return s.BootstrapAdmin(ctx, username, password, out)
}

// ResetPassword creates the administrator with the given password when none
// exists, or resets the existing administrator's password and invalidates its
// sessions. This also covers an administrator created concurrently between
// the CLI lookup and this transaction. The auth.password_reset audit entry is
// written in the same transaction.
func (s *AdminBootstrapService) ResetPassword(ctx context.Context, input AdminBootstrapResetInput) (AdminBootstrapResult, error) {
	if s.store == nil {
		return AdminBootstrapResult{}, errors.New("application: store is required")
	}
	username := strings.TrimSpace(input.Username)
	if username == "" {
		username = "admin"
	}
	hash, err := store.HashPassword(input.Password)
	if err != nil {
		return AdminBootstrapResult{}, internalError(err)
	}

	var (
		user    store.User
		created bool
	)
	err = s.withTx(ctx, func(tx *store.Tx) error {
		existing, err := tx.GetFirstUser(ctx)
		switch {
		case err == nil:
			if err := tx.UpdateUserPassword(ctx, existing.ID, input.Password); err != nil {
				return internalError(err)
			}
			updated, err := tx.GetUserByID(ctx, existing.ID)
			if err != nil {
				return internalError(err)
			}
			user = updated
		case errors.Is(err, sql.ErrNoRows):
			inserted, err := tx.CreateUser(ctx, username, hash)
			if err != nil {
				return internalError(err)
			}
			user = inserted
			created = true
		default:
			return internalError(err)
		}
		return appendAuditTx(ctx, tx, audit.Record{
			Actor:      input.Actor,
			RemoteIP:   input.RemoteIP,
			Action:     audit.AuditActionPasswordReset,
			TargetType: audit.AuditTargetUser,
			TargetID:   user.ID,
			Detail:     adminPasswordResetAuditDetail,
		})
	})
	if err != nil {
		return AdminBootstrapResult{}, err
	}
	return AdminBootstrapResult{User: toUser(user), Created: created}, nil
}
