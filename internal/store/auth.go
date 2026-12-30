package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/protocol"
	"golang.org/x/crypto/argon2"
)

// DefaultSessionTTL is how long a login session remains valid.
const DefaultSessionTTL = 24 * time.Hour

const (
	sessionTTLMS      = int64(DefaultSessionTTL / time.Millisecond)
	sessionTokenBytes = 32

	argonTime      = 3
	argonMemoryKiB = 64 * 1024
	argonThreads   = 2
	argonSaltBytes = 16
	argonKeyBytes  = 32
)

// Sentinel errors returned by the authentication and session store methods.
var (
	// ErrInvalidCredentials is returned by Authenticate when the username does
	// not exist or the password does not match.
	ErrInvalidCredentials = errors.New("store: invalid username or password")
	// ErrSessionInvalid is returned when a session token is empty, malformed,
	// or not present in the database.
	ErrSessionInvalid = errors.New("store: session invalid")
	// ErrSessionExpired is returned when a session exists but its expiry time
	// has passed.
	ErrSessionExpired = errors.New("store: session expired")
)

// HashToken returns the lowercase hex SHA-256 digest used to store bearer
// tokens (sessions, enrollment tokens, and per-server agent tokens) without
// keeping their plaintext.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashPassword derives an argon2id hash encoded as
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<key>.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("store: password is required")
	}
	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("store: generate password salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemoryKiB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

type argon2Params struct {
	memoryKiB uint32
	time      uint32
	threads   uint8
	salt      []byte
	key       []byte
}

func parsePasswordHash(encoded string) (argon2Params, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return argon2Params{}, errors.New("store: invalid password hash format")
	}
	if parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return argon2Params{}, fmt.Errorf("store: unsupported argon2 version %q", parts[2])
	}
	var p argon2Params
	var seenM, seenT, seenP bool
	for _, field := range strings.Split(parts[3], ",") {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			return argon2Params{}, errors.New("store: invalid password hash parameters")
		}
		switch name {
		case "m":
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return argon2Params{}, errors.New("store: invalid argon2 memory parameter")
			}
			p.memoryKiB = uint32(n)
			seenM = true
		case "t":
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return argon2Params{}, errors.New("store: invalid argon2 time parameter")
			}
			p.time = uint32(n)
			seenT = true
		case "p":
			n, err := strconv.ParseUint(value, 10, 8)
			if err != nil {
				return argon2Params{}, errors.New("store: invalid argon2 threads parameter")
			}
			p.threads = uint8(n)
			seenP = true
		default:
			return argon2Params{}, fmt.Errorf("store: unknown argon2 parameter %q", name)
		}
	}
	if !seenM || !seenT || !seenP || p.memoryKiB == 0 || p.time == 0 || p.threads == 0 {
		return argon2Params{}, errors.New("store: incomplete argon2 parameters")
	}
	// Reject unreasonable parameters before allocating large buffers.
	if p.memoryKiB > 1<<20 || p.time > 10 || p.threads > 16 {
		return argon2Params{}, errors.New("store: argon2 parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return argon2Params{}, errors.New("store: invalid argon2 salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) == 0 {
		return argon2Params{}, errors.New("store: invalid argon2 key")
	}
	p.salt = salt
	p.key = key
	return p, nil
}

// VerifyPassword reports whether password matches an encoded argon2id hash.
// It returns an error only when the encoded hash is malformed.
func VerifyPassword(encodedHash, password string) (bool, error) {
	p, err := parsePasswordHash(encodedHash)
	if err != nil {
		return false, err
	}
	key := argon2.IDKey([]byte(password), p.salt, p.time, p.memoryKiB, p.threads, uint32(len(p.key)))
	return subtle.ConstantTimeCompare(key, p.key) == 1, nil
}

// User is the single center administrator account.
type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	CreatedAt    int64  `json:"created_at"`
}

// GetUserByID loads a user by ID. It returns sql.ErrNoRows when missing.
func (s *Store) GetUserByID(ctx context.Context, id string) (User, error) {
	if strings.TrimSpace(id) == "" {
		return User{}, errors.New("store: user id is required")
	}
	db, err := s.conn()
	if err != nil {
		return User{}, err
	}
	return getUser(ctx, db, `SELECT id, username, password_hash, created_at FROM users WHERE id = ?`, id)
}

// GetUserByID loads a user by ID using the transaction. It returns
// sql.ErrNoRows when missing.
func (t *Tx) GetUserByID(ctx context.Context, id string) (User, error) {
	if t == nil || t.tx == nil {
		return User{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(id) == "" {
		return User{}, errors.New("store: user id is required")
	}
	return getUser(ctx, t, `SELECT id, username, password_hash, created_at FROM users WHERE id = ?`, id)
}

// GetUserByUsername loads a user by username. It returns sql.ErrNoRows when
// missing.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return User{}, errors.New("store: username is required")
	}
	db, err := s.conn()
	if err != nil {
		return User{}, err
	}
	return getUser(ctx, db, `SELECT id, username, password_hash, created_at FROM users WHERE username = ?`, username)
}

func getUser(ctx context.Context, q dbtx, query string, args ...any) (User, error) {
	var u User
	if err := q.QueryRowContext(ctx, query, args...).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return User{}, sql.ErrNoRows
		}
		return User{}, fmt.Errorf("store: get user: %w", err)
	}
	return u, nil
}

// GetFirstUser loads the earliest-created administrator account. It returns
// sql.ErrNoRows when no administrator exists yet.
func (s *Store) GetFirstUser(ctx context.Context) (User, error) {
	db, err := s.conn()
	if err != nil {
		return User{}, err
	}
	return firstUser(ctx, db)
}

// GetFirstUser loads the earliest-created administrator account using the
// transaction. It returns sql.ErrNoRows when no administrator exists yet.
func (t *Tx) GetFirstUser(ctx context.Context) (User, error) {
	if t == nil || t.tx == nil {
		return User{}, errors.New("store: nil transaction")
	}
	return firstUser(ctx, t)
}

func firstUser(ctx context.Context, q dbtx) (User, error) {
	return getUser(ctx, q, `SELECT id, username, password_hash, created_at FROM users ORDER BY created_at ASC, id ASC LIMIT 1`)
}

// CreateUser inserts a new administrator row and returns the stored user.
func (s *Store) CreateUser(ctx context.Context, username, passwordHash string) (User, error) {
	var out User
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.CreateUser(ctx, username, passwordHash)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return out, nil
}

// CreateUser inserts a new administrator row using the transaction. Username is
// trimmed and both username and passwordHash are required. The caller is
// responsible for hashing the password.
func (t *Tx) CreateUser(ctx context.Context, username, passwordHash string) (User, error) {
	if t == nil || t.tx == nil {
		return User{}, errors.New("store: nil transaction")
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return User{}, errors.New("store: username is required")
	}
	if passwordHash == "" {
		return User{}, errors.New("store: password hash is required")
	}
	user := User{
		ID:           protocol.NewID(),
		Username:     username,
		PasswordHash: passwordHash,
		CreatedAt:    protocol.NowMS(),
	}
	if _, err := t.ExecContext(ctx,
		`INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)`,
		user.ID, user.Username, user.PasswordHash, user.CreatedAt); err != nil {
		return User{}, fmt.Errorf("store: create user: %w", err)
	}
	return user, nil
}

// UpdateUserPassword sets a new password for the user and deletes all of that
// user's sessions so existing cookies stop working. It returns sql.ErrNoRows
// when the user does not exist.
func (s *Store) UpdateUserPassword(ctx context.Context, userID, newPassword string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		return tx.UpdateUserPassword(ctx, userID, newPassword)
	})
}

// UpdateUserPassword sets a new argon2id password hash for the user and deletes
// all of that user's sessions using the transaction. It returns sql.ErrNoRows
// when the user does not exist.
func (t *Tx) UpdateUserPassword(ctx context.Context, userID, newPassword string) error {
	if t == nil || t.tx == nil {
		return errors.New("store: nil transaction")
	}
	if strings.TrimSpace(userID) == "" {
		return errors.New("store: user id is required")
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	res, err := t.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
	if err != nil {
		return fmt.Errorf("store: update password: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update password rows affected: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	if _, err := t.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: delete user sessions: %w", err)
	}
	return nil
}

// Authenticate verifies a username and password. It returns
// ErrInvalidCredentials when the user is unknown or the password is wrong.
func (s *Store) Authenticate(ctx context.Context, username, password string) (User, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return User{}, ErrInvalidCredentials
	}
	user, err := s.GetUserByUsername(ctx, username)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, err
	}
	ok, err := VerifyPassword(user.PasswordHash, password)
	if err != nil {
		return User{}, fmt.Errorf("store: verify stored password hash: %w", err)
	}
	if !ok {
		return User{}, ErrInvalidCredentials
	}
	return user, nil
}

// Session is a stored login session. ID is the SHA-256 hash of the bearer
// token and is never exposed. CSRFToken is sent to the client and required in
// the X-CSRF-Token header for mutating requests.
type Session struct {
	ID        string `json:"-"`
	UserID    string `json:"user_id"`
	CSRFToken string `json:"csrf_token"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

// CreateSession creates a session valid for DefaultSessionTTL (24 hours) and
// returns the plaintext bearer token alongside the stored session. Only the
// token hash is persisted.
func (s *Store) CreateSession(ctx context.Context, userID string) (string, Session, error) {
	var (
		token string
		sess  Session
	)
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		token, sess, err = tx.CreateSession(ctx, userID)
		return err
	})
	if err != nil {
		return "", Session{}, err
	}
	return token, sess, nil
}

// CreateSession creates a session using the transaction, with the same
// validation and token hashing semantics as Store.CreateSession.
func (t *Tx) CreateSession(ctx context.Context, userID string) (string, Session, error) {
	if t == nil || t.tx == nil {
		return "", Session{}, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(userID) == "" {
		return "", Session{}, errors.New("store: user id is required")
	}
	token, err := randomToken(sessionTokenBytes)
	if err != nil {
		return "", Session{}, fmt.Errorf("store: generate session token: %w", err)
	}
	csrf, err := randomToken(sessionTokenBytes)
	if err != nil {
		return "", Session{}, fmt.Errorf("store: generate csrf token: %w", err)
	}
	now := protocol.NowMS()
	sess := Session{
		ID:        HashToken(token),
		UserID:    userID,
		CSRFToken: csrf,
		CreatedAt: now,
		ExpiresAt: now + sessionTTLMS,
	}
	if _, err := t.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.CSRFToken, sess.CreatedAt, sess.ExpiresAt); err != nil {
		return "", Session{}, fmt.Errorf("store: create session: %w", err)
	}
	return token, sess, nil
}

// GetSession resolves a plaintext session token. It returns ErrSessionInvalid
// when the token is empty or unknown and ErrSessionExpired when the session
// has expired.
func (s *Store) GetSession(ctx context.Context, token string) (Session, error) {
	if strings.TrimSpace(token) == "" {
		return Session{}, ErrSessionInvalid
	}
	db, err := s.conn()
	if err != nil {
		return Session{}, err
	}
	var sess Session
	err = db.QueryRowContext(ctx,
		`SELECT id, user_id, csrf_token, created_at, expires_at FROM sessions WHERE id = ?`,
		HashToken(token)).Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &sess.CreatedAt, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, fmt.Errorf("store: get session: %w", err)
	}
	if sess.ExpiresAt <= protocol.NowMS() {
		return Session{}, ErrSessionExpired
	}
	return sess, nil
}

func (s *Store) GetSessionWithUser(ctx context.Context, token string) (Session, User, error) {
	sess, err := s.GetSession(ctx, token)
	if err != nil {
		return Session{}, User{}, err
	}
	user, err := s.GetUserByID(ctx, sess.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, User{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, User{}, err
	}
	return sess, user, nil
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

// DeleteSession deletes the session for token. Deleting an unknown or empty
// token is a no-op.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.DeleteSession(ctx, token)
		return err
	})
}

// DeleteSession deletes the session for token using the transaction and
// returns how many session rows were removed. Deleting an unknown or empty
// token is a no-op returning 0.
func (t *Tx) DeleteSession(ctx context.Context, token string) (int64, error) {
	if t == nil || t.tx == nil {
		return 0, errors.New("store: nil transaction")
	}
	if strings.TrimSpace(token) == "" {
		return 0, nil
	}
	res, err := t.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, HashToken(token))
	if err != nil {
		return 0, fmt.Errorf("store: delete session: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete session rows: %w", err)
	}
	return n, nil
}

func (s *Store) DeleteSessionsForUser(ctx context.Context, userID string) (int64, error) {
	if strings.TrimSpace(userID) == "" {
		return 0, errors.New("store: user id is required")
	}
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	res, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	if err != nil {
		return 0, fmt.Errorf("store: delete user sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete user sessions rows affected: %w", err)
	}
	return n, nil
}

// CleanupExpiredSessions deletes sessions whose expires_at is at or before
// nowMS and returns the number of removed rows.
func (s *Store) CleanupExpiredSessions(ctx context.Context, nowMS int64) (int64, error) {
	if nowMS <= 0 {
		return 0, errors.New("store: now must be a positive Unix millisecond timestamp")
	}
	db, err := s.conn()
	if err != nil {
		return 0, err
	}
	res, err := db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, nowMS)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup expired sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: cleanup sessions rows affected: %w", err)
	}
	return n, nil
}
