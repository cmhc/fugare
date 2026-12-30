// Package captcha implements self-hosted image captchas for the center login
// endpoint. Challenges are generated and verified in memory: no third-party
// service or extra dependency is required.
package captcha

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTTL is how long an issued challenge stays valid.
	DefaultTTL = 5 * time.Minute
	// DefaultMaxAttempts is how many verification attempts one challenge
	// allows before it is discarded.
	DefaultMaxAttempts = 5
	// CodeLength is the number of characters in a generated code.
	CodeLength = 5
	// maxPending bounds the number of in-memory challenges kept at once so
	// unauthenticated captcha requests cannot grow memory without limit.
	maxPending = 4096

	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
)

// ErrEmptyCode is returned when a custom code generator yields an empty code.
var ErrEmptyCode = errors.New("captcha: code is empty")

// Options configures a Manager. Zero values use production defaults. Code,
// Now, and Rand are injectable for deterministic tests.
type Options struct {
	// Now returns the current Unix time in milliseconds. Defaults to
	// time.Now().UnixMilli.
	Now func() int64
	// TTL is the challenge lifetime. Defaults to DefaultTTL.
	TTL time.Duration
	// MaxAttempts bounds wrong answers per challenge. Defaults to
	// DefaultMaxAttempts.
	MaxAttempts int
	// Code generates the plaintext answer. Defaults to a random CodeLength
	// character code from an unambiguous uppercase alphanumeric alphabet.
	Code func() (string, error)
	// Rand optionally overrides the random reader used for challenge IDs.
	Rand io.Reader
}

// Challenge is a newly issued captcha. ImagePNG is the rendered PNG; the
// plaintext code is intentionally never returned.
type Challenge struct {
	ID        string
	ImagePNG  []byte
	ExpiresIn int64
}

type entry struct {
	hash      [32]byte
	expiresAt int64
	attempts  int
}

// Manager issues and verifies in-memory captcha challenges. It is safe for
// concurrent use.
type Manager struct {
	mu          sync.Mutex
	entries     map[string]entry
	now         func() int64
	ttl         time.Duration
	maxAttempts int
	code        func() (string, error)
	rand        io.Reader
}

func New(opts Options) *Manager {
	m := &Manager{
		entries:     make(map[string]entry),
		now:         opts.Now,
		ttl:         opts.TTL,
		maxAttempts: opts.MaxAttempts,
		code:        opts.Code,
		rand:        opts.Rand,
	}
	if m.now == nil {
		m.now = func() int64 { return time.Now().UnixMilli() }
	}
	if m.ttl <= 0 {
		m.ttl = DefaultTTL
	}
	if m.maxAttempts <= 0 {
		m.maxAttempts = DefaultMaxAttempts
	}
	if m.code == nil {
		m.code = func() (string, error) {
			return randomCode(CodeLength, m.rand)
		}
	}
	if m.rand == nil {
		m.rand = rand.Reader
	}
	return m
}

// Issue creates a new captcha challenge, stores the hash of its answer until
// it expires, and renders the PNG image.
func (m *Manager) Issue() (Challenge, error) {
	answer, err := m.code()
	if err != nil {
		return Challenge{}, fmt.Errorf("captcha: generate code: %w", err)
	}
	answer = normalizeAnswer(answer)
	if answer == "" {
		return Challenge{}, ErrEmptyCode
	}

	id, err := randomID(m.rand)
	if err != nil {
		return Challenge{}, fmt.Errorf("captcha: generate id: %w", err)
	}
	png, err := renderPNG(answer)
	if err != nil {
		return Challenge{}, fmt.Errorf("captcha: render image: %w", err)
	}

	nowMS := m.now()
	expiresAt := nowMS + m.ttl.Milliseconds()
	m.mu.Lock()
	m.pruneLocked(nowMS)
	for len(m.entries) >= maxPending {
		for existing := range m.entries {
			delete(m.entries, existing)
			break
		}
	}
	m.entries[id] = entry{
		hash:      sha256.Sum256([]byte(answer)),
		expiresAt: expiresAt,
	}
	m.mu.Unlock()

	expiresIn := int64(m.ttl / time.Second)
	if expiresIn <= 0 {
		expiresIn = 1
	}
	return Challenge{ID: id, ImagePNG: png, ExpiresIn: expiresIn}, nil
}

// Verify checks answer for the challenge id. A successful verification
// consumes the challenge so it cannot be replayed. Wrong answers are allowed
// up to the configured MaxAttempts, after which the challenge is discarded.
func (m *Manager) Verify(id, answer string) bool {
	id = strings.TrimSpace(id)
	answer = normalizeAnswer(answer)
	if id == "" || answer == "" {
		return false
	}

	nowMS := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	e, ok := m.entries[id]
	if !ok {
		return false
	}
	if nowMS >= e.expiresAt {
		delete(m.entries, id)
		return false
	}

	sum := sha256.Sum256([]byte(answer))
	if subtle.ConstantTimeCompare(e.hash[:], sum[:]) == 1 {
		delete(m.entries, id)
		return true
	}

	e.attempts++
	if e.attempts >= m.maxAttempts {
		delete(m.entries, id)
	} else {
		m.entries[id] = e
	}
	return false
}

// Pending returns the number of unexpired challenges held in memory. It is
// primarily useful for tests and diagnostics.
func (m *Manager) Pending() int {
	nowMS := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(nowMS)
	return len(m.entries)
}

func (m *Manager) pruneLocked(nowMS int64) {
	for id, e := range m.entries {
		if nowMS >= e.expiresAt {
			delete(m.entries, id)
		}
	}
}

func normalizeAnswer(answer string) string {
	return strings.ToUpper(strings.TrimSpace(answer))
}

func randomID(r io.Reader) (string, error) {
	var buf [16]byte
	if _, err := r.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func randomCode(length int, r io.Reader) (string, error) {
	if length <= 0 {
		return "", ErrEmptyCode
	}
	out := make([]byte, length)
	// Rejection sampling keeps every alphabet character equally likely.
	var buf [1]byte
	for i := 0; i < length; i++ {
		for {
			if _, err := r.Read(buf[:]); err != nil {
				return "", err
			}
			if int(buf[0]) < 256-(256%len(codeAlphabet)) {
				out[i] = codeAlphabet[int(buf[0])%len(codeAlphabet)]
				break
			}
		}
	}
	return string(out), nil
}
