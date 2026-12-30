package enforcer

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

// Memory is an in-memory Enforcer test double. Bans expire against an
// injectable clock; expired entries are pruned lazily on Ensure, List and Ban.
type Memory struct {
	mu     sync.Mutex
	now    func() time.Time
	bans   map[string]time.Time
	closed bool
}

var (
	_ Enforcer = (*Memory)(nil)
	_ Deleter  = (*Memory)(nil)
)

// NewMemory returns a Memory enforcer using the configured clock (time.Now by
// default).
func NewMemory(opts ...Option) *Memory {
	return newMemory(newConfig(opts...))
}

func newMemory(cfg config) *Memory {
	return &Memory{
		now:  cfg.clock,
		bans: make(map[string]time.Time),
	}
}

func (m *Memory) Mode() string { return protocol.EnforcerMemory }

// Ensure prunes expired entries. It never fails unless the enforcer is closed.
func (m *Memory) Ensure(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	m.pruneLocked()
	return nil
}

// Ban records or refreshes a ban for ip until now+timeout.
func (m *Memory) Ban(ctx context.Context, ip string, timeout time.Duration) error {
	addr, err := normalizeIP(ip)
	if err != nil {
		return err
	}
	if err := validateBanIP(addr); err != nil {
		return err
	}
	if timeout <= 0 {
		return ErrInvalidTimeout
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	m.pruneLocked()
	m.bans[addr.String()] = m.now().Add(timeout)
	return nil
}

// Unban removes ip. Removing an absent IP is a no-op.
func (m *Memory) Unban(ctx context.Context, ip string) error {
	addr, err := normalizeIP(ip)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	delete(m.bans, addr.String())
	return nil
}

// List returns the sorted active banned IPs, excluding expired entries.
func (m *Memory) List(ctx context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}
	m.pruneLocked()
	out := make([]string, 0, len(m.bans))
	for ip := range m.bans {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out, nil
}

// Delete clears all bans. It only affects this memory enforcer.
func (m *Memory) Delete(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}
	clear(m.bans)
	return nil
}

// Close releases the enforcer. It is idempotent.
func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	m.bans = nil
	return nil
}

func (m *Memory) pruneLocked() {
	now := m.now()
	for ip, expiresAt := range m.bans {
		if !now.Before(expiresAt) {
			delete(m.bans, ip)
		}
	}
}
