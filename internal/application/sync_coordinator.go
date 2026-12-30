package application

import "sync"

// SyncCoordinator owns the exclusive lock shared by decision writes, snapshot
// generation and outbound enqueueing. Holding it across the transaction, the
// snapshot reads and the enqueue calls keeps agents from observing a commit and
// its broadcast in a different order than the snapshot and active ban replay.
type SyncCoordinator struct {
	mu sync.Mutex
}

// NewSyncCoordinator constructs an unlocked SyncCoordinator.
func NewSyncCoordinator() *SyncCoordinator {
	return &SyncCoordinator{}
}

// WithLock runs fn while holding the exclusive sync lock. A nil coordinator
// runs fn without locking so a zero-value dependency does not panic.
func (c *SyncCoordinator) WithLock(fn func() error) error {
	if c == nil {
		return fn()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return fn()
}

// Lock acquires the exclusive sync lock. Callers must pair it with Unlock.
func (c *SyncCoordinator) Lock() {
	if c == nil {
		return
	}
	c.mu.Lock()
}

// Unlock releases the exclusive sync lock.
func (c *SyncCoordinator) Unlock() {
	if c == nil {
		return
	}
	c.mu.Unlock()
}
