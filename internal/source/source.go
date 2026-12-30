// Package source provides line-oriented log sources for fugare-agent:
// file tailing (append, rotation and truncation aware) and journald streaming.
//
// All sources are context driven. Start blocks until ctx is cancelled or the
// source configuration is invalid. Runtime errors are reported through the
// optional OnError callback with contextual wrapping; Start never panics.
package source

import (
	"context"
	"time"
)

// LogSource produces log lines until its context is cancelled.
type LogSource interface {
	// Start begins reading log lines and invokes emit for every complete line.
	// It returns nil when ctx is cancelled and an error only for invalid
	// configuration or startup failures. Implementations must not panic.
	Start(ctx context.Context, emit func(line string)) error
}

// Poll and restart defaults shared by the built-in sources.
const (
	// DefaultPollInterval is the default interval used by FileTail.
	DefaultPollInterval = 200 * time.Millisecond
	// DefaultMaxLineBytes is the default per-line byte limit. It matches the
	// parser limit so oversized lines are bounded before parsing.
	DefaultMaxLineBytes = 8192
	// DefaultRestartBackoff is the initial delay before restarting a journald
	// subprocess after it exits.
	DefaultRestartBackoff = time.Second
	// DefaultMaxRestartBackoff caps the exponential journald restart delay.
	DefaultMaxRestartBackoff = 60 * time.Second
)
