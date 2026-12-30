package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/pathmatch"
)

// DefaultGlobRemoveGrace is how long a file that disappeared from a glob
// pattern is still drained before its tail is stopped. This avoids losing the
// final lines of a rotated or deleted container log.
const DefaultGlobRemoveGrace = 30 * time.Second

// GlobTail tails every file matched by a glob pattern. Matched files that
// already exist at Start follow FromBeginning; files that appear later are
// read from the beginning. Files that disappear from the pattern are stopped
// after RemoveGrace.
type GlobTail struct {
	// Pattern is a file path or glob pattern such as /www/wwwlogs/*.log.
	Pattern string
	// PollInterval controls both rescanning and per-file tail polling. Defaults
	// to DefaultPollInterval.
	PollInterval time.Duration
	// MaxLineBytes is the per-line byte limit passed to each FileTail.
	MaxLineBytes int
	// LongLine selects split or drop for overlong lines.
	LongLine LongLineMode
	// Exclude lists literal paths or glob patterns that are never tailed even
	// when Pattern matches them.
	Exclude []string
	// FromBeginning applies to files that already match at Start.
	FromBeginning bool
	// Format selects the line envelope decoder: auto (default), raw,
	// docker-json or cri.
	Format string
	// RemoveGrace overrides DefaultGlobRemoveGrace when positive.
	RemoveGrace time.Duration
	// OnError, when set, receives contextual runtime errors. It is never
	// called with nil and errors do not stop the source.
	OnError func(error)
}

var _ LogSource = (*GlobTail)(nil)

type globChild struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Start polls pattern until ctx is cancelled.
func (t *GlobTail) Start(ctx context.Context, emit func(line string)) error {
	if ctx == nil {
		return errors.New("source: glob tail context is nil")
	}
	if emit == nil {
		return errors.New("source: glob tail emit callback is nil")
	}
	pattern := strings.TrimSpace(t.Pattern)
	if pattern == "" {
		return errors.New("source: glob tail pattern is required")
	}
	if err := pathmatch.ValidatePathPattern(pattern); err != nil {
		return err
	}
	if _, err := filepath.Glob(pattern); err != nil {
		return fmt.Errorf("source: invalid glob pattern %q: %w", pattern, err)
	}
	if _, err := NewLineDecoder(t.Format); err != nil {
		return err
	}
	if t.LongLine != LongLineSplit && t.LongLine != LongLineDrop {
		return fmt.Errorf("source: glob tail has invalid long line mode %d", t.LongLine)
	}
	interval := t.PollInterval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	grace := t.RemoveGrace
	if grace <= 0 {
		grace = DefaultGlobRemoveGrace
	}

	var emitMu sync.Mutex
	safeEmit := func(line string) {
		emitMu.Lock()
		emit(line)
		emitMu.Unlock()
	}

	active := make(map[string]*globChild)
	missingSince := make(map[string]time.Time)
	var wg sync.WaitGroup
	defer func() {
		for path, child := range active {
			child.cancel()
			delete(active, path)
		}
		wg.Wait()
	}()

	startChild := func(path string, fromBeginning bool) {
		childCtx, cancel := context.WithCancel(ctx)
		child := &globChild{cancel: cancel, done: make(chan struct{})}
		active[path] = child
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer close(child.done)
			ft := &FileTail{
				Path:          path,
				PollInterval:  t.PollInterval,
				MaxLineBytes:  t.MaxLineBytes,
				LongLine:      t.LongLine,
				FromBeginning: fromBeginning,
				Format:        t.Format,
				OnError:       t.OnError,
			}
			if err := ft.Start(childCtx, safeEmit); err != nil && childCtx.Err() == nil && t.OnError != nil {
				t.OnError(fmt.Errorf("source: glob tail %q: %w", path, err))
			}
		}()
	}

	firstScan := true
	scan := func() {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			if t.OnError != nil {
				t.OnError(fmt.Errorf("source: glob %q: %w", pattern, err))
			}
			return
		}
		seen := make(map[string]struct{}, len(matches))
		for _, path := range matches {
			if pathmatch.IsExcluded(path, t.Exclude) {
				continue
			}
			info, err := os.Stat(path)
			if err != nil || info.IsDir() {
				continue
			}
			seen[path] = struct{}{}
			delete(missingSince, path)
			if _, ok := active[path]; ok {
				continue
			}
			fromBeginning := t.FromBeginning || !firstScan
			startChild(path, fromBeginning)
		}
		now := time.Now()
		for path, child := range active {
			if _, ok := seen[path]; ok {
				continue
			}
			firstMissing, missing := missingSince[path]
			if !missing {
				missingSince[path] = now
				continue
			}
			if now.Sub(firstMissing) < grace {
				continue
			}
			child.cancel()
			delete(active, path)
			delete(missingSince, path)
		}
		firstScan = false
	}

	scan()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			scan()
		}
	}
}
