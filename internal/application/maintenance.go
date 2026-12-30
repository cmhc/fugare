// This file runs the center's background housekeeping: applying the
// configured retention window to events, audit entries and decisions, marking
// elapsed decisions as expired, and deleting expired login sessions.
package application

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// DefaultMaintenanceInterval is how often the maintenance loop runs after its initial
// synchronous pass at startup.
const DefaultMaintenanceInterval = time.Hour

// MaintenanceResult reports what one maintenance pass changed.
type MaintenanceResult struct {
	Purged           PurgeResult
	DecisionsExpired int64
	SessionsDeleted  int64
}

// RunMaintenanceOnce executes one maintenance pass using the retention_days currently in
// settings. A failure in one step does not prevent the remaining steps from
// running; all errors are joined in the returned error.
func RunMaintenanceOnce(ctx context.Context, st *store.Store, decisions *DecisionService, nowMS int64) (MaintenanceResult, error) {
	if st == nil {
		return MaintenanceResult{}, errors.New("maintenance: store is required")
	}
	if decisions == nil {
		return MaintenanceResult{}, errors.New("maintenance: decision service is required")
	}
	if nowMS <= 0 {
		return MaintenanceResult{}, errors.New("maintenance: now must be a positive Unix millisecond timestamp")
	}
	var (
		res  MaintenanceResult
		errs []error
	)
	settings, err := st.GetSettings(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("load settings: %w", err))
	} else {
		purged, purgeErr := st.PurgeOlderThan(ctx, nowMS, settings.RetentionDays)
		res.Purged = toPurgeResult(purged)
		if purgeErr != nil {
			errs = append(errs, fmt.Errorf("purge older than %d days: %w", settings.RetentionDays, purgeErr))
		}
	}
	res.DecisionsExpired, err = decisions.ExpireDecisions(ctx, nowMS)
	if err != nil {
		errs = append(errs, fmt.Errorf("expire decisions: %w", err))
	}
	res.SessionsDeleted, err = st.CleanupExpiredSessions(ctx, nowMS)
	if err != nil {
		errs = append(errs, fmt.Errorf("cleanup expired sessions: %w", err))
	}
	return res, errors.Join(errs...)
}

// RunMaintenanceLoop calls RunMaintenanceOnce on every tick until ctx is cancelled. The caller is
// expected to run the initial pass at startup. Errors reported after ctx is
// cancelled are suppressed.
func RunMaintenanceLoop(ctx context.Context, st *store.Store, decisions *DecisionService, interval time.Duration, now func() int64, onError func(error)) {
	if interval <= 0 {
		interval = DefaultMaintenanceInterval
	}
	if now == nil {
		now = protocol.NowMS
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := RunMaintenanceOnce(ctx, st, decisions, now()); err != nil && ctx.Err() == nil && onError != nil {
				onError(err)
			}
		}
	}
}
