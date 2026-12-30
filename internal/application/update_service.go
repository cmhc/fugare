package application

import (
	"context"
	"github.com/fugare/fugare/internal/isnil"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/update"
	"github.com/fugare/fugare/internal/version"
)

// UpdateManager is the narrow update manager surface consumed by the update
// service. *update.Manager implements it.
type UpdateManager interface {
	Status(ctx context.Context, refresh bool) update.Status
	StartApply(ctx context.Context) error
}

// UpdateApplyInput describes one panel-confirmed center update request. Actor
// and RemoteIP are recorded unchanged in the update.apply audit entry.
type UpdateApplyInput struct {
	Actor    string
	RemoteIP string
}

// UpdateService owns panel update orchestration: release status lookup,
// starting the privileged update manager, and recording the update.apply audit
// entry after the update has been scheduled.
type UpdateService struct {
	serviceBase
	manager UpdateManager
	audit   *AuditService
}

// NewUpdateService constructs an UpdateService. A nil manager makes Status
// report an unconfigured update source and Apply return update.ErrNotConfigured.
func NewUpdateService(manager UpdateManager, auditor *AuditService, logger Logger) *UpdateService {
	if isnil.IsNil(manager) {
		manager = nil
	}
	if isnil.IsNil(logger) {
		logger = nil
	}
	return &UpdateService{
		serviceBase: newServiceBase(nil, logger),
		manager:     manager,
		audit:       auditor,
	}
}

// Status returns the release status from the update manager. An unconfigured
// service reports the current version and Configured false.
func (s *UpdateService) Status(ctx context.Context, refresh bool) update.Status {
	if s == nil || s.manager == nil {
		return update.Status{
			Configured:  false,
			CheckResult: update.CheckResult{CurrentVersion: version.String()},
		}
	}
	return s.manager.Status(ctx, refresh)
}

func updateApplyAuditDetail(status update.Status) string {
	detail := "channel=" + status.Channel
	if status.LatestVersion != "" {
		detail += " version=" + status.LatestVersion
	}
	return detail
}

// Apply reads the cached release status, asks the update manager to start the
// update, and records the update.apply audit entry once the update has been
// scheduled. Start errors are returned unchanged so the HTTP layer can map
// them to the existing protocol error codes. Audit failures are logged and
// never turn the already-scheduled update into an error.
func (s *UpdateService) Apply(ctx context.Context, input UpdateApplyInput) (update.Status, error) {
	if s == nil || s.manager == nil {
		return update.Status{}, update.ErrNotConfigured
	}
	status := s.manager.Status(ctx, false)
	if err := s.manager.StartApply(ctx); err != nil {
		return update.Status{}, err
	}
	if s.audit != nil {
		if err := s.audit.Append(ctx, AuditEntry{
			Actor:      input.Actor,
			Action:     audit.AuditActionUpdateApply,
			TargetType: audit.AuditTargetSystem,
			TargetID:   "",
			Detail:     updateApplyAuditDetail(status),
			RemoteIP:   input.RemoteIP,
		}); err != nil {
			s.logf("application: audit update apply: %v", err)
		}
	}
	return status, nil
}
