package application

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/update"
)

type fakeUpdateManager struct {
	status          update.Status
	statusRefreshes []bool
	startErr        error
	startCalls      int
}

func (f *fakeUpdateManager) Status(_ context.Context, refresh bool) update.Status {
	f.statusRefreshes = append(f.statusRefreshes, refresh)
	return f.status
}

func (f *fakeUpdateManager) StartApply(context.Context) error {
	f.startCalls++
	return f.startErr
}

func TestUpdateServiceApplyAudits(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	manager := &fakeUpdateManager{status: update.Status{
		Configured: true,
		CheckResult: update.CheckResult{
			CurrentVersion:  "v1.0.0",
			LatestVersion:   "v2.0.0",
			Channel:         "latest",
			UpdateAvailable: true,
		},
	}}
	logger := &recordingLogger{}
	svc := NewUpdateService(manager, NewAuditService(st, logger), logger)

	status, err := svc.Apply(ctx, UpdateApplyInput{Actor: "admin", RemoteIP: "192.0.2.10"})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !status.Configured || status.Channel != "latest" || status.LatestVersion != "v2.0.0" {
		t.Fatalf("Apply status = %+v", status)
	}
	if manager.startCalls != 1 {
		t.Fatalf("StartApply calls = %d, want 1", manager.startCalls)
	}
	if len(manager.statusRefreshes) != 1 || manager.statusRefreshes[0] {
		t.Fatalf("status refresh flags = %v, want [false]", manager.statusRefreshes)
	}
	entries := auditEntriesFor(t, st, audit.AuditActionUpdateApply, "")
	if len(entries) != 1 {
		t.Fatalf("update.apply audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Actor != "admin" || entry.RemoteIP != "192.0.2.10" ||
		entry.TargetType != audit.AuditTargetSystem || entry.TargetID != "" ||
		entry.Detail != "channel=latest version=v2.0.0" {
		t.Fatalf("update.apply audit entry = %+v", entry)
	}

	// Without a latest version the detail keeps only the channel.
	manager.status.CheckResult.LatestVersion = ""
	manager.status.Channel = "stable"
	if _, err := svc.Apply(ctx, UpdateApplyInput{Actor: "admin", RemoteIP: "192.0.2.10"}); err != nil {
		t.Fatalf("Apply without latest version: %v", err)
	}
	entries = auditEntriesFor(t, st, audit.AuditActionUpdateApply, "")
	if len(entries) != 2 || entries[0].Detail != "channel=stable" {
		t.Fatalf("channel-only audit entries = %+v", entries)
	}

	// A start error is returned unchanged and writes no audit entry.
	manager.startErr = update.ErrApplyInProgress
	if _, err := svc.Apply(ctx, UpdateApplyInput{Actor: "admin", RemoteIP: "192.0.2.10"}); !errors.Is(err, update.ErrApplyInProgress) {
		t.Fatalf("Apply start error = %v, want update.ErrApplyInProgress", err)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionUpdateApply, ""); len(entries) != 2 {
		t.Fatalf("update.apply audit entries after start error = %d, want 2", len(entries))
	}

	// Audit failure is logged and never hides the already-scheduled update.
	manager.startErr = nil
	manager.status.CheckResult.LatestVersion = "v3.0.0"
	restore := hideAuditLog(t, dbPath)
	status, err = svc.Apply(ctx, UpdateApplyInput{Actor: "admin", RemoteIP: "192.0.2.10"})
	restore()
	if err != nil {
		t.Fatalf("Apply with audit failure: %v", err)
	}
	if status.LatestVersion != "v3.0.0" {
		t.Fatalf("audit failure status = %+v, want latest v3.0.0", status)
	}
	if !strings.Contains(logger.text(), "audit update apply") {
		t.Fatalf("logger missing audit failure line: %q", logger.text())
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionUpdateApply, ""); len(entries) != 2 {
		t.Fatalf("update.apply audit entries after failure = %d, want 2", len(entries))
	}

	// A service without a manager behaves as an unconfigured update source.
	unconfigured := NewUpdateService(nil, nil, logger)
	if got := unconfigured.Status(ctx, false); got.Configured || got.CurrentVersion == "" {
		t.Fatalf("unconfigured status = %+v, want configured=false with current version", got)
	}
	if _, err := unconfigured.Apply(ctx, UpdateApplyInput{}); !errors.Is(err, update.ErrNotConfigured) {
		t.Fatalf("unconfigured Apply error = %v, want update.ErrNotConfigured", err)
	}
}
