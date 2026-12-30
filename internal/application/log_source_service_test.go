package application

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const (
	logSourceTestActor    = "log-source-actor"
	logSourceTestRemoteIP = "192.0.2.30"
)

func logSourceSourcesA() []protocol.LogSource {
	return []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}
}

func logSourceSourcesB() []protocol.LogSource {
	return []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/www/wwwlogs/*.log", Format: "auto", Exclude: []string{"/www/wwwlogs/error.log"}},
	}
}

func seedLogSourceServer(t *testing.T, st *store.Store, supported bool) string {
	t.Helper()
	ctx := context.Background()
	issued, err := st.CreateEnrollmentToken(ctx, "seed-admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token:    issued.Token,
		Hostname: "log-host",
		Version:  "1.0.0",
		OS:       "linux",
		Arch:     "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	state := protocol.ReportState{
		Online:       true,
		Version:      "1.0.0",
		Hostname:     "log-host",
		EnforcerMode: protocol.EnforcerMemory,
	}
	if supported {
		state.LogSourcesSupported = true
		state.LogSources = &protocol.LogSourcesStatus{
			Managed:  false,
			Revision: 0,
			Status:   protocol.LogSourcesStatusApplied,
			Sources:  []protocol.LogSource{},
		}
	}
	if err := st.UpdateServerState(ctx, res.Server.ID, state); err != nil {
		t.Fatalf("UpdateServerState: %v", err)
	}
	return res.Server.ID
}

func TestLogSourceServiceSave(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakeLogSourcePublisher{}
	svc := NewLogSourceService(st, pub, &recordingLogger{})
	serverID := seedLogSourceServer(t, st, true)

	sourcesA := logSourceSourcesA()
	saved, err := svc.Save(ctx, SaveLogSourcesInput{
		ServerID: serverID,
		Sources:  sourcesA,
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Save sources A: %v", err)
	}
	if saved.ServerID != serverID || saved.DesiredRevision != 1 ||
		!reflect.DeepEqual(saved.DesiredSources, sourcesA) {
		t.Fatalf("saved server = %+v, want revision 1 with sources A", saved)
	}
	if ids := pub.calls(); len(ids) != 1 || ids[0] != serverID {
		t.Fatalf("PublishLogSources calls = %v, want [%s]", ids, serverID)
	}
	entries := auditEntriesFor(t, st, audit.AuditActionLogSourcesUpdate, serverID)
	if len(entries) != 1 {
		t.Fatalf("log_sources.update audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.TargetType != audit.AuditTargetServer ||
		entry.Actor != logSourceTestActor || entry.RemoteIP != logSourceTestRemoteIP ||
		entry.Detail != "revision=1 sources=2" {
		t.Fatalf("log_sources.update audit entry = %+v", entry)
	}

	sourcesB := logSourceSourcesB()
	saved, err = svc.Save(ctx, SaveLogSourcesInput{
		ServerID: serverID,
		Sources:  sourcesB,
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Save sources B: %v", err)
	}
	if saved.DesiredRevision != 2 || !reflect.DeepEqual(saved.DesiredSources, sourcesB) {
		t.Fatalf("saved server second = %+v, want revision 2 with sources B", saved)
	}
	if ids := pub.calls(); len(ids) != 2 || ids[1] != serverID {
		t.Fatalf("PublishLogSources calls after second save = %v", ids)
	}
	entries = auditEntriesFor(t, st, audit.AuditActionLogSourcesUpdate, serverID)
	if len(entries) != 2 || entries[0].Detail != "revision=2 sources=1" {
		t.Fatalf("log_sources.update audit entries after second save = %+v", entries)
	}

	// An explicit empty list clears desired sources and still audits/publishes.
	saved, err = svc.Save(ctx, SaveLogSourcesInput{
		ServerID: serverID,
		Sources:  []protocol.LogSource{},
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Save empty sources: %v", err)
	}
	if saved.DesiredRevision != 3 || len(saved.DesiredSources) != 0 {
		t.Fatalf("saved server after clear = %+v, want revision 3 with empty sources", saved)
	}
	if ids := pub.calls(); len(ids) != 3 {
		t.Fatalf("PublishLogSources calls after clear = %v, want 3 calls", ids)
	}
	entries = auditEntriesFor(t, st, audit.AuditActionLogSourcesUpdate, serverID)
	if len(entries) != 3 || entries[0].Detail != "revision=3 sources=0" ||
		entries[0].Actor != logSourceTestActor || entries[0].RemoteIP != logSourceTestRemoteIP {
		t.Fatalf("log_sources.update audit entries after clear = %+v", entries)
	}
	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer after saves: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 3 || len(stored.LogSourcesDesired) != 0 {
		t.Fatalf("stored server log sources = %+v", stored)
	}
}

func TestLogSourceServiceErrors(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakeLogSourcePublisher{}
	svc := NewLogSourceService(st, pub, &recordingLogger{})
	supportedID := seedLogSourceServer(t, st, true)
	unsupportedID := seedLogSourceServer(t, st, false)

	// Missing server: not found, no publish, no audit.
	_, err := svc.Save(ctx, SaveLogSourcesInput{
		ServerID: "missing-server",
		Sources:  logSourceSourcesA(),
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	if !errors.Is(err, ErrNotFound) || !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("Save missing server error = %v, want ErrNotFound wrapping sql.ErrNoRows", err)
	}
	if err.Error() != "server not found" {
		t.Fatalf("missing server message = %q, want %q", err.Error(), "server not found")
	}
	if _, err := svc.Save(ctx, SaveLogSourcesInput{
		ServerID: "   ",
		Sources:  logSourceSourcesA(),
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Save blank server id error = %v, want ErrNotFound", err)
	}

	// Unsupported agent: unsupported sentinel, no write, publish, or audit.
	_, err = svc.Save(ctx, SaveLogSourcesInput{
		ServerID: unsupportedID,
		Sources:  logSourceSourcesA(),
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	if !errors.Is(err, ErrLogSourcesUnsupported) {
		t.Fatalf("Save unsupported server error = %v, want ErrLogSourcesUnsupported", err)
	}
	if err.Error() != "agent does not support log sources; upgrade the agent" {
		t.Fatalf("unsupported server message = %q", err.Error())
	}

	// Validation failures: nil sources, managed path outside whitelist, and
	// duplicate entries.
	validationCases := []struct {
		name         string
		sources      []protocol.LogSource
		wantInMsg    string
		wantProtocol bool
	}{
		{
			name:      "nil sources",
			sources:   nil,
			wantInMsg: "sources is required",
		},
		{
			name: "path outside managed prefix",
			sources: []protocol.LogSource{{
				Type: protocol.LogSourceTypeFile,
				Path: "/tmp/a.log",
			}},
			wantInMsg:    "log_sources sources[0]",
			wantProtocol: true,
		},
		{
			name: "duplicate sources",
			sources: []protocol.LogSource{
				{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log"},
				{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log"},
			},
			wantInMsg:    "duplicate log source",
			wantProtocol: true,
		},
	}
	for _, tc := range validationCases {
		_, err := svc.Save(ctx, SaveLogSourcesInput{
			ServerID: supportedID,
			Sources:  tc.sources,
			Actor:    logSourceTestActor,
			RemoteIP: logSourceTestRemoteIP,
		})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: error = %v, want ErrValidation", tc.name, err)
		}
		if tc.wantProtocol && !protocol.IsValidationError(err) {
			t.Fatalf("%s: error = %v, want protocol validation error in chain", tc.name, err)
		}
		if !strings.Contains(err.Error(), tc.wantInMsg) {
			t.Fatalf("%s: error = %q, want message containing %q", tc.name, err.Error(), tc.wantInMsg)
		}
	}

	if ids := pub.calls(); len(ids) != 0 {
		t.Fatalf("PublishLogSources calls after errors = %v, want none", ids)
	}
	for _, id := range []string{supportedID, unsupportedID, "missing-server"} {
		if entries := auditEntriesFor(t, st, audit.AuditActionLogSourcesUpdate, id); len(entries) != 0 {
			t.Fatalf("log_sources.update audit entries for %s after errors = %+v", id, entries)
		}
	}
	for _, id := range []string{supportedID, unsupportedID} {
		srv, err := st.GetServer(ctx, id)
		if err != nil {
			t.Fatalf("GetServer(%s): %v", id, err)
		}
		if srv.LogSourcesDesiredRevision != 0 || len(srv.LogSourcesDesired) != 0 {
			t.Fatalf("server %s desired log sources changed by errors: %+v", id, srv)
		}
	}
}

func TestLogSourceServicePublishFailureCommits(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakeLogSourcePublisher{err: errors.New("log source publish down")}
	logger := &recordingLogger{}
	svc := NewLogSourceService(st, pub, logger)
	serverID := seedLogSourceServer(t, st, true)

	sourcesA := logSourceSourcesA()
	saved, err := svc.Save(ctx, SaveLogSourcesInput{
		ServerID: serverID,
		Sources:  sourcesA,
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Save with publish failure returned error: %v", err)
	}
	if saved.DesiredRevision != 1 || !reflect.DeepEqual(saved.DesiredSources, sourcesA) {
		t.Fatalf("saved server with publish failure = %+v", saved)
	}
	if ids := pub.calls(); len(ids) != 1 || ids[0] != serverID {
		t.Fatalf("PublishLogSources calls = %v, want [%s]", ids, serverID)
	}
	if !strings.Contains(logger.text(), "log source publish down") {
		t.Fatalf("log source publish failure was not logged: %q", logger.text())
	}
	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer after publish failure: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(stored.LogSourcesDesired, sourcesA) {
		t.Fatalf("stored server after publish failure = %+v", stored)
	}
	entries := auditEntriesFor(t, st, audit.AuditActionLogSourcesUpdate, serverID)
	if len(entries) != 1 {
		t.Fatalf("log_sources.update audit entries = %d, want 1", len(entries))
	}
	if entries[0].Actor != logSourceTestActor || entries[0].RemoteIP != logSourceTestRemoteIP ||
		entries[0].Detail != "revision=1 sources=2" {
		t.Fatalf("log_sources.update audit entry = %+v", entries[0])
	}
}

func TestLogSourceServiceAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	pub := &fakeLogSourcePublisher{}
	svc := NewLogSourceService(st, pub, &recordingLogger{})
	serverID := seedLogSourceServer(t, st, true)

	restore := hideAuditLog(t, dbPath)
	_, err := svc.Save(ctx, SaveLogSourcesInput{
		ServerID: serverID,
		Sources:  logSourceSourcesA(),
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	})
	restore()
	if !errors.Is(err, ErrInternal) {
		t.Fatalf("Save with audit failure error = %v, want ErrInternal", err)
	}
	if ids := pub.calls(); len(ids) != 0 {
		t.Fatalf("PublishLogSources calls after failed audit = %v, want none", ids)
	}
	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer after failed audit: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 0 || len(stored.LogSourcesDesired) != 0 {
		t.Fatalf("server log sources after failed audit = %+v, want revision 0 empty", stored)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionLogSourcesUpdate, serverID); len(entries) != 0 {
		t.Fatalf("log_sources.update audit entries after failed audit = %+v", entries)
	}
}
