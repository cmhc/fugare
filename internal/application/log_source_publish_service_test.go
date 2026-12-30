package application

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const logSourcePublishTestNow int64 = 1700000000123

type logSourcePublishCall struct {
	serverID string
	env      protocol.Envelope
}

type fakeLogSourceTransport struct {
	mu      sync.Mutex
	synced  []string
	calls   []logSourcePublishCall
	sendErr error
}

func (f *fakeLogSourceTransport) SyncedServers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.synced...)
}

func (f *fakeLogSourceTransport) SendReliable(serverID string, env protocol.Envelope) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, logSourcePublishCall{serverID: serverID, env: env})
	return f.sendErr
}

func (f *fakeLogSourceTransport) setSynced(ids []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.synced = append([]string(nil), ids...)
}

func (f *fakeLogSourceTransport) setSendErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sendErr = err
}

func (f *fakeLogSourceTransport) snapshotCalls() []logSourcePublishCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]logSourcePublishCall(nil), f.calls...)
}

func seedLogSourcePublishConfig(t *testing.T, st *store.Store, supported bool, sources []protocol.LogSource) string {
	t.Helper()
	serverID := seedLogSourceServer(t, st, supported)
	if sources != nil {
		if _, err := st.SaveServerLogSources(context.Background(), serverID, sources); err != nil {
			t.Fatalf("SaveServerLogSources: %v", err)
		}
	}
	return serverID
}

func TestLogSourcePublishSkipMatrix(t *testing.T) {
	ctx := context.Background()
	sourcesA := logSourceSourcesA()

	cases := []struct {
		name         string
		setup        func(t *testing.T, st *store.Store) string
		synced       func(serverID string) []string
		wantErrCode  string
		wantSends    int
		wantLog      string
		verifyStored func(t *testing.T, st *store.Store, serverID string)
	}{
		{
			name: "offline agent skips delivery and keeps desired config",
			setup: func(t *testing.T, st *store.Store) string {
				return seedLogSourcePublishConfig(t, st, true, sourcesA)
			},
			synced:    func(string) []string { return nil },
			wantSends: 0,
			verifyStored: func(t *testing.T, st *store.Store, serverID string) {
				srv := mustGetLogSourceServer(t, st, serverID)
				if srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, sourcesA) {
					t.Fatalf("offline desired config = rev %d %+v, want rev 1 %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sourcesA)
				}
			},
		},
		{
			name: "unsynced connection skips delivery and keeps desired config",
			setup: func(t *testing.T, st *store.Store) string {
				return seedLogSourcePublishConfig(t, st, true, sourcesA)
			},
			synced:    func(string) []string { return []string{"other-server"} },
			wantSends: 0,
			verifyStored: func(t *testing.T, st *store.Store, serverID string) {
				srv := mustGetLogSourceServer(t, st, serverID)
				if srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, sourcesA) {
					t.Fatalf("unsynced desired config = rev %d %+v, want rev 1 %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sourcesA)
				}
			},
		},
		{
			name: "unsupported agent returns unsupported without discarding desired config",
			setup: func(t *testing.T, st *store.Store) string {
				serverID := seedLogSourcePublishConfig(t, st, true, sourcesA)
				state := protocol.ReportState{
					Online:              true,
					Version:             "1.0.0",
					Hostname:            "log-host",
					EnforcerMode:        protocol.EnforcerMemory,
					LogSourcesSupported: false,
				}
				if err := st.UpdateServerState(ctx, serverID, state); err != nil {
					t.Fatalf("UpdateServerState unsupported: %v", err)
				}
				return serverID
			},
			synced:      func(id string) []string { return []string{id} },
			wantErrCode: protocol.ErrCodeLogSourcesUnsupported,
			wantSends:   0,
			verifyStored: func(t *testing.T, st *store.Store, serverID string) {
				srv := mustGetLogSourceServer(t, st, serverID)
				if srv.LogSourcesSupported || srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, sourcesA) {
					t.Fatalf("unsupported desired config = support=%v rev=%d %+v, want false/1/%+v", srv.LogSourcesSupported, srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sourcesA)
				}
			},
		},
		{
			name: "zero or negative desired revision does nothing",
			setup: func(t *testing.T, st *store.Store) string {
				return seedLogSourcePublishConfig(t, st, true, nil)
			},
			synced:    func(id string) []string { return []string{id} },
			wantSends: 0,
			verifyStored: func(t *testing.T, st *store.Store, serverID string) {
				srv := mustGetLogSourceServer(t, st, serverID)
				if srv.LogSourcesDesiredRevision != 0 {
					t.Fatalf("zero revision desired = %d, want 0", srv.LogSourcesDesiredRevision)
				}
			},
		},
		{
			name: "invalid stored config skips delivery and is not discarded",
			setup: func(t *testing.T, st *store.Store) string {
				serverID := seedLogSourcePublishConfig(t, st, true, nil)
				invalid := []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/tmp/not-allowed.log"}}
				raw, err := json.Marshal(invalid)
				if err != nil {
					t.Fatalf("marshal invalid sources: %v", err)
				}
				if err := st.WithTx(ctx, func(tx *store.Tx) error {
					_, err := tx.ExecContext(ctx,
						`UPDATE servers SET log_sources_supported = 1, log_sources_desired = ?, log_sources_desired_revision = 1 WHERE id = ?`,
						string(raw), serverID)
					return err
				}); err != nil {
					t.Fatalf("seed invalid desired config: %v", err)
				}
				return serverID
			},
			synced:    func(id string) []string { return []string{id} },
			wantSends: 0,
			wantLog:   "invalid log sources",
			verifyStored: func(t *testing.T, st *store.Store, serverID string) {
				srv := mustGetLogSourceServer(t, st, serverID)
				invalid := []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/tmp/not-allowed.log"}}
				if srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, invalid) {
					t.Fatalf("invalid desired config = rev %d %+v, want rev 1 %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, invalid)
				}
			},
		},
		{
			name: "online synced supported agent receives desired config",
			setup: func(t *testing.T, st *store.Store) string {
				return seedLogSourcePublishConfig(t, st, true, sourcesA)
			},
			synced:    func(id string) []string { return []string{id} },
			wantSends: 1,
			verifyStored: func(t *testing.T, st *store.Store, serverID string) {
				srv := mustGetLogSourceServer(t, st, serverID)
				if srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, sourcesA) {
					t.Fatalf("online desired config = rev %d %+v, want rev 1 %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sourcesA)
				}
			},
		},
		{
			name:        "missing server returns not found",
			setup:       func(*testing.T, *store.Store) string { return "missing-server" },
			synced:      func(string) []string { return nil },
			wantErrCode: protocol.ErrCodeNotFound,
			wantSends:   0,
		},
		{
			name:        "blank server id returns validation error",
			setup:       func(*testing.T, *store.Store) string { return "   " },
			synced:      func(string) []string { return nil },
			wantErrCode: protocol.ErrCodeValidationError,
			wantSends:   0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, _ := newApplicationTestStore(t)
			serverID := tc.setup(t, st)
			transport := &fakeLogSourceTransport{synced: tc.synced(serverID)}
			logger := &recordingLogger{}
			svc := NewLogSourcePublishService(
				NewServerLifecycleService(st, logger),
				transport,
				NewSyncCoordinator(),
				func() int64 { return logSourcePublishTestNow },
				logger,
			)

			err := svc.PublishLogSources(ctx, serverID)
			if tc.wantErrCode == "" {
				if err != nil {
					t.Fatalf("PublishLogSources error = %v, want nil", err)
				}
			} else if apperr.Code(err) != tc.wantErrCode {
				t.Fatalf("PublishLogSources error = %v code=%q, want %q", err, apperr.Code(err), tc.wantErrCode)
			}

			calls := transport.snapshotCalls()
			if len(calls) != tc.wantSends {
				t.Fatalf("SendReliable calls = %d, want %d", len(calls), tc.wantSends)
			}
			if tc.wantSends > 0 {
				call := calls[0]
				if call.serverID != serverID || call.env.Type != protocol.TypeLogSources || call.env.ServerID != serverID {
					t.Fatalf("send call = server %q env %+v, want %s for %s", call.serverID, call.env, protocol.TypeLogSources, serverID)
				}
				if call.env.TS != logSourcePublishTestNow {
					t.Fatalf("envelope ts = %d, want %d", call.env.TS, logSourcePublishTestNow)
				}
				var cfg protocol.LogSourcesConfig
				if err := call.env.DecodePayload(&cfg); err != nil {
					t.Fatalf("decode log_sources payload: %v", err)
				}
				if cfg.Revision != 1 || !reflect.DeepEqual(cfg.Sources, sourcesA) {
					t.Fatalf("delivered config = rev %d %+v, want rev 1 %+v", cfg.Revision, cfg.Sources, sourcesA)
				}
			}
			if tc.wantLog != "" && !strings.Contains(logger.text(), tc.wantLog) {
				t.Fatalf("log text = %q, want substring %q", logger.text(), tc.wantLog)
			}
			if tc.verifyStored != nil {
				tc.verifyStored(t, st, serverID)
			}
		})
	}
}

func TestLogSourcePublishEnqueueFailure(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	logger := &recordingLogger{}
	sourcesA := logSourceSourcesA()
	sourcesB := logSourceSourcesB()
	serverID := seedLogSourcePublishConfig(t, st, true, sourcesA)

	enqueueErr := errors.New("enqueue log sources exploded")
	transport := &fakeLogSourceTransport{
		synced:  []string{serverID},
		sendErr: enqueueErr,
	}
	svc := NewLogSourcePublishService(
		NewServerLifecycleService(st, logger),
		transport,
		NewSyncCoordinator(),
		func() int64 { return logSourcePublishTestNow },
		logger,
	)

	err := svc.PublishLogSources(ctx, serverID)
	if err == nil {
		t.Fatal("PublishLogSources enqueue failure returned nil, want error for outbox retry")
	}
	if apperr.Code(err) != protocol.ErrCodeInternal || !errors.Is(err, enqueueErr) {
		t.Fatalf("enqueue failure error = %v code=%q, want INTERNAL wrapping %v", err, apperr.Code(err), enqueueErr)
	}
	if !strings.Contains(err.Error(), "enqueue log sources") || !strings.Contains(logger.text(), enqueueErr.Error()) {
		t.Fatalf("enqueue failure log/message = %q / %q", err.Error(), logger.text())
	}
	srv := mustGetLogSourceServer(t, st, serverID)
	if srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, sourcesA) {
		t.Fatalf("desired config after enqueue failure = rev %d %+v, want rev 1 %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sourcesA)
	}

	// Saving while enqueueing fails still commits the saved config; the outbox
	// keeps the task pending until a later dispatcher tick succeeds.
	logSources := NewLogSourceService(st, svc, logger)
	if _, err := logSources.Save(ctx, SaveLogSourcesInput{
		ServerID: serverID,
		Sources:  sourcesB,
		Actor:    logSourceTestActor,
		RemoteIP: logSourceTestRemoteIP,
	}); err != nil {
		t.Fatalf("Save with enqueue failure: %v", err)
	}
	entries, err := st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox after failed enqueue: %v", err)
	}
	if len(entries) != 1 || entries[0].Kind != store.OutboxKindLogSources || entries[0].ServerID != serverID || entries[0].ClaimedUntil != 0 {
		t.Fatalf("pending outbox after failed enqueue = %+v, want one unleased log_sources entry for %s", entries, serverID)
	}
	srv = mustGetLogSourceServer(t, st, serverID)
	if srv.LogSourcesDesiredRevision != 2 || !reflect.DeepEqual(srv.LogSourcesDesired, sourcesB) {
		t.Fatalf("desired config after failed publish = rev %d %+v, want rev 2 %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sourcesB)
	}

	dispatcher := outbox.NewDispatcher(st, nil, svc, logger)
	dispatcher.Drain(ctx)
	entries, err = st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox after failed retry: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("pending outbox after failed retry = %+v, want one entry", entries)
	}

	transport.setSendErr(nil)
	dispatcher.Drain(ctx)
	entries, err = st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox after successful retry: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("pending outbox after successful retry = %+v, want none", entries)
	}
	calls := transport.snapshotCalls()
	if len(calls) == 0 {
		t.Fatal("no SendReliable call recorded")
	}
	last := calls[len(calls)-1]
	var cfg protocol.LogSourcesConfig
	if err := last.env.DecodePayload(&cfg); err != nil {
		t.Fatalf("decode retried log_sources payload: %v", err)
	}
	if last.serverID != serverID || cfg.Revision != 2 || !reflect.DeepEqual(cfg.Sources, sourcesB) {
		t.Fatalf("retried log_sources = server %q rev %d %+v, want %s rev 2 %+v", last.serverID, cfg.Revision, cfg.Sources, serverID, sourcesB)
	}
}

func mustGetLogSourceServer(t *testing.T, st *store.Store, serverID string) store.Server {
	t.Helper()
	srv, err := st.GetServer(context.Background(), serverID)
	if err != nil {
		t.Fatalf("GetServer(%s): %v", serverID, err)
	}
	return srv
}
