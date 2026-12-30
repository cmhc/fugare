package hub_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

func logSourcesA() []protocol.LogSource {
	return []protocol.LogSource{{
		Type:   protocol.LogSourceTypeFile,
		Path:   "/var/log/nginx/access.log",
		Format: "auto",
	}}
}

func logSourcesB() []protocol.LogSource {
	return []protocol.LogSource{
		{
			Type:   protocol.LogSourceTypeFile,
			Path:   "/var/log/nginx/access.log",
			Format: "auto",
		},
		{
			Type: protocol.LogSourceTypeJournald,
			Unit: "sshd.service",
		},
	}
}

func capableReportState(hostname string) protocol.ReportState {
	return protocol.ReportState{
		Online:               true,
		Version:              "0.1.0",
		Hostname:             hostname,
		EnforcerMode:         protocol.EnforcerMemory,
		ActiveBans:           []string{},
		PausedRules:          []string{},
		QueueDepth:           0,
		AgentUpdateSupported: true,
		LogSourcesSupported:  true,
		LogSources: &protocol.LogSourcesStatus{
			Managed:  false,
			Revision: 0,
			Status:   protocol.LogSourcesStatusApplied,
			Sources:  []protocol.LogSource{},
		},
	}
}

func (c *wsClient) startCapable(hostname string) protocol.CenterHello {
	c.t.Helper()
	c.send(protocol.TypeHello, protocol.NewID(), "", protocol.AgentHello{
		Hostname:     hostname,
		Version:      "0.1.0",
		OS:           "linux",
		Arch:         "amd64",
		EnforcerMode: protocol.EnforcerMemory,
	})
	helloEnv := c.readTyped(protocol.TypeHello)
	hello := decodePayload[protocol.CenterHello](c.t, helloEnv)
	if hello.ServerID != c.serverID {
		c.t.Fatalf("center hello server_id = %q, want %q", hello.ServerID, c.serverID)
	}
	c.send(protocol.TypeReportState, protocol.NewID(), "", capableReportState(hostname))
	return hello
}

func (e *testEnv) connectCapableSynced(token, serverID, hostname string) *wsClient {
	e.t.Helper()
	c := e.connect(token, serverID)
	c.startCapable(hostname)
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	snapEnv := c.readTyped(protocol.TypePolicySnapshot)
	c.ack(snapEnv, true, "")
	return c
}

func (e *testEnv) saveLogSources(serverID string, sources []protocol.LogSource) {
	e.t.Helper()
	if _, err := e.st.SaveServerLogSources(e.ctx, serverID, sources); err != nil {
		e.t.Fatalf("SaveServerLogSources(%s): %v", serverID, err)
	}
}

func TestLogSourcesOldAgentIgnored(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("log-sources-old")
	e.saveLogSources(sid, logSourcesA())

	if _, err := e.commands.Ban(e.ctx, application.ManualBanInput{
		IP: "203.0.113.150", Scope: protocol.ScopeLocal, ServerID: sid,
		Reason: "before old agent sync", Actor: "admin",
	}); err != nil {
		t.Fatalf("Ban before sync: %v", err)
	}

	c := e.connect(tok, sid)
	c.start("log-sources-old")
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	snapEnv := c.readTyped(protocol.TypePolicySnapshot)
	c.ack(snapEnv, true, "")
	banEnv := c.readTyped(protocol.TypeBan)
	c.ack(banEnv, true, "")
	c.expectNoMessage(t, 200*time.Millisecond)

	if !e.getServer(sid).Online {
		t.Fatal("old agent connection was marked offline unexpectedly")
	}

	// The connection is still healthy after sync and keeps receiving normal
	// reliable deliveries.
	live, err := e.commands.Ban(e.ctx, application.ManualBanInput{
		IP: "203.0.113.151", Scope: protocol.ScopeLocal, ServerID: sid,
		Reason: "after old agent sync", Actor: "admin",
	})
	if err != nil {
		t.Fatalf("Ban after sync: %v", err)
	}
	liveEnv := c.readTyped(protocol.TypeBan)
	if ban := decodePayload[protocol.Ban](t, liveEnv); ban.DecisionID != live.ID {
		t.Fatalf("live ban decision = %s, want %s", ban.DecisionID, live.ID)
	}
	c.ack(liveEnv, true, "")
	c.expectNoMessage(t, 150*time.Millisecond)
}

func TestLogSourcesSupportedSyncOrder(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("log-sources-new")
	e.saveLogSources(sid, logSourcesA())
	e.saveLogSources(sid, logSourcesB())

	if _, err := e.commands.Ban(e.ctx, application.ManualBanInput{
		IP: "203.0.113.152", Scope: protocol.ScopeLocal, ServerID: sid,
		Reason: "before capable sync", Actor: "admin",
	}); err != nil {
		t.Fatalf("Ban before sync: %v", err)
	}

	c := e.connect(tok, sid)
	c.startCapable("log-sources-new")
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})

	snapEnv := c.readTyped(protocol.TypePolicySnapshot)
	c.ack(snapEnv, true, "")
	banEnv := c.readTyped(protocol.TypeBan)
	c.ack(banEnv, true, "")
	logEnv := c.readTyped(protocol.TypeLogSources)
	cfg := decodePayload[protocol.LogSourcesConfig](t, logEnv)
	if cfg.Revision != 2 || !reflect.DeepEqual(cfg.Sources, logSourcesB()) {
		t.Fatalf("log_sources config = %+v, want revision 2 %+v", cfg, logSourcesB())
	}
	c.ack(logEnv, true, "")
	c.expectNoMessage(t, 200*time.Millisecond)
	if srv := e.getServer(sid); !srv.LogSourcesSupported || srv.LogSourcesDesiredRevision != 2 {
		t.Fatalf("stored server support=%v revision=%d, want true/2", srv.LogSourcesSupported, srv.LogSourcesDesiredRevision)
	}
}

func TestLogSourcesNoAckRetryAndReconnectLatest(t *testing.T) {
	cfg := fastConfig()
	cfg.AckTimeout = 60 * time.Millisecond
	cfg.RetryBackoff = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}
	e := newTestEnv(t, cfg)
	sid, tok := e.enrollAgent("log-sources-retry")
	c := e.connectCapableSynced(tok, sid, "log-sources-retry")

	e.saveLogSources(sid, logSourcesA())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources online: %v", err)
	}
	first := c.readTyped(protocol.TypeLogSources)
	if got := decodePayload[protocol.LogSourcesConfig](t, first); got.Revision != 1 || !reflect.DeepEqual(got.Sources, logSourcesA()) {
		t.Fatalf("first log_sources = %+v, want revision 1", got)
	}
	for i := 0; i < len(cfg.RetryBackoff); i++ {
		next := c.readTyped(protocol.TypeLogSources)
		if next.ID != first.ID {
			t.Fatalf("retry %d envelope id = %s, want %s", i+1, next.ID, first.ID)
		}
	}
	if _, err := c.read(2 * time.Second); err == nil || errors.Is(err, errReadTimeout) {
		t.Fatalf("after log_sources retries expected connection close, got %v", err)
	}
	waitFor(t, 2*time.Second, "agent offline after log_sources retry exhaustion", func() bool {
		return !e.getServer(sid).Online
	})

	// Saving and publishing while offline keeps the new revision for reconnect.
	e.saveLogSources(sid, logSourcesB())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources offline: %v", err)
	}
	c2 := e.connectCapableSynced(tok, sid, "log-sources-retry")
	logEnv := c2.readTyped(protocol.TypeLogSources)
	got := decodePayload[protocol.LogSourcesConfig](t, logEnv)
	if got.Revision != 2 || !reflect.DeepEqual(got.Sources, logSourcesB()) {
		t.Fatalf("reconnect log_sources = %+v, want revision 2 %+v", got, logSourcesB())
	}
	c2.ack(logEnv, true, "")
	c2.expectNoMessage(t, 150*time.Millisecond)
}

func TestLogSourcesOnlineSaveImmediate(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("log-sources-online")
	c := e.connectCapableSynced(tok, sid, "log-sources-online")

	e.saveLogSources(sid, logSourcesA())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources rev1: %v", err)
	}
	env1 := c.readTyped(protocol.TypeLogSources)
	got1 := decodePayload[protocol.LogSourcesConfig](t, env1)
	if got1.Revision != 1 || !reflect.DeepEqual(got1.Sources, logSourcesA()) {
		t.Fatalf("online log_sources rev1 = %+v", got1)
	}
	c.ack(env1, true, "")

	e.saveLogSources(sid, logSourcesB())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources rev2: %v", err)
	}
	env2 := c.readTyped(protocol.TypeLogSources)
	got2 := decodePayload[protocol.LogSourcesConfig](t, env2)
	if got2.Revision != 2 || !reflect.DeepEqual(got2.Sources, logSourcesB()) {
		t.Fatalf("online log_sources rev2 = %+v", got2)
	}
	c.ack(env2, true, "")

	// Clearing all sources still bumps revision and delivers an empty list.
	e.saveLogSources(sid, []protocol.LogSource{})
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources rev3: %v", err)
	}
	env3 := c.readTyped(protocol.TypeLogSources)
	got3 := decodePayload[protocol.LogSourcesConfig](t, env3)
	if got3.Revision != 3 || got3.Sources == nil || len(got3.Sources) != 0 {
		t.Fatalf("online log_sources rev3 = %+v, want revision 3 empty sources", got3)
	}
	c.ack(env3, true, "")
	c.expectNoMessage(t, 150*time.Millisecond)
}

func TestLogSourcesOfflineSaveAndUnsyncedReplay(t *testing.T) {
	e := newTestEnv(t, fastConfig())

	// Offline server that previously reported support: save + publish only
	// records the desired state.
	sid, tok := e.enrollAgent("log-sources-offline")
	first := e.connectCapableSynced(tok, sid, "log-sources-offline")
	first.close()
	waitFor(t, 2*time.Second, "log sources agent offline", func() bool {
		return !e.getServer(sid).Online
	})
	e.saveLogSources(sid, logSourcesA())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources offline: %v", err)
	}
	if srv := e.getServer(sid); srv.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(srv.LogSourcesDesired, logSourcesA()) {
		t.Fatalf("offline desired state = rev %d %+v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired)
	}
	c := e.connectCapableSynced(tok, sid, "log-sources-offline")
	logEnv := c.readTyped(protocol.TypeLogSources)
	got := decodePayload[protocol.LogSourcesConfig](t, logEnv)
	if got.Revision != 1 || !reflect.DeepEqual(got.Sources, logSourcesA()) {
		t.Fatalf("offline replay log_sources = %+v", got)
	}
	c.ack(logEnv, true, "")

	// Connected but not yet synced: publish must not enqueue; sync_done does.
	sid2, tok2 := e.enrollAgent("log-sources-unsynced")
	e.saveLogSources(sid2, logSourcesA())
	c2 := e.connect(tok2, sid2)
	c2.startCapable("log-sources-unsynced")
	waitFor(t, 2*time.Second, "unsynced agent reports log source support", func() bool {
		return e.getServer(sid2).LogSourcesSupported
	})
	if err := e.logSources.PublishLogSources(e.ctx, sid2); err != nil {
		t.Fatalf("PublishLogSources unsynced: %v", err)
	}
	c2.expectNoMessage(t, 150*time.Millisecond)
	c2.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	snapEnv := c2.readTyped(protocol.TypePolicySnapshot)
	c2.ack(snapEnv, true, "")
	logEnv2 := c2.readTyped(protocol.TypeLogSources)
	got2 := decodePayload[protocol.LogSourcesConfig](t, logEnv2)
	if got2.Revision != 1 || !reflect.DeepEqual(got2.Sources, logSourcesA()) {
		t.Fatalf("sync replay log_sources = %+v", got2)
	}
	c2.ack(logEnv2, true, "")
}

func TestLogSourcesCapabilityFalseSkipsDesired(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("log-sources-false")
	e.saveLogSources(sid, logSourcesA())

	c := e.connect(tok, sid)
	c.start("log-sources-false") // report_state explicitly lacks support
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	snapEnv := c.readTyped(protocol.TypePolicySnapshot)
	c.ack(snapEnv, true, "")
	c.expectNoMessage(t, 200*time.Millisecond)

	if err := e.logSources.PublishLogSources(e.ctx, sid); !errors.Is(err, application.ErrLogSourcesUnsupported) {
		t.Fatalf("PublishLogSources false capability error = %v, want ErrLogSourcesUnsupported", err)
	}
	c.expectNoMessage(t, 150*time.Millisecond)
	if e.getServer(sid).LogSourcesDesiredRevision != 1 {
		t.Fatalf("desired revision = %d, want preserved 1", e.getServer(sid).LogSourcesDesiredRevision)
	}
}

func TestLogSourcesPublishErrors(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, _ := e.enrollAgent("log-sources-publish")

	err := e.logSources.PublishLogSources(e.ctx, sid)
	if !errors.Is(err, application.ErrLogSourcesUnsupported) || apperr.Code(err) != protocol.ErrCodeLogSourcesUnsupported {
		t.Fatalf("PublishLogSources unsupported error = %v code=%q, want LOG_SOURCES_UNSUPPORTED", err, apperr.Code(err))
	}

	err = e.logSources.PublishLogSources(e.ctx, "missing-server")
	if apperr.Code(err) != protocol.ErrCodeNotFound {
		t.Fatalf("PublishLogSources missing error = %v code=%q, want NOT_FOUND", err, apperr.Code(err))
	}

	if err := e.logSources.PublishLogSources(e.ctx, " "); apperr.Code(err) != protocol.ErrCodeValidationError {
		t.Fatalf("PublishLogSources empty server error = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
	}

	// A supported online agent with no desired config receives nothing.
	sid2, tok2 := e.enrollAgent("log-sources-zero")
	c := e.connectCapableSynced(tok2, sid2, "log-sources-zero")
	if err := e.logSources.PublishLogSources(e.ctx, sid2); err != nil {
		t.Fatalf("PublishLogSources zero revision: %v", err)
	}
	c.expectNoMessage(t, 150*time.Millisecond)
}

func TestPolicySnapshotValidationErrorAckStillRetries(t *testing.T) {
	cfg := fastConfig()
	cfg.AckTimeout = 80 * time.Millisecond
	cfg.RetryBackoff = []time.Duration{5 * time.Millisecond}
	e := newTestEnv(t, cfg)
	sid, tok := e.enrollAgent("policy-validation-retry")
	c := e.connect(tok, sid)
	c.start("policy-validation-retry")
	c.send(protocol.TypeSyncDone, protocol.NewID(), "", protocol.SyncDone{QueueDepth: 0})
	first := c.readTyped(protocol.TypePolicySnapshot)
	c.ack(first, false, protocol.ErrCodeValidationError)
	retry := c.readTyped(protocol.TypePolicySnapshot)
	if retry.ID != first.ID {
		t.Fatalf("policy_snapshot retry envelope id = %s, want same id %s", retry.ID, first.ID)
	}
	// Acking the retry ok stops resending and keeps the connection usable.
	c.ack(retry, true, "")
	c.expectNoMessage(t, 150*time.Millisecond)
	if !e.getServer(sid).Online {
		t.Fatal("agent was disconnected despite successful retry ack")
	}
}

func TestLogSourcesValidationErrorAck(t *testing.T) {
	cfg := fastConfig()
	cfg.AckTimeout = 60 * time.Millisecond
	cfg.RetryBackoff = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}
	e := newTestEnv(t, cfg)
	sid, tok := e.enrollAgent("log-sources-valid")
	c := e.connectCapableSynced(tok, sid, "log-sources-valid")

	e.saveLogSources(sid, logSourcesA())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources rev1: %v", err)
	}
	env1 := c.readTyped(protocol.TypeLogSources)
	c.ack(env1, false, protocol.ErrCodeValidationError)

	// VALIDATION_ERROR is terminal: no retry and no connection close.
	c.expectNoMessage(t, 250*time.Millisecond)
	if !e.getServer(sid).Online {
		t.Fatal("agent was disconnected after VALIDATION_ERROR ack")
	}

	// Subsequent center messages still work.
	e.saveLogSources(sid, logSourcesB())
	if err := e.logSources.PublishLogSources(e.ctx, sid); err != nil {
		t.Fatalf("PublishLogSources rev2: %v", err)
	}
	env2 := c.readTyped(protocol.TypeLogSources)
	got2 := decodePayload[protocol.LogSourcesConfig](t, env2)
	if got2.Revision != 2 || !reflect.DeepEqual(got2.Sources, logSourcesB()) {
		t.Fatalf("subsequent log_sources rev2 = %+v", got2)
	}
	c.ack(env2, true, "")

	// Subsequent agent messages are still ingested on the same connection.
	state := capableReportState("log-sources-valid")
	state.QueueDepth = 7
	c.send(protocol.TypeReportState, protocol.NewID(), "", state)
	waitFor(t, 2*time.Second, "report_state queue depth after validation ack", func() bool {
		return e.getServer(sid).QueueDepth == 7
	})
	c.expectNoMessage(t, 150*time.Millisecond)
}
