package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

func waitReportState(t *testing.T, c *testCenter, timeout time.Duration, desc string, pred func(protocol.ReportState) bool) protocol.ReportState {
	t.Helper()
	msg := c.waitFor(t, timeout, desc, func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeReportState {
			return false
		}
		var rs protocol.ReportState
		if err := m.Env.DecodePayload(&rs); err != nil {
			return false
		}
		return pred(rs)
	})
	return decodeReportState(t, msg.Env)
}

func requireLogSourcesStatus(t *testing.T, rs protocol.ReportState) protocol.LogSourcesStatus {
	t.Helper()
	if !rs.LogSourcesSupported {
		t.Fatal("report_state log_sources_supported = false, want true")
	}
	if rs.LogSources == nil {
		t.Fatal("report_state log_sources = nil")
	}
	if err := rs.LogSources.Validate(); err != nil {
		t.Fatalf("report_state log_sources invalid: %v", err)
	}
	return *rs.LogSources
}

func TestLogSourcesRuntimeInitialReportAndLegacyFields(t *testing.T) {
	c := newTestCenter(t)
	local := newFakeLogSource("local", 1)
	localDesc := sourceFile("/www/wwwlogs/local/*.log", "auto", "/www/wwwlogs/local/skip.log")
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{Descriptor: localDesc, Source: local}}
		cfg.BuildManagedSource = factory.Build
	})
	connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))

	rs := waitReportState(t, c, waitTimeout, "initial report_state with local log sources", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil
	})
	status := requireLogSourcesStatus(t, rs)
	if status.Managed || status.Revision != 0 || status.Status != protocol.LogSourcesStatusApplied || status.ErrorCode != "" || status.Error != "" {
		t.Fatalf("initial log_sources status = %+v", status)
	}
	if !reflect.DeepEqual(status.Sources, []protocol.LogSource{localDesc}) {
		t.Fatalf("initial reported sources = %+v, want %+v", status.Sources, []protocol.LogSource{localDesc})
	}
	waitSourceManager(t, "local source active", func() bool { return local.active.Load() == 1 })
	if factory.createdCount() != 0 {
		t.Fatalf("managed builder called %d times before any log_sources", factory.createdCount())
	}

	// Existing report_state fields remain populated alongside log_sources.
	if !rs.Online || rs.Version != "test-1.0" || rs.Hostname != "host-1" || rs.EnforcerMode != protocol.EnforcerMemory || rs.QueueDepth != 0 {
		t.Fatalf("legacy report_state fields = %+v", rs)
	}
	if len(rs.NginxLogsHash) != 64 {
		t.Fatalf("nginx_logs_hash = %q, want 64 hex chars", rs.NginxLogsHash)
	}
}

func TestLogSourcesRuntimeApplyAndDiff(t *testing.T) {
	c := newTestCenter(t)
	local := newFakeLogSource("local", 1)
	localDesc := sourceFile("/www/wwwlogs/local.log", "raw")
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{Descriptor: localDesc, Source: local}}
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial local report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})
	waitSourceManager(t, "local source active", func() bool { return local.active.Load() == 1 })

	rev1 := protocol.LogSourcesConfig{
		Revision: 1,
		Sources: []protocol.LogSource{
			sourceFile("/var/log/fugare-a.log", "raw"),
			sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/error.log"),
			sourceJournald("fugare.service"),
		},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, rev1)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK || ack.ErrorCode != "" {
		t.Fatalf("rev1 ack = %+v", ack)
	}
	rs1 := waitReportState(t, c, waitTimeout, "report_state applied revision 1", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 1
	})
	st1 := requireLogSourcesStatus(t, rs1)
	if st1.Status != protocol.LogSourcesStatusApplied || st1.ErrorCode != "" || st1.Error != "" {
		t.Fatalf("rev1 status = %+v", st1)
	}
	if !reflect.DeepEqual(st1.Sources, rev1.Sources) {
		t.Fatalf("rev1 reported sources = %+v, want %+v", st1.Sources, rev1.Sources)
	}
	waitSourceManager(t, "managed rev1 sources", func() bool {
		return factory.activeFor("file|/var/log/fugare-a.log") == 1 &&
			factory.activeFor("file|/var/log/nginx/*.log") == 1 &&
			factory.activeFor("journald|fugare.service") == 1
	})
	waitSourceManager(t, "local source stopped", func() bool { return local.active.Load() == 0 })

	// Revision 2 keeps fugare-a.log unchanged, changes the glob exclude list,
	// drops journald and adds one new file source.
	rev2 := protocol.LogSourcesConfig{
		Revision: 2,
		Sources: []protocol.LogSource{
			sourceFile("/var/log/fugare-a.log", "raw"),
			sourceFile("/var/log/nginx/*.log", "auto", "/var/log/nginx/access.log.gz"),
			sourceFile("/var/lib/docker/containers/abc/abc-json.log", "docker-json"),
		},
	}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, rev2)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK || ack.ErrorCode != "" {
		t.Fatalf("rev2 ack = %+v", ack)
	}
	rs2 := waitReportState(t, c, waitTimeout, "report_state applied revision 2", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 2 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	st2 := requireLogSourcesStatus(t, rs2)
	if !reflect.DeepEqual(st2.Sources, rev2.Sources) {
		t.Fatalf("rev2 reported sources = %+v, want %+v", st2.Sources, rev2.Sources)
	}
	waitSourceManager(t, "managed rev2 sources", func() bool {
		return factory.activeFor("file|/var/log/fugare-a.log") == 1 &&
			factory.activeFor("file|/var/log/nginx/*.log") == 1 &&
			factory.activeFor("file|/var/lib/docker/containers/abc/abc-json.log") == 1 &&
			factory.activeFor("journald|fugare.service") == 0
	})
	if got := factory.startsFor("file|/var/log/fugare-a.log"); got != 1 {
		t.Fatalf("unchanged source starts = %d, want 1", got)
	}
	if got := factory.startsFor("file|/var/log/nginx/*.log"); got != 2 {
		t.Fatalf("changed glob source starts = %d, want 2", got)
	}
	if got := factory.startsFor("journald|fugare.service"); got != 1 {
		t.Fatalf("removed journald starts = %d, want 1", got)
	}
	if got := factory.startsFor("file|/var/lib/docker/containers/abc/abc-json.log"); got != 1 {
		t.Fatalf("added source starts = %d, want 1", got)
	}
}

func TestLogSourcesRuntimeRejectsUndecodablePayload(t *testing.T) {
	c := newTestCenter(t)
	local := newFakeLogSource("local", 1)
	localDesc := sourceFile("/www/wwwlogs/local.log", "raw")
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{Descriptor: localDesc, Source: local}}
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial local report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})
	waitSourceManager(t, "local source active", func() bool { return local.active.Load() == 1 })

	bad := c.sendToConn(t, connID, protocol.TypeLogSources, json.RawMessage(`{"revision":"not-a-number","sources":[]}`))
	ack := c.waitAck(t, bad.ID, false, waitTimeout)
	if ack.OK || ack.ErrorCode != protocol.ErrCodeValidationError {
		t.Fatalf("undecodable log_sources ack = %+v, want ok=false VALIDATION_ERROR", ack)
	}
	if local.active.Load() != 1 || factory.createdCount() != 0 {
		t.Fatalf("bad payload changed sources: local active=%d managed created=%d", local.active.Load(), factory.createdCount())
	}
}

func TestLogSourcesRuntimeValidationFailureReportsAttemptedRevision(t *testing.T) {
	c := newTestCenter(t)
	local := newFakeLogSource("local", 1)
	localDesc := sourceFile("/www/wwwlogs/local.log", "raw")
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{Descriptor: localDesc, Source: local}}
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial local report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})

	// First failure: local sources are still effective (managed=false).
	bad1 := protocol.LogSourcesConfig{
		Revision: 5,
		Sources:  []protocol.LogSource{sourceFile("/tmp/outside.log", "raw")},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, bad1)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK || ack.ErrorCode != "" {
		t.Fatalf("first validation failure ack = %+v, want ok=true", ack)
	}
	rs := waitReportState(t, c, waitTimeout, "first validation failure report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Status == protocol.LogSourcesStatusFailed && rs.LogSources.Revision == 5
	})
	st := requireLogSourcesStatus(t, rs)
	if st.Managed || st.Revision != 5 || st.Status != protocol.LogSourcesStatusFailed || st.ErrorCode != protocol.ErrCodeValidationError || strings.TrimSpace(st.Error) == "" {
		t.Fatalf("first failure status = %+v", st)
	}
	if !reflect.DeepEqual(st.Sources, []protocol.LogSource{localDesc}) {
		t.Fatalf("first failure sources = %+v, want local %+v", st.Sources, localDesc)
	}

	// Apply a valid managed revision.
	good := protocol.LogSourcesConfig{
		Revision: 6,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-ok.log", "raw")},
	}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, good)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("valid apply ack = %+v", ack)
	}
	waitReportState(t, c, waitTimeout, "applied revision 6", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 6 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	waitSourceManager(t, "managed revision 6 active", func() bool {
		return factory.activeFor("file|/var/log/fugare-ok.log") == 1 && local.active.Load() == 0
	})

	// Second failure: the previously applied managed sources stay effective
	// (managed=true) while the attempted revision is reported as failed.
	bad2 := protocol.LogSourcesConfig{
		Revision: 7,
		Sources:  []protocol.LogSource{sourceFile("/var/log/../etc/passwd", "raw")},
	}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, bad2)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK || ack.ErrorCode != "" {
		t.Fatalf("second validation failure ack = %+v, want ok=true", ack)
	}
	rs = waitReportState(t, c, waitTimeout, "second validation failure report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Status == protocol.LogSourcesStatusFailed && rs.LogSources.Revision == 7
	})
	st = requireLogSourcesStatus(t, rs)
	if !st.Managed || st.Revision != 7 || st.Status != protocol.LogSourcesStatusFailed || st.ErrorCode != protocol.ErrCodeValidationError || strings.TrimSpace(st.Error) == "" {
		t.Fatalf("second failure status = %+v", st)
	}
	if !reflect.DeepEqual(st.Sources, good.Sources) {
		t.Fatalf("second failure sources = %+v, want still-effective %+v", st.Sources, good.Sources)
	}
	if factory.activeFor("file|/var/log/fugare-ok.log") != 1 {
		t.Fatal("failed validation stopped previously effective managed source")
	}
}

func TestLogSourcesRuntimeApplyFailureKeepsOldSources(t *testing.T) {
	c := newTestCenter(t)
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = nil
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial empty local report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})

	good := protocol.LogSourcesConfig{
		Revision: 1,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-good.log", "raw")},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, good)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("rev1 ack = %+v", ack)
	}
	waitReportState(t, c, waitTimeout, "applied revision 1", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 1 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	waitSourceManager(t, "revision 1 active", func() bool {
		return factory.activeFor("file|/var/log/fugare-good.log") == 1
	})

	factory.setFail("file|/var/log/fugare-boom.log", errors.New("build failed boom"))
	bad := protocol.LogSourcesConfig{
		Revision: 2,
		Sources: []protocol.LogSource{
			sourceFile("/var/log/fugare-good.log", "raw"),
			sourceFile("/var/log/fugare-boom.log", "raw"),
		},
	}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, bad)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK || ack.ErrorCode != "" {
		t.Fatalf("apply failure ack = %+v, want ok=true", ack)
	}
	rs := waitReportState(t, c, waitTimeout, "failed revision 2 report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Status == protocol.LogSourcesStatusFailed && rs.LogSources.Revision == 2
	})
	st := requireLogSourcesStatus(t, rs)
	if !st.Managed || st.Revision != 2 || st.ErrorCode == "" || !strings.Contains(st.Error, "boom") {
		t.Fatalf("apply failure status = %+v", st)
	}
	if !reflect.DeepEqual(st.Sources, good.Sources) {
		t.Fatalf("apply failure reported sources = %+v, want old %+v", st.Sources, good.Sources)
	}
	if factory.activeFor("file|/var/log/fugare-good.log") != 1 || factory.activeFor("file|/var/log/fugare-boom.log") != 0 {
		t.Fatalf("sources after failed apply: good=%d boom=%d", factory.activeFor("file|/var/log/fugare-good.log"), factory.activeFor("file|/var/log/fugare-boom.log"))
	}
}

type restartRuntime struct {
	rt     *Runtime
	store  *state.Store
	enf    *enforcer.Memory
	cancel context.CancelFunc
	done   chan error
}

func startRestartRuntime(t *testing.T, center *testCenter, dbPath, idPrefix string, local source.LogSource, localDesc protocol.LogSource, factory *fakeSourceFactory) *restartRuntime {
	t.Helper()
	st, err := state.Open(dbPath)
	if err != nil {
		t.Fatalf("open state %s: %v", idPrefix, err)
	}
	clock := newTestClock(testBaseMS)
	enf := enforcer.NewMemory(enforcer.WithClock(clock.Now))
	rt, err := New(context.Background(), Config{
		ServerID:           testServerID,
		CenterURL:          center.srv.URL,
		Token:              testAgentTok,
		Hostname:           "host-1",
		Version:            "test-1.0",
		OS:                 "linux",
		Arch:               "amd64",
		State:              st,
		Enforcer:           enf,
		NetInfo:            engine.StaticNetInfo{},
		Clock:              clock,
		NewID:              newSeqIDs(idPrefix).next,
		LocalSources:       []LocalLogSource{{Descriptor: localDesc, Source: local}},
		BuildManagedSource: factory.Build,
		SweepInterval:      5 * time.Millisecond,
		ReportInterval:     time.Hour,
		HeartbeatInterval:  time.Hour,
		ReconnectMin:       10 * time.Millisecond,
		ReconnectMax:       80 * time.Millisecond,
		EventRetryMin:      10 * time.Millisecond,
		EventRetryMax:      80 * time.Millisecond,
		AckTimeout:         2 * time.Second,
		Logger:             log.New(io.Discard, "", 0),
	})
	if err != nil {
		_ = st.Close()
		_ = enf.Close()
		t.Fatalf("New %s: %v", idPrefix, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	rr := &restartRuntime{rt: rt, store: st, enf: enf, cancel: cancel, done: done}
	t.Cleanup(func() {
		if rr.done == nil {
			return
		}
		cancel()
		select {
		case <-rr.done:
		case <-time.After(3 * time.Second):
		}
		_ = st.Close()
		_ = enf.Close()
	})
	return rr
}

func stopRestartRuntime(t *testing.T, rr *restartRuntime) {
	t.Helper()
	rr.cancel()
	select {
	case err := <-rr.done:
		if err != nil {
			t.Fatalf("runtime Run returned: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runtime did not stop")
	}
	rr.done = nil
	if err := rr.enf.Close(); err != nil {
		t.Fatalf("close enforcer: %v", err)
	}
	if err := rr.store.Close(); err != nil {
		t.Fatalf("close state: %v", err)
	}
}

func TestLogSourcesRuntimeRestartUsesPersistedManagedConfig(t *testing.T) {
	c := newTestCenter(t)
	dbPath := t.TempDir() + "/agent.db"

	// First run applies and persists a managed config.
	factory1 := &fakeSourceFactory{}
	local1 := newFakeLogSource("local1", 1)
	rr1 := startRestartRuntime(t, c, dbPath, "first", local1, sourceFile("/www/wwwlogs/local1.log", "raw"), factory1)
	conn1, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "first initial local report", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})
	managed := protocol.LogSourcesConfig{
		Revision: 4,
		Sources: []protocol.LogSource{
			sourceFile("/var/log/fugare-persist.log", "raw"),
			sourceJournald("fugare-persist.service"),
		},
	}
	env := c.sendToConn(t, conn1, protocol.TypeLogSources, managed)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("persist apply ack = %+v", ack)
	}
	waitReportState(t, c, waitTimeout, "first applied persistence report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 4 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	waitSourceManager(t, "first runtime persisted sources active", func() bool {
		return factory1.activeFor("file|/var/log/fugare-persist.log") == 1 &&
			factory1.activeFor("journald|fugare-persist.service") == 1
	})
	stopRestartRuntime(t, rr1)
	waitSourceManager(t, "first runtime sources stopped", func() bool {
		return factory1.activeFor("file|/var/log/fugare-persist.log") == 0 &&
			factory1.activeFor("journald|fugare-persist.service") == 0
	})

	// Second run reuses the persisted managed config before reporting, not the
	// local agent.json descriptor.
	factory2 := &fakeSourceFactory{}
	local2 := newFakeLogSource("local2", 2)
	local2Desc := sourceFile("/www/wwwlogs/local2.log", "raw")
	rr2 := startRestartRuntime(t, c, dbPath, "second", local2, local2Desc, factory2)
	connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitSourceManager(t, "second runtime persisted sources active", func() bool {
		return factory2.activeFor("file|/var/log/fugare-persist.log") == 1 &&
			factory2.activeFor("journald|fugare-persist.service") == 1
	})
	if local2.active.Load() != 0 {
		t.Fatalf("local agent.json source active = %d after restart, want 0", local2.active.Load())
	}
	rs := waitReportState(t, c, waitTimeout, "second runtime managed report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 4 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	st := requireLogSourcesStatus(t, rs)
	if !reflect.DeepEqual(st.Sources, managed.Sources) {
		t.Fatalf("restart reported sources = %+v, want %+v", st.Sources, managed.Sources)
	}
	stopRestartRuntime(t, rr2)
}

func runDryrunRequest(t *testing.T, c *testCenter, connID int, requestID string) protocol.DryrunResult {
	t.Helper()
	draft := sshRule(protocol.ScopeLocal)
	draft.ID = "draft-" + requestID
	draft.Name = "Draft SSH rule"
	draft.Enabled = false
	req := protocol.DryrunRequest{
		RequestID: requestID,
		DraftID:   "draft-" + requestID,
		Rule:      draft,
		MaxLines:  10,
	}
	env := c.sendToConn(t, connID, protocol.TypeDryrun, req)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("dryrun ack = %+v", ack)
	}
	msg := c.waitFor(t, waitTimeout, "dryrun_result "+requestID, func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeDryrunResult {
			return false
		}
		var result protocol.DryrunResult
		if err := m.Env.DecodePayload(&result); err != nil {
			return false
		}
		return result.RequestID == requestID
	})
	var result protocol.DryrunResult
	if err := msg.Env.DecodePayload(&result); err != nil {
		t.Fatalf("decode dryrun_result: %v", err)
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("invalid dryrun_result: %v", err)
	}
	return result
}

func TestDryrunCurrentSources(t *testing.T) {
	dir := t.TempDir()
	writeLog := func(name string, ips ...string) string {
		t.Helper()
		path := dir + "/" + name
		var b strings.Builder
		for _, ip := range ips {
			b.WriteString(sshFailedLine(ip))
			b.WriteString("\n")
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}
	_ = writeLog("a.log", "203.0.113.11")
	_ = writeLog("b.log", "203.0.113.12")
	excluded := writeLog("skip.log", "203.0.113.13")

	c := newTestCenter(t)
	factory := &fakeSourceFactory{}
	localDesc := sourceFile(dir+"/*.log", "raw", excluded)
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{Descriptor: localDesc}}
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial local dryrun report", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})

	result := runDryrunRequest(t, c, connID, "req-local")
	if result.ScannedLines != 2 || result.MatchCount != 2 {
		t.Fatalf("local dryrun scanned=%d matches=%d, want 2/2; samples=%v", result.ScannedLines, result.MatchCount, result.SampleIPs)
	}
	if got := strings.Join(result.SampleIPs, ","); got != "203.0.113.11,203.0.113.12" {
		t.Fatalf("local dryrun sample ips = %q, want 203.0.113.11,203.0.113.12", got)
	}

	// Applying a managed config switches dryrun to the current effective
	// sources only; the startup temp files are no longer read.
	managed := protocol.LogSourcesConfig{
		Revision: 1,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-dryrun-missing.log", "raw")},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, managed)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("managed apply ack = %+v", ack)
	}
	waitReportState(t, c, waitTimeout, "managed apply report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 1
	})
	result = runDryrunRequest(t, c, connID, "req-managed")
	if result.ScannedLines != 0 || result.MatchCount != 0 {
		t.Fatalf("managed dryrun scanned=%d matches=%d, want 0/0", result.ScannedLines, result.MatchCount)
	}

	// Clearing all sources returns zero lines instead of falling back to the
	// startup configuration.
	cleared := protocol.LogSourcesConfig{Revision: 2, Sources: []protocol.LogSource{}}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, cleared)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("clear apply ack = %+v", ack)
	}
	waitReportState(t, c, waitTimeout, "cleared apply report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 2
	})
	result = runDryrunRequest(t, c, connID, "req-cleared")
	if result.ScannedLines != 0 || result.MatchCount != 0 {
		t.Fatalf("cleared dryrun scanned=%d matches=%d, want 0/0", result.ScannedLines, result.MatchCount)
	}

	// With only a descriptor-only local source at startup (no tailed runtime
	// source), clearing all sources still disables dryrun fallback.
	c2 := newTestCenter(t)
	factory2 := &fakeSourceFactory{}
	newTestHarness(t, c2, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{Descriptor: sourceFile(dir+"/a.log", "raw")}}
		cfg.BuildManagedSource = factory2.Build
	})
	conn2, _ := connectAndSnapshot(t, c2, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c2, waitTimeout, "initial paths fallback report", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})
	result = runDryrunRequest(t, c2, conn2, "req-paths-local")
	if result.ScannedLines != 1 || result.MatchCount != 1 {
		t.Fatalf("paths fallback dryrun scanned=%d matches=%d, want 1/1", result.ScannedLines, result.MatchCount)
	}
	env = c2.sendToConn(t, conn2, protocol.TypeLogSources, protocol.LogSourcesConfig{Revision: 3, Sources: []protocol.LogSource{}})
	if ack := c2.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("paths clear apply ack = %+v", ack)
	}
	waitReportState(t, c2, waitTimeout, "paths cleared report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 3
	})
	result = runDryrunRequest(t, c2, conn2, "req-paths-cleared")
	if result.ScannedLines != 0 || result.MatchCount != 0 {
		t.Fatalf("paths cleared dryrun scanned=%d matches=%d, want 0/0", result.ScannedLines, result.MatchCount)
	}
}
