package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/discovery"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

// blockingNginxDetector lets the first Detector call pass and blocks later
// calls once block is enabled, simulating a slow nginx log scan.
type blockingNginxDetector struct {
	block       atomic.Bool
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
	releaseOnce sync.Once
}

func newBlockingNginxDetector() *blockingNginxDetector {
	return &blockingNginxDetector{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (d *blockingNginxDetector) unblock() {
	d.releaseOnce.Do(func() { close(d.release) })
}

func (d *blockingNginxDetector) Detect(ctx context.Context, configured []discovery.ConfiguredSource) []protocol.NginxLogInfo {
	if !d.block.Load() {
		return []protocol.NginxLogInfo{}
	}
	d.enteredOnce.Do(func() { close(d.entered) })
	select {
	case <-d.release:
	case <-ctx.Done():
	}
	return []protocol.NginxLogInfo{}
}

func TestLogSourcesRuntimeAckDoesNotWaitForNginxDetection(t *testing.T) {
	c := newTestCenter(t)
	det := newBlockingNginxDetector()
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = nil
		cfg.NginxLogDetector = det
		cfg.NginxLogDetectInterval = time.Hour
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})
	det.block.Store(true)
	t.Cleanup(det.unblock)

	cfg := protocol.LogSourcesConfig{
		Revision: 1,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-slow-nginx.log", "raw")},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, cfg)
	ack := c.waitAck(t, env.ID, true, 500*time.Millisecond)
	if !ack.OK || ack.ErrorCode != "" {
		t.Fatalf("slow nginx apply ack = %+v, want ok", ack)
	}
	select {
	case <-det.entered:
	case <-time.After(waitTimeout):
		t.Fatal("nginx detector was not invoked asynchronously after apply")
	}
	// The ack must be delivered before the blocked detector is released.
	det.unblock()
	waitReportState(t, c, waitTimeout, "report_state after async nginx refresh", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 1 &&
			rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
}

func TestSourceManagerRuntimeSourceFailureReportedAndRecovered(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	factory := &fakeSourceFactory{}
	var statusChanges atomic.Int32
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: factory.Build,
		OnStatusChange:     func() { statusChanges.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	cfg := protocol.LogSourcesConfig{
		Revision: 3,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-runtime.log", "raw")},
	}
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	waitSourceManager(t, "managed source active", func() bool {
		return factory.activeFor("file|/var/log/fugare-runtime.log") == 1
	})

	src := factory.all()[0]
	src.reportError(errors.New("source: open \"/var/log/fugare-runtime.log\": permission denied"))
	waitSourceManager(t, "runtime failure reported", func() bool {
		snap := m.Snapshot()
		return snap.Managed && snap.Revision == 3 &&
			snap.Status == protocol.LogSourcesStatusFailed &&
			snap.ErrorCode == protocol.ErrCodeInternal &&
			strings.Contains(snap.Error, "permission denied")
	})
	snap := m.Snapshot()
	if len(snap.Sources) != 1 || snap.Sources[0].Path != "/var/log/fugare-runtime.log" {
		t.Fatalf("runtime failure sources = %+v, want configured source", snap.Sources)
	}
	assertValidSourceStatus(t, m.Status())
	if statusChanges.Load() == 0 {
		t.Fatal("OnStatusChange was not called for runtime source failure")
	}

	// A line from the recovered source clears the runtime failure state.
	src.emitLine("recovered line")
	waitSourceManager(t, "runtime failure cleared after line", func() bool {
		snap := m.Snapshot()
		return snap.Status == protocol.LogSourcesStatusApplied && snap.ErrorCode == "" && snap.Error == ""
	})
	assertValidSourceStatus(t, m.Status())
}

func TestSourceManagerFileTailMissingFileReportsFailure(t *testing.T) {
	st, _ := openSourceManagerStore(t)
	path := filepath.Join(t.TempDir(), "missing.log")
	// The managed descriptor must pass the whitelist; redirect only the
	// runtime path to a writable temp file so the test can create it later.
	build := func(desc protocol.LogSource, onError func(error)) (source.LogSource, error) {
		if err := desc.ValidateManaged(); err != nil {
			return nil, err
		}
		format, err := source.NormalizeFormat(desc.Format)
		if err != nil {
			return nil, err
		}
		return &source.FileTail{Path: path, FromBeginning: false, Format: format, OnError: onError}, nil
	}
	m, err := NewSourceManager(context.Background(), SourceManagerOptions{
		State:              st,
		BuildManagedSource: build,
	})
	if err != nil {
		t.Fatalf("NewSourceManager: %v", err)
	}
	defer m.Close()

	if err := m.Apply(protocol.LogSourcesConfig{
		Revision: 1,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-missing.log", "raw")},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	waitSourceManager(t, "file tail open failure reported", func() bool {
		snap := m.Snapshot()
		return snap.Managed && snap.Revision == 1 &&
			snap.Status == protocol.LogSourcesStatusFailed &&
			snap.ErrorCode == protocol.ErrCodeInternal &&
			strings.Contains(snap.Error, "open")
	})
	assertValidSourceStatus(t, m.Status())

	// Creating the file makes the tail read from the beginning and recover.
	if err := os.WriteFile(path, []byte("line one\n"), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	waitSourceManager(t, "file tail recovers after file appears", func() bool {
		snap := m.Snapshot()
		return snap.Status == protocol.LogSourcesStatusApplied && snap.ErrorCode == "" && snap.Error == ""
	})
	assertValidSourceStatus(t, m.Status())
}

func TestLogSourcesRuntimeReportsRuntimeSourceFailure(t *testing.T) {
	c := newTestCenter(t)
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = nil
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	waitReportState(t, c, waitTimeout, "initial report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})

	cfg := protocol.LogSourcesConfig{
		Revision: 2,
		Sources:  []protocol.LogSource{sourceFile("/var/log/fugare-fail.log", "raw")},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, cfg)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("apply ack = %+v", ack)
	}
	waitReportState(t, c, waitTimeout, "initial applied report", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Managed && rs.LogSources.Revision == 2 &&
			rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	waitSourceManager(t, "managed source active", func() bool {
		return factory.activeFor("file|/var/log/fugare-fail.log") == 1
	})

	src := factory.all()[0]
	src.reportError(errors.New("source: read failed: input/output error"))
	rs := waitReportState(t, c, waitTimeout, "runtime failure report_state", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Revision == 2 &&
			rs.LogSources.Status == protocol.LogSourcesStatusFailed
	})
	st := requireLogSourcesStatus(t, rs)
	if !st.Managed || st.ErrorCode != protocol.ErrCodeInternal || !strings.Contains(st.Error, "input/output error") {
		t.Fatalf("runtime failure status = %+v", st)
	}

	src.emitLine("line after recovery")
	rs = waitReportState(t, c, waitTimeout, "recovered report_state", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Revision == 2 &&
			rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	st = requireLogSourcesStatus(t, rs)
	if !st.Managed || st.ErrorCode != "" || st.Error != "" {
		t.Fatalf("recovered status = %+v", st)
	}
}
