package agent

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/discovery"
	"github.com/fugare/fugare/internal/pathmatch"
	"github.com/fugare/fugare/internal/protocol"
)

type fakeNginxDetector struct {
	mu         sync.Mutex
	logs       []protocol.NginxLogInfo
	configured []discovery.ConfiguredSource
	calls      int
}

func (f *fakeNginxDetector) Detect(ctx context.Context, configured []discovery.ConfiguredSource) []protocol.NginxLogInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.configured = append([]discovery.ConfiguredSource(nil), configured...)
	return append([]protocol.NginxLogInfo(nil), f.logs...)
}

func (f *fakeNginxDetector) setLogs(logs []protocol.NginxLogInfo) {
	f.mu.Lock()
	f.logs = append([]protocol.NginxLogInfo(nil), logs...)
	f.mu.Unlock()
}

func TestReportStateIncludesDiscoveredNginxLogs(t *testing.T) {
	c := newTestCenter(t)
	det := &fakeNginxDetector{}
	det.setLogs([]protocol.NginxLogInfo{{
		Path:          "/www/wwwlogs/example.com.log",
		Format:        "auto",
		Origin:        protocol.NginxLogOriginConfigured,
		Tailed:        true,
		Verified:      true,
		SizeBytes:     100,
		ModifiedAt:    testBaseMS,
		SampleMatches: 2,
	}})
	h := newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = []LocalLogSource{{
			Descriptor: protocol.LogSource{
				Type:   protocol.LogSourceTypeFile,
				Path:   "/www/wwwlogs/*.log",
				Format: "auto",
			},
		}}
		cfg.NginxLogDetector = det
		cfg.NginxLogDetectInterval = 20 * time.Millisecond
		cfg.ReportInterval = 20 * time.Millisecond
	})
	msg := c.waitFor(t, waitTimeout, "report_state with nginx logs", func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeReportState {
			return false
		}
		var rs protocol.ReportState
		if err := m.Env.DecodePayload(&rs); err != nil {
			return false
		}
		return len(rs.NginxLogs) == 1
	})
	var rs protocol.ReportState
	if err := msg.Env.DecodePayload(&rs); err != nil {
		t.Fatalf("decode report_state: %v", err)
	}
	if err := rs.Validate(); err != nil {
		t.Fatalf("report_state invalid: %v", err)
	}
	got := rs.NginxLogs[0]
	if got.Path != "/www/wwwlogs/example.com.log" || !got.Tailed || !got.Verified || got.Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("reported nginx log = %+v", got)
	}
	det.mu.Lock()
	configured := append([]discovery.ConfiguredSource(nil), det.configured...)
	det.mu.Unlock()
	if len(configured) != 1 || configured[0].Path != "/www/wwwlogs/*.log" || configured[0].Format != "auto" {
		t.Fatalf("detector configured inputs = %+v", configured)
	}
	if logs := h.rt.NginxLogs(); len(logs) != 1 || logs[0].Path != got.Path {
		t.Fatalf("Runtime.NginxLogs = %+v", logs)
	}
	firstHash := rs.NginxLogsHash
	if len(firstHash) != 64 {
		t.Fatalf("nginx_logs_hash = %q, want 64 hex chars", firstHash)
	}

	// A heartbeat with unchanged detection results carries only the hash.
	unchanged := c.waitFor(t, waitTimeout, "report_state with unchanged hash", func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeReportState {
			return false
		}
		var next protocol.ReportState
		if err := m.Env.DecodePayload(&next); err != nil {
			return false
		}
		return next.NginxLogs == nil && next.NginxLogsHash == firstHash
	})
	var unchangedState protocol.ReportState
	if err := unchanged.Env.DecodePayload(&unchangedState); err != nil {
		t.Fatalf("decode unchanged report_state: %v", err)
	}
	if err := unchangedState.Validate(); err != nil {
		t.Fatalf("unchanged report_state invalid: %v", err)
	}

	// Periodic rediscovery updates the next report_state with the new list.
	det.setLogs([]protocol.NginxLogInfo{{
		Path:   "/var/log/nginx/access.log",
		Format: "auto",
		Origin: protocol.NginxLogOriginCommon,
	}})
	updated := c.waitFor(t, waitTimeout, "report_state with refreshed nginx logs", func(m receivedMsg) bool {
		if m.Env.Type != protocol.TypeReportState {
			return false
		}
		var next protocol.ReportState
		if err := m.Env.DecodePayload(&next); err != nil {
			return false
		}
		return len(next.NginxLogs) == 1 && next.NginxLogs[0].Path == "/var/log/nginx/access.log"
	})
	var updatedState protocol.ReportState
	if err := updated.Env.DecodePayload(&updatedState); err != nil {
		t.Fatalf("decode updated report_state: %v", err)
	}
	if updatedState.NginxLogsHash == firstHash || len(updatedState.NginxLogsHash) != 64 {
		t.Fatalf("updated nginx_logs_hash = %q, want changed 64-hex hash", updatedState.NginxLogsHash)
	}
}

// configuredAwareNginxDetector derives tailed flags from the configured
// Exclude lists for two synthetic files matched by the nginx glob.
type configuredAwareNginxDetector struct {
	mu         sync.Mutex
	calls      int
	configured []discovery.ConfiguredSource
	files      []string
}

func (d *configuredAwareNginxDetector) Detect(ctx context.Context, configured []discovery.ConfiguredSource) []protocol.NginxLogInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls++
	d.configured = append([]discovery.ConfiguredSource(nil), configured...)
	configuredCopy := append([]discovery.ConfiguredSource(nil), configured...)
	logs := make([]protocol.NginxLogInfo, 0)
	for _, file := range d.files {
		tailed := false
		format := "auto"
		for _, src := range configuredCopy {
			if pathmatch.IsExcluded(file, src.Exclude) {
				continue
			}
			if src.Path == file || func() bool {
				matched, err := filepath.Match(src.Path, file)
				return err == nil && matched
			}() {
				tailed = true
				if src.Format != "" {
					format = src.Format
				}
			}
		}
		if len(configuredCopy) == 0 {
			continue
		}
		origin := protocol.NginxLogOriginCommon
		if tailed {
			origin = protocol.NginxLogOriginConfigured
		}
		logs = append(logs, protocol.NginxLogInfo{
			Path:     file,
			Format:   format,
			Origin:   origin,
			Tailed:   tailed,
			Verified: tailed,
		})
	}
	return logs
}

func (d *configuredAwareNginxDetector) snapshot() (int, []discovery.ConfiguredSource) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls, append([]discovery.ConfiguredSource(nil), d.configured...)
}

func TestNginxDetectLogSources(t *testing.T) {
	c := newTestCenter(t)
	det := &configuredAwareNginxDetector{
		files: []string{"/var/log/nginx/access.log", "/var/log/nginx/error.log"},
	}
	factory := &fakeSourceFactory{}
	newTestHarness(t, c, func(cfg *Config) {
		cfg.LocalSources = nil
		cfg.NginxLogDetector = det
		cfg.NginxLogDetectInterval = time.Hour
		cfg.BuildManagedSource = factory.Build
	})
	connID, _ := connectAndSnapshot(t, c, testSnapshot(1, nil, nil, nil))
	initial := waitReportState(t, c, waitTimeout, "initial nginx report_state", func(rs protocol.ReportState) bool {
		return rs.LogSourcesSupported && rs.LogSources != nil && !rs.LogSources.Managed
	})
	if len(initial.NginxLogs) != 0 {
		t.Fatalf("initial nginx logs = %+v, want empty", initial.NginxLogs)
	}
	baseHash := initial.NginxLogsHash
	baseCalls, _ := det.snapshot()

	// Excluding one file inside the glob marks only that path untailed.
	rev1 := protocol.LogSourcesConfig{
		Revision: 1,
		Sources: []protocol.LogSource{{
			Type:    protocol.LogSourceTypeFile,
			Path:    "/var/log/nginx/*.log",
			Format:  "auto",
			Exclude: []string{"/var/log/nginx/access.log"},
		}},
	}
	env := c.sendToConn(t, connID, protocol.TypeLogSources, rev1)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("rev1 ack = %+v", ack)
	}
	rs1 := waitReportState(t, c, waitTimeout, "rev1 nginx report_state", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Revision == 1 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	if len(rs1.NginxLogs) != 2 {
		t.Fatalf("rev1 nginx logs = %+v, want 2 entries", rs1.NginxLogs)
	}
	if rs1.NginxLogs[0].Path != "/var/log/nginx/access.log" || rs1.NginxLogs[0].Tailed {
		t.Fatalf("rev1 excluded file = %+v, want tailed=false", rs1.NginxLogs[0])
	}
	if rs1.NginxLogs[1].Path != "/var/log/nginx/error.log" || !rs1.NginxLogs[1].Tailed {
		t.Fatalf("rev1 included file = %+v, want tailed=true", rs1.NginxLogs[1])
	}
	if rs1.NginxLogsHash == baseHash || len(rs1.NginxLogsHash) != 64 {
		t.Fatalf("rev1 nginx_logs_hash = %q, want changed hash", rs1.NginxLogsHash)
	}
	calls, configured := det.snapshot()
	if calls <= baseCalls || len(configured) != 1 || configured[0].Path != "/var/log/nginx/*.log" || len(configured[0].Exclude) != 1 || configured[0].Exclude[0] != "/var/log/nginx/access.log" {
		t.Fatalf("rev1 detector inputs: calls=%d configured=%+v", calls, configured)
	}

	// Restoring the file recomputes tailed and triggers a full report.
	rev2 := protocol.LogSourcesConfig{
		Revision: 2,
		Sources: []protocol.LogSource{{
			Type:   protocol.LogSourceTypeFile,
			Path:   "/var/log/nginx/*.log",
			Format: "auto",
		}},
	}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, rev2)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("rev2 ack = %+v", ack)
	}
	rs2 := waitReportState(t, c, waitTimeout, "rev2 nginx report_state", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Revision == 2 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	if len(rs2.NginxLogs) != 2 || !rs2.NginxLogs[0].Tailed || !rs2.NginxLogs[1].Tailed {
		t.Fatalf("rev2 nginx logs = %+v, want both tailed", rs2.NginxLogs)
	}
	if rs2.NginxLogsHash == rs1.NginxLogsHash {
		t.Fatalf("rev2 nginx_logs_hash = %q, want changed from %q", rs2.NginxLogsHash, rs1.NginxLogsHash)
	}

	// Clearing all sources passes an empty configured list to the detector.
	rev3 := protocol.LogSourcesConfig{Revision: 3, Sources: []protocol.LogSource{}}
	env = c.sendToConn(t, connID, protocol.TypeLogSources, rev3)
	if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
		t.Fatalf("rev3 ack = %+v", ack)
	}
	rs3 := waitReportState(t, c, waitTimeout, "rev3 nginx report_state", func(rs protocol.ReportState) bool {
		return rs.LogSources != nil && rs.LogSources.Revision == 3 && rs.LogSources.Status == protocol.LogSourcesStatusApplied
	})
	if len(rs3.NginxLogs) != 0 {
		t.Fatalf("rev3 nginx logs = %+v, want empty", rs3.NginxLogs)
	}
	if rs3.NginxLogsHash == rs2.NginxLogsHash {
		t.Fatalf("rev3 nginx_logs_hash = %q, want changed from %q", rs3.NginxLogsHash, rs2.NginxLogsHash)
	}
	_, configured = det.snapshot()
	if len(configured) != 0 {
		t.Fatalf("rev3 configured = %+v, want empty", configured)
	}
}
