package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/fugare/fugare/internal/discovery"
	"github.com/fugare/fugare/internal/protocol"
)

// NginxLogs returns a copy of the latest discovered nginx log report.
func (r *Runtime) NginxLogs() []protocol.NginxLogInfo {
	r.nginxLogsMu.RLock()
	defer r.nginxLogsMu.RUnlock()
	if r.nginxLogs == nil {
		return []protocol.NginxLogInfo{}
	}
	return append([]protocol.NginxLogInfo(nil), r.nginxLogs...)
}

// nginxLogsForReport returns the current list and its deterministic SHA-256
// hash for report_state change detection.
func (r *Runtime) nginxLogsForReport() ([]protocol.NginxLogInfo, string) {
	logs := r.NginxLogs()
	if logs == nil {
		logs = []protocol.NginxLogInfo{}
	}
	data, err := json.Marshal(logs)
	if err != nil {
		data = []byte("[]")
	}
	sum := sha256.Sum256(data)
	return logs, hex.EncodeToString(sum[:])
}

func (r *Runtime) nginxConfiguredSources() []discovery.ConfiguredSource {
	if m := r.sourceManager(); m != nil {
		return m.NginxConfiguredSources()
	}
	_, configured := dryrunAndNginxFromDescriptors(r.localDescriptors())
	return configured
}

// refreshNginxLogs reruns discovery against the configured sources currently in
// effect: the SourceManager snapshot when running, otherwise the local source
// descriptors.
func (r *Runtime) refreshNginxLogs(ctx context.Context) {
	if r.cfg.NginxLogDetector == nil {
		return
	}
	r.detectMu.Lock()
	defer r.detectMu.Unlock()
	configured := r.nginxConfiguredSources()
	logs := r.cfg.NginxLogDetector.Detect(ctx, configured)
	if logs == nil {
		logs = []protocol.NginxLogInfo{}
	}
	r.nginxLogsMu.Lock()
	r.nginxLogs = logs
	r.nginxLogsMu.Unlock()
}

func (r *Runtime) nginxLogLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.NginxLogDetectInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			detectCtx, cancel := context.WithTimeout(ctx, nginxLogDetectTimeout)
			r.refreshNginxLogs(detectCtx)
			cancel()
		}
	}
}
