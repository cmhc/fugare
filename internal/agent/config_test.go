package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

func writeAgentConfigFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestConfigSources(t *testing.T) {
	cfgs := []SourceConfig{
		{Type: "file", Path: "/var/log/nginx/access.log", Format: "raw", FromBeginning: true},
		{Type: "file", Path: "/var/lib/docker/containers/*/*-json.log", Format: "docker-json"},
		{Type: "file", Path: "/www/wwwlogs/*.log", Format: "auto", Exclude: []string{"/www/wwwlogs/error.log"}},
		{Type: "journald", Unit: "nginx.service"},
	}
	local, err := BuildLocalSources(cfgs)
	if err != nil {
		t.Fatalf("BuildLocalSources: %v", err)
	}
	if len(local) != len(cfgs) {
		t.Fatalf("lens local=%d, want %d", len(local), len(cfgs))
	}
	if _, ok := local[0].Source.(*source.FileTail); !ok {
		t.Fatalf("literal file source type = %T", local[0].Source)
	}
	if ft, ok := local[0].Source.(*source.FileTail); !ok || !ft.FromBeginning {
		t.Fatalf("literal file source = %+v, want FromBeginning=true", local[0].Source)
	}
	glob, ok := local[1].Source.(*source.GlobTail)
	if !ok {
		t.Fatalf("glob file source type = %T", local[1].Source)
	}
	if glob.FromBeginning || glob.Format != source.FormatDockerJSON {
		t.Fatalf("glob file source = %+v", glob)
	}
	if _, ok := local[3].Source.(*source.JournaldSource); !ok {
		t.Fatalf("journald source type = %T", local[3].Source)
	}

	descriptors := make([]protocol.LogSource, 0, len(local))
	for _, item := range local {
		descriptors = append(descriptors, item.Descriptor)
	}
	wantDescriptors := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "raw"},
		{Type: protocol.LogSourceTypeFile, Path: "/var/lib/docker/containers/*/*-json.log", Format: "docker-json"},
		{Type: protocol.LogSourceTypeFile, Path: "/www/wwwlogs/*.log", Exclude: []string{"/www/wwwlogs/error.log"}, Format: "auto"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}
	if !reflect.DeepEqual(descriptors, wantDescriptors) {
		t.Fatalf("descriptors = %+v, want %+v", descriptors, wantDescriptors)
	}
	for i, desc := range descriptors {
		if err := desc.Validate(); err != nil {
			t.Fatalf("descriptor %d invalid: %v (%+v)", i, err, desc)
		}
	}
	// Exclude flows from SourceConfig into both the descriptor and the glob
	// runtime source.
	excludeGlob := local[2].Source.(*source.GlobTail)
	if !reflect.DeepEqual(excludeGlob.Exclude, []string{"/www/wwwlogs/error.log"}) {
		t.Fatalf("glob exclude = %v", excludeGlob.Exclude)
	}

	// Format aliases normalize consistently for both sources and reports.
	normalizedLocal, err := BuildLocalSources([]SourceConfig{{
		Type:   "file",
		Path:   "/var/log/nginx/access.log",
		Format: "docker",
	}})
	if err != nil {
		t.Fatalf("BuildLocalSources alias: %v", err)
	}
	if len(normalizedLocal) != 1 || normalizedLocal[0].Descriptor.Format != source.FormatDockerJSON {
		t.Fatalf("normalized descriptor = %+v, want docker-json", normalizedLocal[0].Descriptor)
	}
	if ft, ok := normalizedLocal[0].Source.(*source.FileTail); !ok || ft.Format != source.FormatDockerJSON {
		t.Fatalf("normalized source = %+v, want docker-json FileTail", normalizedLocal[0].Source)
	}
}

func TestConfigSourcesLocalPathsAndInference(t *testing.T) {
	descriptors, err := BuildSourceDescriptors([]SourceConfig{
		{Type: "file", Path: "/tmp/outside-whitelist.log"},
		{Type: "file", Path: "/opt/app/logs/*.log", Format: "json-file", Exclude: []string{"/opt/app/logs/skip.log"}},
		{Path: "/srv/logs/app.log", Format: "DOCKER"},
		{Unit: "nginx.service"},
		{Type: "FILE", Path: "/home/user/app.log", Format: "raw"},
	})
	if err != nil {
		t.Fatalf("BuildSourceDescriptors: %v", err)
	}
	want := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/tmp/outside-whitelist.log", Format: "auto"},
		{Type: protocol.LogSourceTypeFile, Path: "/opt/app/logs/*.log", Format: "docker-json", Exclude: []string{"/opt/app/logs/skip.log"}},
		{Type: protocol.LogSourceTypeFile, Path: "/srv/logs/app.log", Format: "docker-json"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
		{Type: protocol.LogSourceTypeFile, Path: "/home/user/app.log", Format: "raw"},
	}
	if !reflect.DeepEqual(descriptors, want) {
		t.Fatalf("descriptors = %+v, want %+v", descriptors, want)
	}
	local, err := BuildLocalSources([]SourceConfig{
		{Type: "file", Path: "/sys/custom/app.log", Format: "docker-json"},
		{Type: "file", Path: "/opt/custom/*.log", Format: "cri"},
	})
	if err != nil {
		t.Fatalf("BuildLocalSources arbitrary paths: %v", err)
	}
	if len(local) != 2 {
		t.Fatalf("local = %d, want 2", len(local))
	}
	if ft, ok := local[0].Source.(*source.FileTail); !ok || ft.Path != "/sys/custom/app.log" {
		t.Fatalf("local literal source = %+v", local[0].Source)
	}
	if gt, ok := local[1].Source.(*source.GlobTail); !ok || gt.Pattern != "/opt/custom/*.log" || gt.Format != source.FormatCRI {
		t.Fatalf("local glob source = %+v", local[1].Source)
	}
}

func TestConfigSourcesValidation(t *testing.T) {
	invalid := []struct {
		name    string
		cfg     SourceConfig
		wantErr string
	}{
		{
			name:    "local exclude on literal file",
			cfg:     SourceConfig{Type: "file", Path: "/tmp/app.log", Exclude: []string{"/tmp/other.log"}},
			wantErr: "exclude is only allowed for glob file sources",
		},
		{
			name:    "invalid exclude pattern",
			cfg:     SourceConfig{Type: "file", Path: "/tmp/*.log", Exclude: []string{"/tmp/["}},
			wantErr: "exclude[0]",
		},
		{
			name:    "empty exclude entry",
			cfg:     SourceConfig{Type: "file", Path: "/tmp/*.log", Exclude: []string{" "}},
			wantErr: "exclude[0] is required",
		},
		{
			name:    "file missing path",
			cfg:     SourceConfig{Type: "file", Format: "raw"},
			wantErr: "path is required",
		},
		{
			name:    "invalid file format",
			cfg:     SourceConfig{Type: "file", Path: "/tmp/app.log", Format: "syslog"},
			wantErr: "unsupported log format",
		},
		{
			name:    "journald missing unit",
			cfg:     SourceConfig{Type: "journald"},
			wantErr: "journald unit is required",
		},
		{
			name:    "journald format",
			cfg:     SourceConfig{Type: "journald", Unit: "nginx.service", Format: "auto"},
			wantErr: "format",
		},
		{
			name:    "journald exclude",
			cfg:     SourceConfig{Type: "journald", Unit: "nginx.service", Exclude: []string{"/tmp/app.log"}},
			wantErr: "exclude",
		},
		{
			name:    "unsupported type",
			cfg:     SourceConfig{Type: "syslog", Path: "/var/log/app.log"},
			wantErr: "invalid log source type",
		},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildSourceDescriptors([]SourceConfig{tc.cfg}); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("BuildSourceDescriptors error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadConfigNginxDetectDefaults(t *testing.T) {
	path := writeAgentConfigFile(t, `{
		"center_url": "http://127.0.0.1:7261",
		"token_file": "/etc/fugare/agent-credentials.json",
		"db_path": "/var/lib/fugare/agent.db"
	}`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.NginxDetect.IsEnabled() {
		t.Fatal("nginx detection should be enabled by default")
	}
	if cfg.NginxDetect.ScanContainerLogs {
		t.Fatal("container log scanning should be disabled by default")
	}
	if got := cfg.NginxDetect.Interval(); got != 5*time.Minute {
		t.Fatalf("default detection interval = %s, want 5m", got)
	}
	if cfg.Enforcer != "auto" {
		t.Fatalf("default enforcer = %q, want auto", cfg.Enforcer)
	}
}

func TestLoadConfigNginxDetectOverridesAndValidation(t *testing.T) {
	path := writeAgentConfigFile(t, `{
		"center_url": "http://127.0.0.1:7261",
		"token_file": "/etc/fugare/agent-credentials.json",
		"db_path": "/var/lib/fugare/agent.db",
		"nginx_detect": {
			"enabled": false,
			"interval_seconds": 600,
			"scan_container_logs": true
		}
	}`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.NginxDetect.IsEnabled() {
		t.Fatal("enabled=false should disable nginx detection")
	}
	if cfg.NginxDetect.Interval() != 10*time.Minute {
		t.Fatalf("detection interval = %s, want 10m", cfg.NginxDetect.Interval())
	}
	if !cfg.NginxDetect.ScanContainerLogs {
		t.Fatal("scan_container_logs=true was not preserved")
	}

	badPath := writeAgentConfigFile(t, `{
		"center_url": "http://127.0.0.1:7261",
		"token_file": "/etc/fugare/agent-credentials.json",
		"db_path": "/var/lib/fugare/agent.db",
		"nginx_detect": { "interval_seconds": 2 }
	}`)
	if _, err := LoadConfig(badPath); err == nil || !strings.Contains(err.Error(), "interval_seconds") {
		t.Fatalf("invalid interval error = %v, want interval_seconds validation error", err)
	}
	if _, err := LoadConfig(writeAgentConfigFile(t, `{
		"center_url": "http://127.0.0.1:7261",
		"token_file": "/etc/fugare/agent-credentials.json",
		"db_path": "/var/lib/fugare/agent.db",
		"nginx_detect": { "interval_seconds": 90000 }
	}`)); err == nil || !strings.Contains(err.Error(), "interval_seconds") {
		t.Fatalf("too large interval error = %v, want interval_seconds validation error", err)
	}
}

func TestLoadConfigNormalizesFieldsAndSources(t *testing.T) {
	path := writeAgentConfigFile(t, `{
		"center_url": "http://127.0.0.1:7261",
		"token_file": "/etc/fugare/agent-credentials.json",
		"db_path": "/var/lib/fugare/agent.db",
		"enforcer": "memory",
		"local_whitelist": ["127.0.0.1", "10.0.0.0/8"],
		"sources": [
			{"path": "/tmp/app.log", "format": "json-file"},
			{"type": "file", "path": "/tmp/*.log", "format": "docker", "exclude": ["/tmp/skip.log"]},
			{"unit": "nginx.service"}
		]
	}`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Enforcer != "memory" {
		t.Fatalf("enforcer = %q, want memory", cfg.Enforcer)
	}
	if len(cfg.Sources) != 3 {
		t.Fatalf("sources = %d, want 3", len(cfg.Sources))
	}
	if cfg.Sources[0].Type != "file" || cfg.Sources[0].Format != "docker-json" {
		t.Fatalf("inferred file source = %+v", cfg.Sources[0])
	}
	if cfg.Sources[1].Format != "docker-json" {
		t.Fatalf("alias file source = %+v", cfg.Sources[1])
	}
	if cfg.Sources[2].Type != "journald" {
		t.Fatalf("inferred journald source = %+v", cfg.Sources[2])
	}
	descriptors, err := BuildSourceDescriptors(cfg.Sources)
	if err != nil {
		t.Fatalf("BuildSourceDescriptors: %v", err)
	}
	if len(descriptors) != 3 || descriptors[0].Path != "/tmp/app.log" || descriptors[0].Format != "docker-json" {
		t.Fatalf("descriptors = %+v", descriptors)
	}
}

func TestLoadConfigValidationErrors(t *testing.T) {
	if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), "config path is required") {
		t.Fatalf("empty path error = %v", err)
	}
	cases := []struct {
		name    string
		body    string
		wantErr string
	}{
		{
			name:    "missing center_url",
			body:    `{"token_file":"/tmp/c","db_path":"/tmp/d"}`,
			wantErr: "center_url is required",
		},
		{
			name:    "missing token_file",
			body:    `{"center_url":"http://127.0.0.1","db_path":"/tmp/d"}`,
			wantErr: "token_file is required",
		},
		{
			name:    "missing db_path",
			body:    `{"center_url":"http://127.0.0.1","token_file":"/tmp/c"}`,
			wantErr: "db_path is required",
		},
		{
			name:    "invalid whitelist",
			body:    `{"center_url":"http://127.0.0.1","token_file":"/tmp/c","db_path":"/tmp/d","local_whitelist":["bogus"]}`,
			wantErr: "local_whitelist",
		},
		{
			name:    "invalid source excludes literal",
			body:    `{"center_url":"http://127.0.0.1","token_file":"/tmp/c","db_path":"/tmp/d","sources":[{"type":"file","path":"/tmp/a.log","exclude":["/tmp/b.log"]}]}`,
			wantErr: "exclude is only allowed for glob file sources",
		},
		{
			name:    "invalid source format",
			body:    `{"center_url":"http://127.0.0.1","token_file":"/tmp/c","db_path":"/tmp/d","sources":[{"type":"file","path":"/tmp/a.log","format":"xml"}]}`,
			wantErr: "unsupported log format",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfig(writeAgentConfigFile(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("LoadConfig error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}
