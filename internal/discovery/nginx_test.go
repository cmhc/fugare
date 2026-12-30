package discovery

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

const sampleNginxLine = `182.253.139.242 - - [22/Dec/2026:00:43:30 +0800] "POST /xmlrpc.php HTTP/1.1" 200 439 "https://imhuchao.com/" "WordPress.com; https://wordpress.com"`

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestDetectFromConfigCommonAndContainer(t *testing.T) {
	root := t.TempDir()
	logsDir := filepath.Join(root, "logs")
	accessLog := filepath.Join(logsDir, "access.log")
	customLog := filepath.Join(root, "custom", "site.access.log")
	errorLog := filepath.Join(logsDir, "error.log")
	emptyLog := filepath.Join(logsDir, "access-empty.log")
	containerLog := filepath.Join(root, "containers", "abc", "abc-json.log")

	writeTestFile(t, accessLog, sampleNginxLine+"\n")
	writeTestFile(t, customLog, sampleNginxLine+"\n")
	writeTestFile(t, errorLog, "2026/12/22 00:43:30 [error] 123#0: *1 open() failed\n")
	writeTestFile(t, emptyLog, "")
	record, err := json.Marshal(map[string]string{"log": sampleNginxLine + "\n", "stream": "stdout"})
	if err != nil {
		t.Fatalf("marshal docker log: %v", err)
	}
	writeTestFile(t, containerLog, string(record)+"\n")

	confDir := filepath.Join(root, "nginx")
	mainConf := filepath.Join(confDir, "nginx.conf")
	writeTestFile(t, mainConf, `http {
  access_log "`+accessLog+`" main;
  access_log off;
  access_log /dev/stdout;
  include conf.d/*.conf;
}
`)
	writeTestFile(t, filepath.Join(confDir, "conf.d", "site.conf"), `server {
  access_log `+customLog+` main;
  access_log /var/log/nginx/does-not-exist.log;
}
`)

	detector := NewDetector(Config{
		ConfigFiles: []string{mainConf, filepath.Join(confDir, "conf.d", "*.conf")},
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(logsDir, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon, AllowEmpty: true},
			{Pattern: filepath.Join(root, "containers", "*", "*-json.log"), Format: "auto", Origin: protocol.NginxLogOriginContainer},
		},
		SampleBytes: 64 * 1024,
	})
	unmatchedConfigured := filepath.Join(root, "missing", "*.log")
	got := detector.Detect(context.Background(), []ConfiguredSource{
		{Path: accessLog, Format: "auto"},
		{Path: unmatchedConfigured, Format: "auto"},
	})
	if err := validateAll(got); err != nil {
		t.Fatalf("detected entries invalid: %v", err)
	}
	byPath := make(map[string]protocol.NginxLogInfo, len(got))
	for _, item := range got {
		byPath[item.Path] = item
	}

	access, ok := byPath[accessLog]
	if !ok || !access.Tailed || !access.Verified || access.Origin != protocol.NginxLogOriginConfigured || access.SampleMatches == 0 {
		t.Fatalf("configured access log entry = %+v (present=%v)", access, ok)
	}
	pattern, ok := byPath[unmatchedConfigured]
	if !ok || !pattern.Tailed || pattern.Verified || pattern.Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("unmatched configured pattern entry = %+v (present=%v)", pattern, ok)
	}
	custom, ok := byPath[customLog]
	if !ok || custom.Tailed || !custom.Verified || custom.Origin != protocol.NginxLogOriginConfigFile {
		t.Fatalf("config-discovered entry = %+v (present=%v)", custom, ok)
	}
	empty, ok := byPath[emptyLog]
	if !ok || empty.Verified || empty.Origin != protocol.NginxLogOriginCommon || empty.SizeBytes != 0 {
		t.Fatalf("empty access log entry = %+v (present=%v)", empty, ok)
	}
	container, ok := byPath[containerLog]
	if !ok || container.Tailed || !container.Verified || container.Origin != protocol.NginxLogOriginContainer || container.Format != "auto" {
		t.Fatalf("container log entry = %+v (present=%v)", container, ok)
	}
	if _, ok := byPath[errorLog]; ok {
		t.Fatalf("error log should not be reported: %+v", byPath[errorLog])
	}
	if len(got) != 5 {
		t.Fatalf("detected %d entries, want 5: %+v", len(got), got)
	}
	// Tailed configured entries sort first.
	if !got[0].Tailed {
		t.Fatalf("first entry should be tailed: %+v", got[0])
	}
}

func TestDetectMarksCoveredPathTailed(t *testing.T) {
	root := t.TempDir()
	accessLog := filepath.Join(root, "access.log")
	writeTestFile(t, accessLog, sampleNginxLine+"\n")
	detector := NewDetector(Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
	})
	got := detector.Detect(context.Background(), []ConfiguredSource{
		{Path: filepath.Join(root, "*.log"), Format: "auto"},
	})
	if len(got) != 1 || got[0].Path != accessLog || !got[0].Tailed || got[0].Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("covered path detection = %+v", got)
	}
}

func TestNginxExcludeGlobSourceSkipsExcludedFile(t *testing.T) {
	root := t.TempDir()
	excluded := filepath.Join(root, "a.log")
	included := filepath.Join(root, "b.log")
	writeTestFile(t, excluded, sampleNginxLine+"\n")
	writeTestFile(t, included, sampleNginxLine+"\n")
	cfg := Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
	}
	detector := NewDetector(cfg)
	got := detector.Detect(context.Background(), []ConfiguredSource{
		{Path: filepath.Join(root, "*.log"), Format: "auto", Exclude: []string{excluded}},
	})
	byPath := make(map[string]protocol.NginxLogInfo, len(got))
	for _, item := range got {
		byPath[item.Path] = item
	}
	if item, ok := byPath[excluded]; !ok || item.Tailed {
		t.Fatalf("excluded glob match = %+v (present=%v), want tailed=false", item, ok)
	}
	if item, ok := byPath[included]; !ok || !item.Tailed || item.Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("included glob match = %+v (present=%v), want tailed=true", item, ok)
	}
}

func TestNginxExcludeOtherUnexcludedSourceStillTailsFile(t *testing.T) {
	root := t.TempDir()
	accessLog := filepath.Join(root, "a.log")
	writeTestFile(t, accessLog, sampleNginxLine+"\n")
	cfg := Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
	}
	detector := NewDetector(cfg)
	got := detector.Detect(context.Background(), []ConfiguredSource{
		{Path: filepath.Join(root, "*.log"), Format: "auto", Exclude: []string{accessLog}},
		{Path: accessLog, Format: "auto"},
	})
	byPath := make(map[string]protocol.NginxLogInfo, len(got))
	for _, item := range got {
		byPath[item.Path] = item
	}
	if item, ok := byPath[accessLog]; !ok || !item.Tailed || item.Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("file covered by unexcluded literal source = %+v (present=%v), want tailed=true", item, ok)
	}

	globDetector := NewDetector(cfg)
	got = globDetector.Detect(context.Background(), []ConfiguredSource{
		{Path: filepath.Join(root, "*.log"), Format: "auto", Exclude: []string{accessLog}},
		{Path: filepath.Join(root, "*.log"), Format: "auto", Exclude: []string{filepath.Join(root, "*.err")}},
	})
	byPath = make(map[string]protocol.NginxLogInfo, len(got))
	for _, item := range got {
		byPath[item.Path] = item
	}
	if item, ok := byPath[accessLog]; !ok || !item.Tailed || item.Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("file covered by second unexcluded glob source = %+v (present=%v), want tailed=true", item, ok)
	}
}

func TestNginxExcludeAllGlobMatchesNotReportedTailed(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a.log")
	b := filepath.Join(root, "b.log")
	writeTestFile(t, a, sampleNginxLine+"\n")
	writeTestFile(t, b, sampleNginxLine+"\n")
	pattern := filepath.Join(root, "*.log")
	cfg := Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: pattern, Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
	}
	detector := NewDetector(cfg)
	got := detector.Detect(context.Background(), []ConfiguredSource{
		{Path: pattern, Format: "auto", Exclude: []string{a, b}},
	})
	for _, item := range got {
		if item.Path == pattern {
			t.Fatalf("all-excluded glob reported as configured entry: %+v", item)
		}
		if item.Tailed {
			t.Fatalf("all-excluded glob produced tailed entry: %+v", item)
		}
	}
	if len(got) != 2 {
		t.Fatalf("detected entries = %+v, want 2 untailed files", got)
	}
}

func TestNginxExcludeLiteralSource(t *testing.T) {
	root := t.TempDir()
	accessLog := filepath.Join(root, "access.log")
	writeTestFile(t, accessLog, sampleNginxLine+"\n")
	cfg := Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
	}
	detector := NewDetector(cfg)
	got := detector.Detect(context.Background(), []ConfiguredSource{
		{Path: accessLog, Format: "auto"},
	})
	if len(got) != 1 || got[0].Path != accessLog || !got[0].Tailed || got[0].Origin != protocol.NginxLogOriginConfigured {
		t.Fatalf("literal source detection = %+v, want tailed=true", got)
	}

	excludedDetector := NewDetector(cfg)
	got = excludedDetector.Detect(context.Background(), []ConfiguredSource{
		{Path: accessLog, Format: "auto", Exclude: []string{filepath.Join(root, "*.log")}},
	})
	if len(got) != 1 || got[0].Path != accessLog || got[0].Tailed || got[0].Origin != protocol.NginxLogOriginCommon {
		t.Fatalf("excluded literal source detection = %+v, want tailed=false", got)
	}
}

func TestDetectHonorsMaxEntries(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 5; i++ {
		writeTestFile(t, filepath.Join(root, "site-"+string(rune('a'+i))+".log"), sampleNginxLine+"\n")
	}
	detector := NewDetector(Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
		MaxEntries: 2,
	})
	got := detector.Detect(context.Background(), nil)
	if len(got) != 2 {
		t.Fatalf("detected %d entries, want 2", len(got))
	}
}

func TestDefaultConfigIsLightweightUnlessContainersEnabled(t *testing.T) {
	light := DefaultConfig(false)
	for _, spec := range light.CandidateGlobs {
		if spec.Origin == protocol.NginxLogOriginContainer {
			t.Fatalf("lightweight default config includes container glob %+v", spec)
		}
	}
	if len(light.CandidateGlobs) != 2 ||
		light.CandidateGlobs[0].Pattern != "/var/log/nginx/*.log" ||
		light.CandidateGlobs[1].Pattern != "/www/wwwlogs/*.log" {
		t.Fatalf("lightweight candidate globs = %+v", light.CandidateGlobs)
	}
	if light.MaxScanBytes <= 0 || light.SampleBytes <= 0 {
		t.Fatalf("lightweight limits not set: %+v", light)
	}
	withContainers := DefaultConfig(true)
	containerCount := 0
	for _, spec := range withContainers.CandidateGlobs {
		if spec.Origin == protocol.NginxLogOriginContainer {
			containerCount++
		}
	}
	if containerCount != 3 {
		t.Fatalf("container-enabled config has %d container globs, want 3", containerCount)
	}
}

func TestDetectCachesUnchangedFileSample(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "access.log")
	writeTestFile(t, logPath, sampleNginxLine+"\n")
	fi, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	detector := NewDetector(Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
	})
	if got := detector.Detect(context.Background(), nil); len(got) != 1 || !got[0].Verified {
		t.Fatalf("first detect = %+v", got)
	}
	// Replace the content with the same size and restore the same mtime: the
	// cached sample result is reused without re-reading the file.
	replacement := make([]byte, len(sampleNginxLine)+1)
	for i := range replacement {
		replacement[i] = 'x'
	}
	replacement[len(replacement)-1] = '\n'
	if err := os.WriteFile(logPath, replacement, 0o600); err != nil {
		t.Fatalf("overwrite same size: %v", err)
	}
	if err := os.Chtimes(logPath, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatalf("restore mtime: %v", err)
	}
	if got := detector.Detect(context.Background(), nil); len(got) != 1 || !got[0].Verified || got[0].SampleMatches == 0 {
		t.Fatalf("cached detect = %+v, want cached verified result", got)
	}
	// A changed mtime invalidates the cache and re-reads the file.
	if err := os.Chtimes(logPath, fi.ModTime().Add(time.Second), fi.ModTime().Add(time.Second)); err != nil {
		t.Fatalf("change mtime: %v", err)
	}
	if got := detector.Detect(context.Background(), nil); len(got) != 0 {
		t.Fatalf("re-sampled invalid log should not be reported: %+v", got)
	}
}

func TestDetectHonorsScanByteBudget(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "access.log"), sampleNginxLine+"\n")
	detector := NewDetector(Config{
		CandidateGlobs: []CandidateGlob{
			{Pattern: filepath.Join(root, "*.log"), Format: "auto", Origin: protocol.NginxLogOriginCommon},
		},
		MaxScanBytes: 20,
	})
	if got := detector.Detect(context.Background(), nil); len(got) != 0 {
		t.Fatalf("small scan budget still parsed full file: %+v", got)
	}
}

func TestParseDirectivesHandlesQuotesAndComments(t *testing.T) {
	directives := parseDirectives(`
# access_log /tmp/commented.log;
http {
  access_log "/tmp/with space/access.log" main; # trailing comment
  access_log '/tmp/single.log';
  include conf.d/*.conf;
}
`)
	if len(directives) != 3 {
		t.Fatalf("directives = %#v, want 3", directives)
	}
	if directives[0][0] != "access_log" || directives[0][1] != "/tmp/with space/access.log" || directives[0][2] != "main" {
		t.Fatalf("first directive = %#v", directives[0])
	}
	if directives[1][0] != "access_log" || directives[1][1] != "/tmp/single.log" {
		t.Fatalf("second directive = %#v", directives[1])
	}
	if directives[2][0] != "include" || directives[2][1] != "conf.d/*.conf" {
		t.Fatalf("third directive = %#v", directives[2])
	}
}

func validateAll(items []protocol.NginxLogInfo) error {
	report := protocol.ReportState{
		Online:       true,
		Version:      "1.0.0",
		Hostname:     "host",
		EnforcerMode: protocol.EnforcerMemory,
		NginxLogs:    items,
	}
	return report.Validate()
}
