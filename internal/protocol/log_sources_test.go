package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestLogSourceBasicValidation(t *testing.T) {
	valid := []LogSource{
		{Type: LogSourceTypeFile, Path: "/var/log/nginx/access.log"},
		{Type: LogSourceTypeFile, Path: "/tmp/outside-whitelist.log"},
		{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Format: "auto", Exclude: []string{"/var/log/nginx/access.log.1", "*.gz"}},
		{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Format: "raw"},
		{Type: LogSourceTypeFile, Path: "/var/lib/docker/containers/*/*-json.log", Format: "docker-json"},
		{Type: LogSourceTypeFile, Path: "/var/log/app/*.log", Format: "cri", Exclude: []string{}},
		{Type: LogSourceTypeJournald, Unit: "nginx.service"},
		{Type: LogSourceTypeJournald, Unit: "app@blue-1_2.worker"},
	}
	for i, src := range valid {
		if err := src.Validate(); err != nil {
			t.Errorf("valid source %d (%+v) rejected: %v", i, src, err)
		}
	}

	maxPath := "/var/log/" + strings.Repeat("a", MaxLogSourcePathBytes-len("/var/log/"))
	if len(maxPath) != MaxLogSourcePathBytes {
		t.Fatalf("max path length = %d, want %d", len(maxPath), MaxLogSourcePathBytes)
	}
	if err := (LogSource{Type: LogSourceTypeFile, Path: maxPath}).Validate(); err != nil {
		t.Errorf("path at %d bytes rejected: %v", MaxLogSourcePathBytes, err)
	}
	excludes := make([]string, MaxLogSourceExcludes)
	for i := range excludes {
		excludes[i] = fmt.Sprintf("/var/log/nginx/excluded-%d.log", i)
	}
	if err := (LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: excludes}).Validate(); err != nil {
		t.Errorf("glob with %d excludes rejected: %v", MaxLogSourceExcludes, err)
	}

	invalid := []struct {
		name string
		src  LogSource
	}{
		{"empty type", LogSource{Path: "/var/log/a.log"}},
		{"glob type", LogSource{Type: "glob", Path: "/var/log/*.log"}},
		{"unknown type", LogSource{Type: "syslog", Path: "/var/log/a.log"}},
		{"file empty path", LogSource{Type: LogSourceTypeFile}},
		{"file whitespace path", LogSource{Type: LogSourceTypeFile, Path: "   "}},
		{"file overlong path", LogSource{Type: LogSourceTypeFile, Path: maxPath + "a"}},
		{"file invalid utf8", LogSource{Type: LogSourceTypeFile, Path: "/var/log/\xff.log"}},
		{"file control char", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a\nb.log"}},
		{"file nul char", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a\x00b.log"}},
		{"file invalid glob bracket", LogSource{Type: LogSourceTypeFile, Path: "/var/log/["}},
		{"file invalid glob range", LogSource{Type: LogSourceTypeFile, Path: "/var/log/[a-"}},
		{"file invalid format", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a.log", Format: "xml"}},
		{"file format wrong case", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a.log", Format: "AUTO"}},
		{"file unit set", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a.log", Unit: "nginx.service"}},
		{"file unit whitespace", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a.log", Unit: " "}},
		{"literal exclude", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a.log", Exclude: []string{"/var/log/b.log"}}},
		{"glob exclude empty", LogSource{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: []string{" "}}},
		{"glob exclude control", LogSource{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: []string{"/var/log/a\nb"}}},
		{"glob exclude invalid", LogSource{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: []string{"["}}},
		{"glob exclude overlong", LogSource{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: []string{"/" + strings.Repeat("x", MaxLogSourcePathBytes)}}},
		{"too many excludes", LogSource{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: append(excludes, "/var/log/extra.log")}},
		{"journald empty unit", LogSource{Type: LogSourceTypeJournald}},
		{"journald bad start", LogSource{Type: LogSourceTypeJournald, Unit: "-nginx.service"}},
		{"journald dot start", LogSource{Type: LogSourceTypeJournald, Unit: ".nginx.service"}},
		{"journald space", LogSource{Type: LogSourceTypeJournald, Unit: "nginx service"}},
		{"journald slash", LogSource{Type: LogSourceTypeJournald, Unit: "nginx/service"}},
		{"journald injection", LogSource{Type: LogSourceTypeJournald, Unit: "nginx;id"}},
		{"journald newline", LogSource{Type: LogSourceTypeJournald, Unit: "nginx\n"}},
		{"journald non-ascii", LogSource{Type: LogSourceTypeJournald, Unit: "nginx服务"}},
		{"journald overlong unit", LogSource{Type: LogSourceTypeJournald, Unit: "a" + strings.Repeat("b", 128)}},
		{"journald path set", LogSource{Type: LogSourceTypeJournald, Unit: "nginx.service", Path: "/var/log/a.log"}},
		{"journald exclude set", LogSource{Type: LogSourceTypeJournald, Unit: "nginx.service", Exclude: []string{"/var/log/a.log"}}},
		{"journald format set", LogSource{Type: LogSourceTypeJournald, Unit: "nginx.service", Format: "auto"}},
	}
	for _, tc := range invalid {
		if err := tc.src.Validate(); err == nil {
			t.Errorf("%s: expected validation error for %+v", tc.name, tc.src)
		}
	}
}

func TestLogSourceManagedValidation(t *testing.T) {
	valid := []LogSource{
		{Type: LogSourceTypeFile, Path: "/var/log/nginx/access.log"},
		{Type: LogSourceTypeFile, Path: "/www/wwwlogs/example.com.log", Format: "auto"},
		{Type: LogSourceTypeFile, Path: "/var/lib/docker/containers/abc/abc-json.log", Format: "docker-json"},
		{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log"},
		{Type: LogSourceTypeFile, Path: "/www/wwwlogs/*.log"},
		{Type: LogSourceTypeFile, Path: "/var/lib/docker/containers/*/*-json.log"},
		{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/var/log/nginx/error.log", "/var/log/nginx/*.gz"}},
		{Type: LogSourceTypeJournald, Unit: "nginx.service"},
	}
	for i, src := range valid {
		if err := src.ValidateManaged(); err != nil {
			t.Errorf("valid managed source %d (%+v) rejected: %v", i, src, err)
		}
	}

	invalid := []struct {
		name string
		src  LogSource
	}{
		{"relative path", LogSource{Type: LogSourceTypeFile, Path: "var/log/a.log"}},
		{"tmp path", LogSource{Type: LogSourceTypeFile, Path: "/tmp/a.log"}},
		{"etc path", LogSource{Type: LogSourceTypeFile, Path: "/etc/passwd"}},
		{"root ssh key", LogSource{Type: LogSourceTypeFile, Path: "/root/.ssh/id_rsa", Format: "raw"}},
		{"etc shadow", LogSource{Type: LogSourceTypeFile, Path: "/etc/shadow", Format: "raw"}},
		{"whitelist root without slash", LogSource{Type: LogSourceTypeFile, Path: "/var/log"}},
		{"similar prefix var log2", LogSource{Type: LogSourceTypeFile, Path: "/var/log2/a.log"}},
		{"similar prefix wwwlogs2", LogSource{Type: LogSourceTypeFile, Path: "/www/wwwlogs2/a.log"}},
		{"similar prefix containers2", LogSource{Type: LogSourceTypeFile, Path: "/var/lib/docker/containers2/a.log"}},
		{"glob escapes prefix", LogSource{Type: LogSourceTypeFile, Path: "/var/log*"}},
		{"glob escapes prefix nested", LogSource{Type: LogSourceTypeFile, Path: "/var/log-archive/*.log"}},
		{"dotdot in path", LogSource{Type: LogSourceTypeFile, Path: "/var/log/../etc/passwd"}},
		{"dotdot in glob", LogSource{Type: LogSourceTypeFile, Path: "/var/log/../../etc/*.log"}},
		{"dotdot deep", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/../access.log"}},
		{"dot segment", LogSource{Type: LogSourceTypeFile, Path: "/var/log/./access.log"}},
		{"double slash", LogSource{Type: LogSourceTypeFile, Path: "/var/log//access.log"}},
		{"trailing slash", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/"}},
		{"control char", LogSource{Type: LogSourceTypeFile, Path: "/var/log/a\nb.log"}},
		{"invalid glob", LogSource{Type: LogSourceTypeFile, Path: "/var/log/["}},
		{"exclude outside whitelist", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/tmp/a.log"}}},
		{"exclude relative", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"access.log"}}},
		{"exclude dotdot", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/var/log/../etc/passwd"}}},
		{"exclude control", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/var/log/a\rb"}}},
		{"exclude invalid glob", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/var/log/["}}},
		{"exclude literal source", LogSource{Type: LogSourceTypeFile, Path: "/var/log/nginx/access.log", Exclude: []string{"/var/log/nginx/other.log"}}},
		{"journald bad unit", LogSource{Type: LogSourceTypeJournald, Unit: "bad unit"}},
		{"journald path set", LogSource{Type: LogSourceTypeJournald, Unit: "nginx.service", Path: "/var/log/a.log"}},
	}
	for _, tc := range invalid {
		if err := tc.src.ValidateManaged(); err == nil {
			t.Errorf("%s: expected managed validation error for %+v", tc.name, tc.src)
		}
	}
}

func TestLogSourcesConfigValidation(t *testing.T) {
	valid := LogSourcesConfig{
		Revision: 1,
		Sources: []LogSource{
			{Type: LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/var/log/nginx/error.log"}},
			{Type: LogSourceTypeJournald, Unit: "nginx.service"},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if err := (LogSourcesConfig{Revision: 3}).Validate(); err != nil {
		t.Errorf("empty sources config rejected: %v", err)
	}

	sources64 := make([]LogSource, MaxLogSources)
	for i := range sources64 {
		sources64[i] = LogSource{Type: LogSourceTypeFile, Path: fmt.Sprintf("/var/log/app-%d.log", i)}
	}
	if err := (LogSourcesConfig{Revision: 1, Sources: sources64}).Validate(); err != nil {
		t.Errorf("config with %d sources rejected: %v", MaxLogSources, err)
	}

	invalid := []struct {
		name string
		cfg  LogSourcesConfig
	}{
		{"zero revision", LogSourcesConfig{Revision: 0, Sources: valid.Sources}},
		{"negative revision", LogSourcesConfig{Revision: -1, Sources: valid.Sources}},
		{"managed path outside whitelist", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/tmp/a.log"}}}},
		{"managed dotdot", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/var/log/../etc/passwd"}}}},
		{"invalid format", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/var/log/a.log", Format: "xml"}}}},
		{"invalid journald unit", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeJournald, Unit: "bad unit"}}}},
		{"file source unit set", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/var/log/a.log", Unit: "nginx.service"}}}},
		{"journald source path set", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeJournald, Unit: "nginx.service", Path: "/var/log/a.log"}}}},
		{"journald source exclude set", LogSourcesConfig{Revision: 1, Sources: []LogSource{{Type: LogSourceTypeJournald, Unit: "nginx.service", Exclude: []string{"/var/log/a.log"}}}}},
		{"duplicate file path", LogSourcesConfig{Revision: 1, Sources: []LogSource{
			{Type: LogSourceTypeFile, Path: "/var/log/a.log"},
			{Type: LogSourceTypeFile, Path: "/var/log/a.log"},
		}}},
		{"duplicate glob path", LogSourcesConfig{Revision: 1, Sources: []LogSource{
			{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: []string{"/var/log/a.log"}},
			{Type: LogSourceTypeFile, Path: "/var/log/*.log"},
		}}},
		{"duplicate journald unit", LogSourcesConfig{Revision: 1, Sources: []LogSource{
			{Type: LogSourceTypeJournald, Unit: "nginx.service"},
			{Type: LogSourceTypeJournald, Unit: "nginx.service"},
		}}},
		{"65 sources", LogSourcesConfig{Revision: 1, Sources: append(sources64, LogSource{Type: LogSourceTypeFile, Path: "/var/log/app-extra.log"})}},
	}
	for _, tc := range invalid {
		if err := tc.cfg.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
}

func TestLogSourceStatusValidation(t *testing.T) {
	maxError := strings.Repeat("e", MaxLogSourceErrorBytes)
	valid := []LogSourcesStatus{
		{
			Managed:  false,
			Revision: 0,
			Status:   LogSourcesStatusApplied,
			Sources:  []LogSource{{Type: LogSourceTypeFile, Path: "/opt/app/app.log"}},
		},
		{Managed: false, Revision: 0, Status: LogSourcesStatusApplied},
		{
			Managed:  true,
			Revision: 3,
			Status:   LogSourcesStatusApplied,
			Sources:  []LogSource{{Type: LogSourceTypeFile, Path: "/var/log/nginx/access.log"}},
		},
		{
			Managed:   false,
			Revision:  5,
			Status:    LogSourcesStatusFailed,
			ErrorCode: ErrCodeValidationError,
			Error:     "invalid managed path",
			Sources:   []LogSource{{Type: LogSourceTypeFile, Path: "/opt/app/app.log"}},
		},
		{
			Managed:   true,
			Revision:  5,
			Status:    LogSourcesStatusFailed,
			ErrorCode: ErrCodeInternal,
			Error:     maxError,
			Sources:   []LogSource{{Type: LogSourceTypeFile, Path: "/var/log/a.log"}},
		},
	}
	for i, status := range valid {
		if err := status.Validate(); err != nil {
			t.Errorf("valid status %d (%+v) rejected: %v", i, status, err)
		}
	}

	sources64 := make([]LogSource, MaxLogSources)
	for i := range sources64 {
		sources64[i] = LogSource{Type: LogSourceTypeFile, Path: fmt.Sprintf("/opt/app/log-%d.log", i)}
	}
	if err := (LogSourcesStatus{
		Managed:  false,
		Revision: 0,
		Status:   LogSourcesStatusApplied,
		Sources:  sources64,
	}).Validate(); err != nil {
		t.Errorf("status with %d sources rejected: %v", MaxLogSources, err)
	}

	invalid := []struct {
		name   string
		status LogSourcesStatus
	}{
		{"empty status", LogSourcesStatus{Managed: false, Revision: 0}},
		{"pending status", LogSourcesStatus{Managed: true, Revision: 1, Status: "pending"}},
		{"negative revision", LogSourcesStatus{Managed: true, Revision: -1, Status: LogSourcesStatusApplied}},
		{"applied managed true zero revision", LogSourcesStatus{Managed: true, Revision: 0, Status: LogSourcesStatusApplied}},
		{"applied managed false nonzero revision", LogSourcesStatus{Managed: false, Revision: 2, Status: LogSourcesStatusApplied}},
		{"applied with error_code", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusApplied, ErrorCode: ErrCodeInternal}},
		{"applied with error", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusApplied, Error: "oops"}},
		{"failed zero revision", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusFailed, ErrorCode: ErrCodeValidationError, Error: "bad"}},
		{"failed missing error_code", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, Error: "bad"}},
		{"failed invalid error_code", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, ErrorCode: "NOT_A_CODE", Error: "bad"}},
		{"failed missing error", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, ErrorCode: ErrCodeInternal}},
		{"failed whitespace error", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, ErrorCode: ErrCodeInternal, Error: "  "}},
		{"failed overlong error", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, ErrorCode: ErrCodeInternal, Error: maxError + "e"}},
		{"failed invalid utf8 error", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, ErrorCode: ErrCodeInternal, Error: "bad\xff"}},
		{"failed control char error", LogSourcesStatus{Managed: true, Revision: 2, Status: LogSourcesStatusFailed, ErrorCode: ErrCodeInternal, Error: "bad\nline"}},
		{"status source control char", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/opt/a\nb.log"}}}},
		{"status source invalid glob", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/opt/["}}}},
		{"status source invalid format", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/opt/a.log", Format: "xml"}}}},
		{"status source invalid unit", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{{Type: LogSourceTypeJournald, Unit: "bad unit"}}}},
		{"status source file unit set", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{{Type: LogSourceTypeFile, Path: "/opt/a.log", Unit: "nginx.service"}}}},
		{"status source journald path set", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{{Type: LogSourceTypeJournald, Unit: "nginx.service", Path: "/opt/a.log"}}}},
		{"status duplicate sources", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied, Sources: []LogSource{
			{Type: LogSourceTypeFile, Path: "/opt/a.log"},
			{Type: LogSourceTypeFile, Path: "/opt/a.log"},
		}}},
		{"status over 64 sources", LogSourcesStatus{Managed: false, Revision: 0, Status: LogSourcesStatusApplied,
			Sources: append(sources64, LogSource{Type: LogSourceTypeFile, Path: "/opt/app/extra.log"})}},
	}
	for _, tc := range invalid {
		if err := tc.status.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
}

func validReportStateWithLogSources() ReportState {
	return ReportState{
		Online:              true,
		Version:             "1.0.0",
		Hostname:            "web-01",
		EnforcerMode:        EnforcerMemory,
		LogSourcesSupported: true,
		LogSources: &LogSourcesStatus{
			Managed:  false,
			Revision: 0,
			Status:   LogSourcesStatusApplied,
			Sources:  []LogSource{{Type: LogSourceTypeFile, Path: "/opt/app/app.log", Format: "auto"}},
		},
	}
}

func TestReportStateLogSources(t *testing.T) {
	state := validReportStateWithLogSources()
	if err := state.Validate(); err != nil {
		t.Fatalf("valid report_state with log_sources rejected: %v", err)
	}

	// Old agents omit the new fields; decoding and validation must stay compatible.
	oldJSON := `{"online":true,"version":"1.0.0","hostname":"host","enforcer_mode":"memory","active_bans":null,"paused_rules":null,"queue_depth":0,"nginx_logs":null}`
	var decoded ReportState
	if err := json.Unmarshal([]byte(oldJSON), &decoded); err != nil {
		t.Fatalf("unmarshal old report_state: %v", err)
	}
	if decoded.LogSourcesSupported || decoded.LogSources != nil {
		t.Fatalf("old report_state decoded new fields: supported=%v status=%+v", decoded.LogSourcesSupported, decoded.LogSources)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("old report_state without new fields rejected: %v", err)
	}
	oldOut, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal old report_state: %v", err)
	}
	for _, field := range []string{`"log_sources_supported"`, `"log_sources"`} {
		if strings.Contains(string(oldOut), field) {
			t.Errorf("report_state without log sources should omit %s: %s", field, oldOut)
		}
	}

	newOut, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal new report_state: %v", err)
	}
	for _, field := range []string{`"log_sources_supported":true`, `"log_sources":{`, `"managed":false`, `"status":"applied"`} {
		if !strings.Contains(string(newOut), field) {
			t.Errorf("new report_state JSON missing %s: %s", field, newOut)
		}
	}
	var roundTrip ReportState
	if err := json.Unmarshal(newOut, &roundTrip); err != nil {
		t.Fatalf("unmarshal new report_state: %v", err)
	}
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("round-tripped report_state rejected: %v", err)
	}
	if roundTrip.LogSources == nil || roundTrip.LogSources.Managed || roundTrip.LogSources.Revision != 0 ||
		roundTrip.LogSources.Status != LogSourcesStatusApplied || len(roundTrip.LogSources.Sources) != 1 ||
		roundTrip.LogSources.Sources[0].Path != "/opt/app/app.log" {
		t.Fatalf("round-tripped log_sources mismatch: %+v", roundTrip.LogSources)
	}

	// The support flag and the status object must appear together.
	missingStatus := state
	missingStatus.LogSources = nil
	if err := missingStatus.Validate(); err == nil {
		t.Error("log_sources_supported=true without log_sources should fail")
	}
	missingFlag := state
	missingFlag.LogSourcesSupported = false
	if err := missingFlag.Validate(); err == nil {
		t.Error("log_sources without log_sources_supported=true should fail")
	}

	// Status sources accept non-whitelisted absolute paths but still enforce
	// base validation limits.
	local := state
	local.LogSources = &LogSourcesStatus{
		Managed:  false,
		Revision: 0,
		Status:   LogSourcesStatusApplied,
		Sources:  []LogSource{{Type: LogSourceTypeFile, Path: "/home/deploy/service/output.log", Format: "raw"}},
	}
	if err := local.Validate(); err != nil {
		t.Errorf("non-whitelisted status source rejected: %v", err)
	}
	badSources := []LogSource{
		{Type: LogSourceTypeFile, Path: "/home/deploy/a\nb.log"},
		{Type: LogSourceTypeFile, Path: "/home/deploy/["},
		{Type: LogSourceTypeFile, Path: "/" + strings.Repeat("x", MaxLogSourcePathBytes)},
		{Type: LogSourceTypeFile, Path: "/home/deploy/a.log", Format: "xml"},
		{Type: LogSourceTypeJournald, Unit: "bad unit"},
		{Type: LogSourceTypeJournald, Unit: "nginx.service", Format: "auto"},
		{Type: LogSourceTypeFile, Path: "/home/deploy/a.log", Unit: "nginx.service"},
		{Type: LogSourceTypeJournald, Unit: "nginx.service", Exclude: []string{"/home/deploy/a.log"}},
	}
	for i, src := range badSources {
		bad := state
		bad.LogSources = &LogSourcesStatus{
			Managed:  false,
			Revision: 0,
			Status:   LogSourcesStatusApplied,
			Sources:  []LogSource{src},
		}
		if err := bad.Validate(); err == nil {
			t.Errorf("bad status source %d (%+v) should fail", i, src)
		}
	}

	// Error text length boundary is measured in bytes.
	for _, tc := range []struct {
		n       int
		wantErr bool
	}{
		{MaxLogSourceErrorBytes, false},
		{MaxLogSourceErrorBytes + 1, true},
	} {
		s := state
		s.LogSources = &LogSourcesStatus{
			Managed:   false,
			Revision:  4,
			Status:    LogSourcesStatusFailed,
			ErrorCode: ErrCodeValidationError,
			Error:     strings.Repeat("x", tc.n),
			Sources:   []LogSource{{Type: LogSourceTypeFile, Path: "/opt/app/app.log"}},
		}
		err := s.Validate()
		if tc.wantErr && err == nil {
			t.Errorf("error length %d: expected validation error", tc.n)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("error length %d rejected: %v", tc.n, err)
		}
	}

	// Status source limit is 64 entries.
	tooMany := make([]LogSource, MaxLogSources+1)
	for i := range tooMany {
		tooMany[i] = LogSource{Type: LogSourceTypeFile, Path: fmt.Sprintf("/opt/app/log-%d.log", i)}
	}
	s := state
	s.LogSources = &LogSourcesStatus{
		Managed:  false,
		Revision: 0,
		Status:   LogSourcesStatusApplied,
		Sources:  tooMany,
	}
	if err := s.Validate(); err == nil {
		t.Error("report_state with more than 64 log sources should fail")
	}
	s.LogSources.Sources = tooMany[:MaxLogSources]
	if err := s.Validate(); err != nil {
		t.Errorf("report_state with exactly 64 log sources rejected: %v", err)
	}
}

func TestLogSourcesProtocolRegistration(t *testing.T) {
	if TypeLogSources != "log_sources" {
		t.Errorf("TypeLogSources = %q, want log_sources", TypeLogSources)
	}
	if !IsCenterToAgentType(TypeLogSources) {
		t.Error("TypeLogSources must be a center to agent type")
	}
	if IsAgentToCenterType(TypeLogSources) {
		t.Error("TypeLogSources must not be an agent to center type")
	}
	if !IsKnownMessageType(TypeLogSources) {
		t.Error("TypeLogSources must be a known message type")
	}
	if ErrCodeLogSourcesUnsupported != "LOG_SOURCES_UNSUPPORTED" {
		t.Errorf("ErrCodeLogSourcesUnsupported = %q", ErrCodeLogSourcesUnsupported)
	}
	if !IsValidErrorCode(ErrCodeLogSourcesUnsupported) {
		t.Error("LOG_SOURCES_UNSUPPORTED must be a valid fixed error code")
	}
}
