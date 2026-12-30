package protocol

import (
	"strings"
	"testing"
)

func TestNginxLogInfoValidation(t *testing.T) {
	valid := ReportState{
		Online:       true,
		Version:      "1.0.0",
		Hostname:     "host",
		EnforcerMode: EnforcerMemory,
		NginxLogs: []NginxLogInfo{
			{
				Path:          "/www/wwwlogs/example.com.log",
				Format:        "auto",
				Origin:        NginxLogOriginConfigured,
				Tailed:        true,
				Verified:      true,
				SizeBytes:     100,
				ModifiedAt:    1700000000000,
				SampleMatches: 3,
			},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid nginx_logs: %v", err)
	}

	cases := []struct {
		name string
		logs []NginxLogInfo
	}{
		{"empty path", []NginxLogInfo{{Path: " ", Origin: NginxLogOriginCommon}}},
		{"control char", []NginxLogInfo{{Path: "/tmp/a\nb", Origin: NginxLogOriginCommon}}},
		{"bad origin", []NginxLogInfo{{Path: "/tmp/a.log", Origin: "bogus"}}},
		{"bad format", []NginxLogInfo{{Path: "/tmp/a.log", Format: "xml", Origin: NginxLogOriginCommon}}},
		{"negative size", []NginxLogInfo{{Path: "/tmp/a.log", Origin: NginxLogOriginCommon, SizeBytes: -1}}},
		{"duplicate", []NginxLogInfo{
			{Path: "/tmp/a.log", Origin: NginxLogOriginCommon},
			{Path: "/tmp/a.log", Origin: NginxLogOriginConfigured},
		}},
		{"long path", []NginxLogInfo{{Path: "/" + strings.Repeat("a", MaxNginxLogPathBytes), Origin: NginxLogOriginCommon}}},
	}
	for _, tc := range cases {
		state := valid
		state.NginxLogs = tc.logs
		if err := state.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}

	tooMany := make([]NginxLogInfo, MaxReportedNginxLogs+1)
	for i := range tooMany {
		tooMany[i] = NginxLogInfo{Path: "/tmp/log-" + string(rune('a'+i%26)) + string(rune('0'+i/26)), Origin: NginxLogOriginCommon}
	}
	state := valid
	state.NginxLogs = tooMany
	if err := state.Validate(); err == nil {
		t.Error("too many nginx_logs: expected validation error")
	}

	state = valid
	state.NginxLogs = nil
	state.NginxLogsHash = strings.Repeat("a", 64)
	if err := state.Validate(); err != nil {
		t.Fatalf("valid nginx_logs_hash: %v", err)
	}
	for _, bad := range []string{"abc", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		state.NginxLogsHash = bad
		if err := state.Validate(); err == nil {
			t.Errorf("hash %q: expected validation error", bad)
		}
	}
}
