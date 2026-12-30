package store

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func TestServerNginxLogsPersistence(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	res := enrollTestServer(t, st, "nginx-host", "1.0.0")
	id := res.Server.ID

	logs := []protocol.NginxLogInfo{{
		Path:          "/www/wwwlogs/example.com.log",
		Format:        "auto",
		Origin:        protocol.NginxLogOriginConfigured,
		Tailed:        true,
		Verified:      true,
		SizeBytes:     2048,
		ModifiedAt:    1800000000000,
		SampleMatches: 5,
	}}
	hashOne := strings.Repeat("a", 64)
	state := protocol.ReportState{
		Online:               true,
		Version:              "1.0.0",
		Hostname:             "nginx-host",
		EnforcerMode:         protocol.EnforcerMemory,
		NginxLogs:            logs,
		NginxLogsHash:        hashOne,
		AgentUpdateSupported: true,
	}
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState with nginx_logs: %v", err)
	}
	got, err := st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if !reflect.DeepEqual(got.NginxLogs, logs) || got.NginxLogsHash != hashOne || !got.AgentUpdateSupported {
		t.Fatalf("stored nginx_logs = %#v hash=%q update_supported=%v, want %#v hash=%q true", got.NginxLogs, got.NginxLogsHash, got.AgentUpdateSupported, logs, hashOne)
	}

	// Unchanged logs: the agent sends only a hash; entries stay preserved.
	hashTwo := strings.Repeat("b", 64)
	state.NginxLogs = nil
	state.NginxLogsHash = hashTwo
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState hash-only: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after hash-only update: %v", err)
	}
	if !reflect.DeepEqual(got.NginxLogs, logs) || got.NginxLogsHash != hashTwo {
		t.Fatalf("nginx_logs after hash-only update = %#v hash=%q, want preserved logs and new hash", got.NginxLogs, got.NginxLogsHash)
	}

	// Older agents omit both fields: keep the previous discovery result.
	state.NginxLogsHash = ""
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState without nginx_logs: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after nil nginx_logs: %v", err)
	}
	if !reflect.DeepEqual(got.NginxLogs, logs) || got.NginxLogsHash != hashTwo {
		t.Fatalf("nginx_logs after omitted update = %#v hash=%q, want preserved", got.NginxLogs, got.NginxLogsHash)
	}

	// An explicit empty slice clears the discovered paths.
	state.NginxLogs = []protocol.NginxLogInfo{}
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState with empty nginx_logs: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after empty nginx_logs: %v", err)
	}
	if got.NginxLogs == nil || len(got.NginxLogs) != 0 {
		t.Fatalf("nginx_logs after empty update = %#v, want empty non-nil", got.NginxLogs)
	}
}
