package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

type orderedSyncReader struct {
	calls []string

	snapshot    protocol.PolicySnapshot
	snapshotErr error
	decisions   []protocol.Decision
	decisionErr error
	server      store.Server
	serverErr   error
}

func (r *orderedSyncReader) PolicySnapshot(context.Context, string, int64) (protocol.PolicySnapshot, error) {
	r.calls = append(r.calls, "snapshot")
	return r.snapshot, r.snapshotErr
}

func (r *orderedSyncReader) ListActiveCenterDecisions(context.Context, string, int64) ([]protocol.Decision, error) {
	r.calls = append(r.calls, "decisions")
	return r.decisions, r.decisionErr
}

func (r *orderedSyncReader) GetServer(context.Context, string) (store.Server, error) {
	r.calls = append(r.calls, "server")
	return r.server, r.serverErr
}

func TestServerSyncSnapshotOrder(t *testing.T) {
	now := int64(1_700_000_000_000)
	snapshot := protocol.PolicySnapshot{
		Revision:                3,
		GeneratedAt:             now,
		Rules:                   []protocol.Rule{},
		GlobalWhitelist:         []string{},
		ActiveCenterDecisionIDs: []string{"dec-global", "dec-local-agent", "dec-local-center"},
	}
	decisions := []protocol.Decision{
		{ID: "dec-global", Scope: protocol.ScopeGlobal, Source: protocol.SourceCenter},
		{ID: "dec-local-agent", Scope: protocol.ScopeLocal, Source: protocol.SourceAgentRule},
		{ID: "dec-local-center", Scope: protocol.ScopeLocal, Source: protocol.SourceCenter},
	}
	logSources := []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"}}

	t.Run("reads snapshot then active bans then log sources", func(t *testing.T) {
		reader := &orderedSyncReader{
			snapshot:  snapshot,
			decisions: decisions,
			server: store.Server{
				ID:                        "srv-sync",
				LogSourcesSupported:       true,
				LogSourcesDesiredRevision: 2,
				LogSourcesDesired:         logSources,
			},
		}
		svc := NewServerSyncService(nil, &recordingLogger{})
		svc.reader = reader
		got, err := svc.LoadSyncSnapshot(context.Background(), "srv-sync", now)
		if err != nil {
			t.Fatalf("LoadSyncSnapshot: %v", err)
		}
		wantCalls := []string{"snapshot", "decisions", "server"}
		if len(reader.calls) != len(wantCalls) {
			t.Fatalf("read calls = %v, want %v", reader.calls, wantCalls)
		}
		for i := range wantCalls {
			if reader.calls[i] != wantCalls[i] {
				t.Fatalf("read calls = %v, want %v", reader.calls, wantCalls)
			}
		}
		if got.Snapshot.Revision != snapshot.Revision || got.Snapshot.GeneratedAt != snapshot.GeneratedAt {
			t.Fatalf("snapshot = %+v, want revision %d", got.Snapshot, snapshot.Revision)
		}
		if len(got.Bans) != 2 || got.Bans[0].ID != "dec-global" || got.Bans[1].ID != "dec-local-center" {
			t.Fatalf("active bans = %+v, want global then local center (agent_rule filtered)", got.Bans)
		}
		if got.LogSources == nil || got.LogSources.Revision != 2 || len(got.LogSources.Sources) != 1 ||
			got.LogSources.Sources[0].Path != "/var/log/nginx/access.log" {
			t.Fatalf("log sources = %+v, want revision 2 config", got.LogSources)
		}
	})

	t.Run("snapshot failure stops before active bans and log sources", func(t *testing.T) {
		boom := errors.New("snapshot boom")
		reader := &orderedSyncReader{snapshotErr: boom}
		svc := NewServerSyncService(nil, &recordingLogger{})
		svc.reader = reader
		if _, err := svc.LoadSyncSnapshot(context.Background(), "srv-sync", now); err == nil || !errors.Is(err, boom) {
			t.Fatalf("LoadSyncSnapshot error = %v, want snapshot failure", err)
		}
		if len(reader.calls) != 1 || reader.calls[0] != "snapshot" {
			t.Fatalf("read calls = %v, want [snapshot]", reader.calls)
		}
	})

	t.Run("active decision failure stops before log sources", func(t *testing.T) {
		boom := errors.New("decisions boom")
		reader := &orderedSyncReader{snapshot: snapshot, decisionErr: boom}
		svc := NewServerSyncService(nil, &recordingLogger{})
		svc.reader = reader
		if _, err := svc.LoadSyncSnapshot(context.Background(), "srv-sync", now); err == nil || !errors.Is(err, boom) {
			t.Fatalf("LoadSyncSnapshot error = %v, want decision failure", err)
		}
		wantCalls := []string{"snapshot", "decisions"}
		if len(reader.calls) != len(wantCalls) || reader.calls[0] != wantCalls[0] || reader.calls[1] != wantCalls[1] {
			t.Fatalf("read calls = %v, want %v", reader.calls, wantCalls)
		}
	})

	t.Run("log source load failure is non-fatal", func(t *testing.T) {
		reader := &orderedSyncReader{
			snapshot:  snapshot,
			decisions: decisions,
			serverErr: errors.New("server boom"),
		}
		svc := NewServerSyncService(nil, &recordingLogger{})
		svc.reader = reader
		got, err := svc.LoadSyncSnapshot(context.Background(), "srv-sync", now)
		if err != nil {
			t.Fatalf("LoadSyncSnapshot error = %v, want nil for non-fatal log source failure", err)
		}
		if len(reader.calls) != 3 || reader.calls[2] != "server" {
			t.Fatalf("read calls = %v, want snapshot, decisions, server", reader.calls)
		}
		if got.LogSources != nil || len(got.Bans) != 2 {
			t.Fatalf("result = %+v, want bans without log sources", got)
		}
	})

	t.Run("real store snapshot carries policy active ids and log sources", func(t *testing.T) {
		ctx := context.Background()
		st, _ := newApplicationTestStore(t)
		enrollment := NewEnrollmentService(st, &recordingLogger{})
		issued, err := st.CreateEnrollmentToken(ctx, "admin", time.Hour)
		if err != nil {
			t.Fatalf("CreateEnrollmentToken: %v", err)
		}
		enrolled, err := enrollment.ConsumeToken(ctx, EnrollRequest{
			Token: issued.Token, Hostname: "sync-agent", Version: "0.1.0",
		})
		if err != nil {
			t.Fatalf("ConsumeToken: %v", err)
		}
		if _, err := st.CreateRule(ctx, protocol.Rule{
			ID: "rule-sync", Name: "sync rule", Enabled: true, Version: 1, Parser: protocol.ParserSSHD,
			Conditions: []protocol.Condition{{Field: "result", Operator: protocol.OperatorEq, Value: "failed"}},
			Threshold:  3, WindowSeconds: 60, BanSeconds: 300, Scope: protocol.ScopeGlobal, MaxBansPerMinute: 10,
		}, "admin"); err != nil {
			t.Fatalf("CreateRule: %v", err)
		}
		mkDecision := func(id, scope, serverID, source, ip string) {
			t.Helper()
			if _, _, err := st.CreateDecision(ctx, protocol.Decision{
				ID: id, Scope: scope, ServerID: serverID, IP: ip, Action: protocol.ActionBan,
				RuleID: "rule-sync", Reason: "test", DurationSeconds: 600,
				ExpiresAt: protocol.NowMS() + 600_000, Status: protocol.StatusActive,
				Source: source, CreatedBy: "admin", CreatedAt: protocol.NowMS(),
			}); err != nil {
				t.Fatalf("CreateDecision(%s): %v", id, err)
			}
		}
		mkDecision("dec-global", protocol.ScopeGlobal, "", protocol.SourceCenter, "203.0.113.201")
		mkDecision("dec-local-agent", protocol.ScopeLocal, enrolled.ServerID, protocol.SourceAgentRule, "203.0.113.202")
		if _, err := st.SaveServerLogSources(ctx, enrolled.ServerID, logSources); err != nil {
			t.Fatalf("SaveServerLogSources: %v", err)
		}
		if err := st.UpdateServerState(ctx, enrolled.ServerID, protocol.ReportState{
			Online: true, Version: "0.1.0", Hostname: "sync-agent", EnforcerMode: protocol.EnforcerMemory,
			ActiveBans: []string{}, PausedRules: []string{}, QueueDepth: 0, LogSourcesSupported: true,
			LogSources: &protocol.LogSourcesStatus{
				Managed: true, Revision: 1, Status: protocol.LogSourcesStatusApplied, Sources: logSources,
			},
		}); err != nil {
			t.Fatalf("UpdateServerState: %v", err)
		}

		svc := NewServerSyncService(st, &recordingLogger{})
		got, err := svc.LoadSyncSnapshot(ctx, enrolled.ServerID, protocol.NowMS())
		if err != nil {
			t.Fatalf("LoadSyncSnapshot: %v", err)
		}
		if got.Snapshot.Revision != 1 || len(got.Snapshot.Rules) != 1 || got.Snapshot.Rules[0].ID != "rule-sync" {
			t.Fatalf("snapshot = %+v, want rule-sync at revision 1", got.Snapshot)
		}
		if len(got.Snapshot.ActiveCenterDecisionIDs) != 2 {
			t.Fatalf("snapshot active ids = %v, want 2", got.Snapshot.ActiveCenterDecisionIDs)
		}
		if len(got.Bans) != 1 || got.Bans[0].ID != "dec-global" {
			t.Fatalf("bans = %+v, want only dec-global", got.Bans)
		}
		if got.LogSources == nil || got.LogSources.Revision != 1 || len(got.LogSources.Sources) != 1 {
			t.Fatalf("log sources = %+v, want revision 1", got.LogSources)
		}
	})
}
