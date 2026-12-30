package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/ai"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func aiBackendTestRule(id string) protocol.Rule {
	return protocol.Rule{
		ID:      id,
		Name:    "SSH brute force " + id,
		Enabled: true,
		Version: 1,
		Parser:  protocol.ParserSSHD,
		Conditions: []protocol.Condition{
			{Field: "result", Operator: protocol.OperatorEq, Value: "failed"},
		},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            protocol.ScopeGlobal,
		MaxBansPerMinute: 3,
	}
}

func seedAIBackendServer(t *testing.T, st *store.Store, hostname string) Server {
	t.Helper()
	ctx := context.Background()
	issued, err := st.CreateEnrollmentToken(ctx, "admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	enrolled, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued.Token, Hostname: hostname, Version: "1.2.3", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	hello := protocol.AgentHello{
		Hostname: hostname, Version: "1.2.3", OS: "linux", Arch: "amd64", EnforcerMode: protocol.EnforcerMemory,
	}
	if err := st.UpdateServerHello(ctx, enrolled.Server.ID, hello); err != nil {
		t.Fatalf("UpdateServerHello: %v", err)
	}
	report := protocol.ReportState{
		Online: true, Version: "1.3.0", Hostname: hostname, EnforcerMode: protocol.EnforcerNftables,
		ActiveBans: []string{"203.0.113.1"}, PausedRules: []string{"rule-paused"}, QueueDepth: 3,
	}
	if err := st.UpdateServerState(ctx, enrolled.Server.ID, report); err != nil {
		t.Fatalf("UpdateServerState: %v", err)
	}
	srv, err := st.GetServer(ctx, enrolled.Server.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	return toServer(srv)
}

func seedAIBackendEvent(t *testing.T, st *store.Store, ev protocol.Event) {
	t.Helper()
	if _, err := st.InsertEvent(context.Background(), ev); err != nil {
		t.Fatalf("InsertEvent(%s): %v", ev.ID, err)
	}
}

func TestAIBackendReadOnlyQueries(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	base := int64(1_800_000_000_000)
	backend := NewAIBackend(st, AIBackendOptions{Now: func() int64 { return base + 999 }})

	// Servers map from the application server read model to the AI DTO.
	srvA := seedAIBackendServer(t, st, "host-a")
	srvB := seedAIBackendServer(t, st, "host-b")
	servers, err := backend.ListServers(ctx, ai.ListServersArgs{})
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("ListServers len = %d, want 2", len(servers))
	}
	byID := map[string]ai.Server{}
	for _, srv := range servers {
		byID[srv.ID] = srv
	}
	gotA, ok := byID[srvA.ID]
	if !ok {
		t.Fatalf("ListServers missing %s: %+v", srvA.ID, servers)
	}
	if gotA.Hostname != "host-a" || gotA.Version != "1.3.0" || gotA.OS != "linux" || gotA.Arch != "amd64" ||
		gotA.EnforcerMode != protocol.EnforcerNftables || !gotA.Online || gotA.LastSeenAt <= 0 ||
		gotA.QueueDepth != 3 || len(gotA.ActiveBans) != 1 || gotA.ActiveBans[0] != "203.0.113.1" ||
		len(gotA.PausedRules) != 1 || gotA.PausedRules[0] != "rule-paused" || gotA.CreatedAt <= 0 {
		t.Fatalf("ListServers[%s] = %+v", srvA.ID, gotA)
	}
	if _, ok := byID[srvB.ID]; !ok {
		t.Fatalf("ListServers missing %s: %+v", srvB.ID, servers)
	}

	// Rules and decisions seed the decision/event filters.
	ruleA := aiBackendTestRule("rule-a")
	ruleB := aiBackendTestRule("rule-b")
	if _, err := st.CreateRule(ctx, ruleA, "admin"); err != nil {
		t.Fatalf("CreateRule %s: %v", ruleA.ID, err)
	}
	if _, err := st.CreateRule(ctx, ruleB, "admin"); err != nil {
		t.Fatalf("CreateRule %s: %v", ruleB.ID, err)
	}
	decisions := []protocol.Decision{
		{ID: "dec-1", Scope: protocol.ScopeGlobal, IP: "203.0.113.10", Action: protocol.ActionBan, RuleID: "rule-a", Reason: "rule match", DurationSeconds: 600, ExpiresAt: base + 610_000, Status: protocol.StatusActive, Source: protocol.SourceAgentRule, CreatedBy: "agent", CreatedAt: base + 100},
		{ID: "dec-2", Scope: protocol.ScopeLocal, ServerID: srvA.ID, IP: "203.0.113.11", Action: protocol.ActionBan, RuleID: "rule-a", Reason: "rule match", DurationSeconds: 600, ExpiresAt: base + 610_000, Status: protocol.StatusActive, Source: protocol.SourceAgentRule, CreatedBy: "agent", CreatedAt: base + 200},
		{ID: "dec-3", Scope: protocol.ScopeGlobal, IP: "203.0.113.12", Action: protocol.ActionUnban, RuleID: "rule-b", Reason: "manual", DurationSeconds: 600, ExpiresAt: base + 610_000, Status: protocol.StatusRemoved, Source: protocol.SourceCenter, CreatedBy: "admin", CreatedAt: base + 300},
	}
	for _, d := range decisions {
		if _, _, err := st.CreateDecision(ctx, d); err != nil {
			t.Fatalf("CreateDecision(%s): %v", d.ID, err)
		}
	}

	listed, err := backend.ListDecisions(ctx, ai.ListDecisionsArgs{})
	if err != nil {
		t.Fatalf("ListDecisions: %v", err)
	}
	if len(listed) != 3 || listed[0].ID != "dec-3" || listed[1].ID != "dec-2" || listed[2].ID != "dec-1" {
		t.Fatalf("ListDecisions all = %+v", listed)
	}
	filtered, err := backend.ListDecisions(ctx, ai.ListDecisionsArgs{
		Scope:   protocol.ScopeLocal,
		Status:  protocol.StatusActive,
		Source:  protocol.SourceAgentRule,
		Action:  protocol.ActionBan,
		RuleID:  "rule-a",
		IP:      "203.0.113.11",
		SinceMS: base + 150,
		UntilMS: base + 250,
		Limit:   10,
	})
	if err != nil {
		t.Fatalf("ListDecisions filtered: %v", err)
	}
	if len(filtered) != 1 || filtered[0].ID != "dec-2" {
		t.Fatalf("ListDecisions filtered = %+v, want dec-2", filtered)
	}
	paged, err := backend.ListDecisions(ctx, ai.ListDecisionsArgs{Limit: 1, Offset: 1})
	if err != nil {
		t.Fatalf("ListDecisions paged: %v", err)
	}
	if len(paged) != 1 || paged[0].ID != "dec-2" {
		t.Fatalf("ListDecisions paged = %+v, want dec-2", paged)
	}

	// Events map every query filter and return protocol events.
	events := []protocol.Event{
		{ID: "ev-1", ServerID: srvA.ID, TS: base + 100, Kind: protocol.KindRuleMatch, RuleID: "rule-a", IP: "203.0.113.10", Scope: protocol.ScopeGlobal, Action: protocol.ActionBan, Reason: "r1", DecisionID: "dec-1", BanSeconds: 600, ExpiresAt: base + 600_100, Evidence: []protocol.Evidence{{TS: base + 99, Line: "line-1", Fields: map[string]string{"k": "v"}}}},
		{ID: "ev-2", ServerID: srvA.ID, TS: base + 200, Kind: protocol.KindBanApplied, RuleID: "rule-a", IP: "203.0.113.10", Scope: protocol.ScopeGlobal, Action: protocol.ActionBan, Reason: "r2"},
		{ID: "ev-3", ServerID: srvB.ID, TS: base + 300, Kind: protocol.KindBanRemoved, RuleID: "rule-b", IP: "203.0.113.12", Scope: protocol.ScopeGlobal, Action: protocol.ActionUnban, Reason: "r3"},
		{ID: "ev-4", ServerID: srvB.ID, TS: base + 400, Kind: protocol.KindRuleMatch, RuleID: "rule-a", IP: "203.0.113.10", Scope: protocol.ScopeGlobal, Action: protocol.ActionBan, Reason: "r4", DecisionID: "dec-4", BanSeconds: 600, ExpiresAt: base + 600_400},
	}
	for _, ev := range events {
		seedAIBackendEvent(t, st, ev)
	}
	queried, err := backend.QueryEvents(ctx, ai.QueryEventsArgs{
		ServerID: srvA.ID,
		Kind:     protocol.KindRuleMatch,
		RuleID:   "rule-a",
		IP:       "203.0.113.10",
		SinceMS:  base + 50,
		UntilMS:  base + 150,
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("QueryEvents filtered: %v", err)
	}
	if len(queried) != 1 || queried[0].ID != "ev-1" || len(queried[0].Evidence) != 1 {
		t.Fatalf("QueryEvents filtered = %+v, want ev-1", queried)
	}
	allEvents, err := backend.QueryEvents(ctx, ai.QueryEventsArgs{Limit: 2, Offset: 1})
	if err != nil {
		t.Fatalf("QueryEvents paged: %v", err)
	}
	if len(allEvents) != 2 || allEvents[0].ID != "ev-3" || allEvents[1].ID != "ev-2" {
		t.Fatalf("QueryEvents paged = %+v, want [ev-3 ev-2]", allEvents)
	}

	// ExplainDecision returns the decision, its rule, and events for the same
	// IP and rule bounded by MaxUntrustedItems.
	exp, err := backend.ExplainDecision(ctx, " dec-1 ")
	if err != nil {
		t.Fatalf("ExplainDecision: %v", err)
	}
	if exp.Decision.ID != "dec-1" || exp.Rule == nil || exp.Rule.ID != "rule-a" {
		t.Fatalf("ExplainDecision = %+v", exp)
	}
	if len(exp.Events) != 3 {
		t.Fatalf("ExplainDecision events = %+v, want ev-1/ev-2/ev-4 for dec-1 ip+rule", exp.Events)
	}
	for _, ev := range exp.Events {
		if ev.RuleID != "rule-a" || ev.IP != "203.0.113.10" {
			t.Fatalf("ExplainDecision unexpected event = %+v", ev)
		}
	}

	// A deleted rule is not an error: the decision stands alone while events
	// still filter by the decision's rule id.
	orphan := protocol.Decision{
		ID: "dec-orphan", Scope: protocol.ScopeGlobal, IP: "203.0.113.40", Action: protocol.ActionBan,
		RuleID: "rule-deleted", Reason: "orphan", DurationSeconds: 600, ExpiresAt: base + 610_000,
		Status: protocol.StatusActive, Source: protocol.SourceAgentRule, CreatedBy: "agent", CreatedAt: base + 500,
	}
	if _, _, err := st.CreateDecision(ctx, orphan); err != nil {
		t.Fatalf("CreateDecision(orphan): %v", err)
	}
	seedAIBackendEvent(t, st, protocol.Event{
		ID: "ev-orphan", ServerID: srvA.ID, TS: base + 500, Kind: protocol.KindRuleMatch,
		RuleID: "rule-deleted", IP: "203.0.113.40", Scope: protocol.ScopeGlobal, Action: protocol.ActionBan, Reason: "orphan",
		DecisionID: "dec-orphan", BanSeconds: 600, ExpiresAt: base + 600_500,
	})
	orphanExp, err := backend.ExplainDecision(ctx, "dec-orphan")
	if err != nil {
		t.Fatalf("ExplainDecision orphan: %v", err)
	}
	if orphanExp.Rule != nil || len(orphanExp.Events) != 1 || orphanExp.Events[0].ID != "ev-orphan" {
		t.Fatalf("ExplainDecision orphan = %+v", orphanExp)
	}

	if _, err := backend.ExplainDecision(ctx, "   "); !protocol.IsValidationError(err) || err.Error() != "decision_id is required" {
		t.Fatalf("ExplainDecision blank error = %v, want decision_id is required", err)
	}
	_, err = backend.ExplainDecision(ctx, "missing")
	if err == nil || apperr.Code(err) != protocol.ErrCodeNotFound || err.Error() != "decision not found" {
		t.Fatalf("ExplainDecision missing error = %v code=%q", err, apperr.Code(err))
	}

	// CreateDraft maps the AI request to a pending draft and echoes a pointer.
	rule := aiBackendTestRule("rule-draft")
	ptr, err := backend.CreateDraft(ctx, ai.DraftRequest{Rule: rule, Summary: "draft summary"})
	if err != nil {
		t.Fatalf("CreateDraft: %v", err)
	}
	if ptr.ID == "" || ptr.Status != ai.DraftStatusPending || ptr.Summary != "draft summary" || ptr.Rule.ID != rule.ID {
		t.Fatalf("CreateDraft pointer = %+v", ptr)
	}
	storedDraft, err := st.GetAIDraft(ctx, ptr.ID)
	if err != nil {
		t.Fatalf("GetAIDraft: %v", err)
	}
	if storedDraft.Status != store.DraftStatusPending || storedDraft.CreatedBy != ai.DefaultDraftCreatedBy ||
		storedDraft.Summary != "draft summary" || storedDraft.Rule.ID != rule.ID ||
		storedDraft.ReviewedBy != "" || storedDraft.ReviewedAt != 0 || storedDraft.RuleID != "" || storedDraft.Replay != nil {
		t.Fatalf("stored draft = %+v", storedDraft)
	}

	// DryrunRule replays sample logs using the injected clock and rejects an
	// offline online-dryrun request.
	replay, err := backend.DryrunRule(ctx, ai.DryrunRequest{
		Rule:       rule,
		SampleLogs: []string{"Failed password for root from 203.0.113.50 port 22 ssh2"},
		MaxLines:   10,
	})
	if err != nil {
		t.Fatalf("DryrunRule sample logs: %v", err)
	}
	if replay.ScannedLines != 1 || replay.MatchCount != 1 || len(replay.Samples) != 1 || replay.Samples[0].TS != base+999 {
		t.Fatalf("DryrunRule sample result = %+v", replay)
	}
	if _, err := backend.DryrunRule(ctx, ai.DryrunRequest{Rule: rule, ServerID: "srv-1"}); !errors.Is(err, apperr.ErrAgentOffline) {
		t.Fatalf("DryrunRule offline error = %v, want ErrAgentOffline", err)
	}
}
