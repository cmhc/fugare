package application

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestQueryServiceListAuditMapsFilterAndDTO(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	base := int64(1_800_000_000_000)
	seed := []store.AuditEntry{
		{TS: base + 100, Actor: "alice", Action: "rule.create", TargetType: "rule", TargetID: "r1", Detail: "d1", RemoteIP: "192.0.2.1"},
		{TS: base + 200, Actor: "bob", Action: "rule.update", TargetType: "rule", TargetID: "r1", Detail: "d2", RemoteIP: "192.0.2.2"},
		{TS: base + 300, Actor: "alice", Action: "rule.update", TargetType: "rule", TargetID: "r2", Detail: "d3", RemoteIP: "192.0.2.3"},
		{TS: base + 400, Actor: "system", Action: "settings.update", TargetType: "settings", TargetID: "", Detail: "", RemoteIP: ""},
	}
	for _, entry := range seed {
		if _, err := st.AppendAudit(ctx, entry); err != nil {
			t.Fatalf("AppendAudit(%s): %v", entry.Action, err)
		}
	}
	q := NewQueryService(st)

	all, err := q.ListAudit(ctx, AuditFilter{})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(all) != len(seed) {
		t.Fatalf("ListAudit len = %d, want %d", len(all), len(seed))
	}
	wantActions := []string{"settings.update", "rule.update", "rule.update", "rule.create"}
	for i, e := range all {
		if e.Action != wantActions[i] {
			t.Fatalf("ListAudit[%d].Action = %q, want %q", i, e.Action, wantActions[i])
		}
	}
	if all[0].ID == 0 || all[0].TS != base+400 || all[0].Actor != "system" || all[0].Action != "settings.update" {
		t.Fatalf("ListAudit[0] = %+v", all[0])
	}
	if all[3].TargetType != "rule" || all[3].TargetID != "r1" || all[3].Detail != "d1" || all[3].RemoteIP != "192.0.2.1" {
		t.Fatalf("ListAudit[3] = %+v", all[3])
	}

	cases := []struct {
		name   string
		filter AuditFilter
		want   []string
	}{
		{"actor", AuditFilter{Actor: "alice"}, []string{"rule.update", "rule.create"}},
		{"action", AuditFilter{Action: "rule.update"}, []string{"rule.update", "rule.update"}},
		{"target", AuditFilter{TargetType: "rule", TargetID: "r1"}, []string{"rule.update", "rule.create"}},
		{"range", AuditFilter{SinceMS: base + 200, UntilMS: base + 300}, []string{"rule.update", "rule.update"}},
		{"pagination", AuditFilter{Limit: 2, Offset: 1}, []string{"rule.update", "rule.update"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := q.ListAudit(ctx, tc.filter)
			if err != nil {
				t.Fatalf("ListAudit: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ListAudit len = %d, want %d (%v)", len(got), len(tc.want), tc.want)
			}
			for i := range tc.want {
				if got[i].Action != tc.want[i] {
					t.Fatalf("ListAudit[%d].Action = %q, want %q", i, got[i].Action, tc.want[i])
				}
			}
			total, err := q.CountAudit(ctx, tc.filter)
			if err != nil {
				t.Fatalf("CountAudit: %v", err)
			}
			if tc.name == "pagination" {
				if total != int64(len(seed)) {
					t.Fatalf("CountAudit ignoring pagination = %d, want %d", total, len(seed))
				}
			} else if total != int64(len(tc.want)) {
				t.Fatalf("CountAudit = %d, want %d", total, len(tc.want))
			}
		})
	}
}

func TestQueryServiceOverviewMapsReadModel(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	now := int64(1_800_000_000_000)
	if _, err := st.InsertEvent(ctx, protocol.Event{
		ID: "ev-overview-1", ServerID: "srv-1", TS: now - 1000,
		Kind: protocol.KindRuleMatch, RuleID: "rule-overview", IP: "198.51.100.20",
		Scope: protocol.ScopeGlobal, Action: protocol.ActionBan, Reason: "overview",
		DecisionID: "dec-overview", BanSeconds: 300, ExpiresAt: now - 1000 + 300_000,
	}); err != nil {
		t.Fatalf("InsertEvent: %v", err)
	}
	q := NewQueryService(st)
	got, err := q.Overview(ctx, now)
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	if len(got.Events24h) != 24 {
		t.Fatalf("Events24h len = %d, want 24", len(got.Events24h))
	}
	var total int64
	for _, bucket := range got.Events24h {
		total += bucket.Count
	}
	if total != 1 {
		t.Fatalf("Events24h total = %d, want 1", total)
	}
	if len(got.TopSources) != 1 || got.TopSources[0].IP != "198.51.100.20" || got.TopSources[0].Count != 1 {
		t.Fatalf("TopSources = %+v, want 198.51.100.20 count 1", got.TopSources)
	}
}

func TestQueryServiceListEventsMapsFilter(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	base := int64(1_800_000_000_000)
	seed := []protocol.Event{
		{ID: "ev-1", ServerID: "srv-1", TS: base + 100, Kind: protocol.KindBanRemoved, RuleID: "rule-1", IP: "203.0.113.10", Scope: protocol.ScopeLocal, Action: protocol.ActionUnban, Reason: "r1", Evidence: []protocol.Evidence{{TS: base + 99, Line: "line", Fields: map[string]string{"k": "v"}}}},
		{ID: "ev-2", ServerID: "srv-1", TS: base + 200, Kind: protocol.KindCircuitBreaker, RuleID: "rule-1", IP: "203.0.113.11", Scope: protocol.ScopeLocal, Action: protocol.ActionPause, Reason: "r2"},
		{ID: "ev-3", ServerID: "srv-2", TS: base + 300, Kind: protocol.KindBanRejectedWhitelist, RuleID: "rule-2", IP: "127.0.0.1", Scope: protocol.ScopeGlobal, Action: protocol.ActionPause, Reason: "r3"},
		{ID: "ev-4", ServerID: "srv-2", TS: base + 400, Kind: protocol.KindBanRemoved, RuleID: "rule-2", IP: "203.0.113.10", Scope: protocol.ScopeLocal, Action: protocol.ActionUnban, Reason: "r4"},
	}
	for _, ev := range seed {
		if _, err := st.InsertEvent(ctx, ev); err != nil {
			t.Fatalf("InsertEvent(%s): %v", ev.ID, err)
		}
	}
	q := NewQueryService(st)

	cases := []struct {
		name   string
		filter EventFilter
		want   []string
		total  int64
	}{
		{"all", EventFilter{}, []string{"ev-4", "ev-3", "ev-2", "ev-1"}, 4},
		{"server", EventFilter{ServerID: "srv-1"}, []string{"ev-2", "ev-1"}, 2},
		{"kind", EventFilter{Kind: protocol.KindBanRemoved}, []string{"ev-4", "ev-1"}, 2},
		{"rule", EventFilter{RuleID: "rule-2"}, []string{"ev-4", "ev-3"}, 2},
		{"ip", EventFilter{IP: "203.0.113.10"}, []string{"ev-4", "ev-1"}, 2},
		{"range", EventFilter{SinceMS: base + 200, UntilMS: base + 300}, []string{"ev-3", "ev-2"}, 2},
		{"pagination", EventFilter{Limit: 2, Offset: 1}, []string{"ev-3", "ev-2"}, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := q.ListEvents(ctx, tc.filter)
			if err != nil {
				t.Fatalf("ListEvents: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ListEvents len = %d, want %d", len(got), len(tc.want))
			}
			for i := range tc.want {
				if got[i].ID != tc.want[i] {
					t.Fatalf("ListEvents[%d].ID = %q, want %q", i, got[i].ID, tc.want[i])
				}
			}
			gotTotal, err := q.CountEvents(ctx, tc.filter)
			if err != nil {
				t.Fatalf("CountEvents: %v", err)
			}
			if gotTotal != tc.total {
				t.Fatalf("CountEvents = %d, want %d", gotTotal, tc.total)
			}
		})
	}

	detail, err := q.GetEvent(ctx, "ev-1")
	if err != nil {
		t.Fatalf("GetEvent: %v", err)
	}
	if detail.Kind != protocol.KindBanRemoved || len(detail.Evidence) != 1 || detail.Evidence[0].Fields["k"] != "v" {
		t.Fatalf("GetEvent = %+v", detail)
	}

	_, err = q.GetEvent(ctx, "missing")
	if err == nil {
		t.Fatal("GetEvent(missing) returned nil error")
	}
	if got := apperr.Code(err); got != protocol.ErrCodeNotFound {
		t.Fatalf("GetEvent(missing) code = %q, want %q", got, protocol.ErrCodeNotFound)
	}
	if err.Error() != "event not found" {
		t.Fatalf("GetEvent(missing) message = %q, want %q", err.Error(), "event not found")
	}
}

func TestQueryServiceListDecisionsMapsFilter(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	base := int64(1_800_000_000_000)
	newDecision := func(id, scope, serverID, ip, action, ruleID, status, source string, createdAt int64) protocol.Decision {
		return protocol.Decision{
			ID: id, Scope: scope, ServerID: serverID, IP: ip, Action: action, RuleID: ruleID,
			Reason: "test", DurationSeconds: 600, ExpiresAt: createdAt + 600_000,
			Status: status, Source: source, CreatedBy: "tester", CreatedAt: createdAt,
		}
	}
	seed := []protocol.Decision{
		newDecision("dec-1", protocol.ScopeGlobal, "", "203.0.113.1", protocol.ActionBan, "rule-1", protocol.StatusActive, protocol.SourceCenter, base+100),
		newDecision("dec-2", protocol.ScopeLocal, "srv-1", "203.0.113.2", protocol.ActionBan, "rule-1", protocol.StatusActive, protocol.SourceAgentRule, base+200),
		newDecision("dec-3", protocol.ScopeLocal, "srv-1", "203.0.113.3", protocol.ActionBan, "rule-2", protocol.StatusRemoved, protocol.SourceCenter, base+300),
		newDecision("dec-4", protocol.ScopeGlobal, "", "203.0.113.4", protocol.ActionUnban, "rule-2", protocol.StatusExpired, protocol.SourceAgentRule, base+400),
	}
	for _, d := range seed {
		if _, _, err := st.CreateDecision(ctx, d); err != nil {
			t.Fatalf("CreateDecision(%s): %v", d.ID, err)
		}
	}
	q := NewQueryService(st)

	cases := []struct {
		name   string
		filter DecisionFilter
		want   []string
		total  int64
	}{
		{"all", DecisionFilter{}, []string{"dec-4", "dec-3", "dec-2", "dec-1"}, 4},
		{"server", DecisionFilter{ServerID: "srv-1"}, []string{"dec-3", "dec-2"}, 2},
		{"scope", DecisionFilter{Scope: protocol.ScopeGlobal}, []string{"dec-4", "dec-1"}, 2},
		{"status", DecisionFilter{Status: protocol.StatusActive}, []string{"dec-2", "dec-1"}, 2},
		{"source", DecisionFilter{Source: protocol.SourceAgentRule}, []string{"dec-4", "dec-2"}, 2},
		{"action", DecisionFilter{Action: protocol.ActionUnban}, []string{"dec-4"}, 1},
		{"rule", DecisionFilter{RuleID: "rule-2"}, []string{"dec-4", "dec-3"}, 2},
		{"ip", DecisionFilter{IP: "203.0.113.1"}, []string{"dec-1"}, 1},
		{"mapped ip", DecisionFilter{IP: "::ffff:203.0.113.1"}, []string{"dec-1"}, 1},
		{"range", DecisionFilter{SinceMS: base + 200, UntilMS: base + 300}, []string{"dec-3", "dec-2"}, 2},
		{"pagination", DecisionFilter{Limit: 2, Offset: 1}, []string{"dec-3", "dec-2"}, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := q.ListDecisions(ctx, tc.filter)
			if err != nil {
				t.Fatalf("ListDecisions: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ListDecisions len = %d, want %d", len(got), len(tc.want))
			}
			for i := range tc.want {
				if got[i].ID != tc.want[i] {
					t.Fatalf("ListDecisions[%d].ID = %q, want %q", i, got[i].ID, tc.want[i])
				}
			}
			gotTotal, err := q.CountDecisions(ctx, tc.filter)
			if err != nil {
				t.Fatalf("CountDecisions: %v", err)
			}
			if gotTotal != tc.total {
				t.Fatalf("CountDecisions = %d, want %d", gotTotal, tc.total)
			}
		})
	}
}

func TestQueryServiceWithoutStoreReturnsInternal(t *testing.T) {
	ctx := context.Background()
	var q *QueryService
	if _, err := q.CountAudit(ctx, AuditFilter{}); apperr.Code(err) != protocol.ErrCodeInternal {
		t.Fatalf("CountAudit on nil service code = %q, want %q", apperr.Code(err), protocol.ErrCodeInternal)
	}
	if _, err := q.ListEvents(ctx, EventFilter{}); apperr.Code(err) != protocol.ErrCodeInternal {
		t.Fatalf("ListEvents on nil service code = %q, want %q", apperr.Code(err), protocol.ErrCodeInternal)
	}
}

func TestQueryServiceReadModelsMapStoreFields(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	q := NewQueryService(st)

	// Settings keep every exposed field and the LLM configured predicate.
	wantSettings := store.Settings{
		RetentionDays:     17,
		GlobalWhitelist:   []string{"203.0.113.0/24"},
		LLMBaseURL:        "https://llm.example/v1",
		LLMAPIKey:         "sk-test",
		LLMModel:          "model-a",
		LLMTimeoutSeconds: 45,
	}
	if err := st.PutSettings(ctx, wantSettings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
	gotSettings, err := q.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if gotSettings.RetentionDays != wantSettings.RetentionDays ||
		len(gotSettings.GlobalWhitelist) != 1 || gotSettings.GlobalWhitelist[0] != "203.0.113.0/24" ||
		gotSettings.LLMBaseURL != wantSettings.LLMBaseURL ||
		gotSettings.LLMAPIKey != wantSettings.LLMAPIKey ||
		gotSettings.LLMModel != wantSettings.LLMModel ||
		gotSettings.LLMTimeoutSeconds != wantSettings.LLMTimeoutSeconds ||
		!gotSettings.LLMConfigured() {
		t.Fatalf("GetSettings = %+v", gotSettings)
	}

	// Rule versions map every field.
	ruleSvc := NewRuleService(st, &fakePolicyPublisher{}, &recordingLogger{})
	createdRule, err := ruleSvc.Create(ctx, validCreateRuleInput("rule-read"))
	if err != nil {
		t.Fatalf("CreateRule: %v", err)
	}
	versions, err := q.ListRuleVersions(ctx, createdRule.ID)
	if err != nil {
		t.Fatalf("ListRuleVersions: %v", err)
	}
	if len(versions) != 1 || versions[0].RuleID != createdRule.ID || versions[0].Version != 1 ||
		versions[0].Rule.Name != createdRule.Name || versions[0].CreatedBy != ruleTestActor ||
		versions[0].CreatedAt <= 0 {
		t.Fatalf("ListRuleVersions = %+v", versions)
	}

	// Enrollment tokens and servers map every exposed field.
	issued, err := st.CreateEnrollmentToken(ctx, "admin", time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	token, err := q.GetEnrollmentToken(ctx, issued.ID)
	if err != nil {
		t.Fatalf("GetEnrollmentToken: %v", err)
	}
	if token.ID != issued.ID || token.CreatedBy != issued.CreatedBy ||
		token.CreatedAt != issued.CreatedAt || token.ExpiresAt != issued.ExpiresAt ||
		token.Status != issued.Status || token.UsedAt != 0 || token.RevokedAt != 0 {
		t.Fatalf("GetEnrollmentToken = %+v", token)
	}
	tokens, err := q.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].ID != issued.ID {
		t.Fatalf("ListEnrollmentTokens = %+v", tokens)
	}

	enrolled, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued.Token, Hostname: "host-read", Version: "1.2.3", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	server, err := q.GetServer(ctx, enrolled.Server.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if server.ID != enrolled.Server.ID || server.Hostname != "host-read" ||
		server.Version != "1.2.3" || server.OS != "linux" || server.Arch != "amd64" ||
		server.CreatedAt != enrolled.Server.CreatedAt {
		t.Fatalf("GetServer = %+v", server)
	}
	servers, err := q.ListServers(ctx)
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if len(servers) != 1 || servers[0].ID != enrolled.Server.ID {
		t.Fatalf("ListServers = %+v", servers)
	}
}

func TestQueryServiceOverviewReturnsApplicationModel(t *testing.T) {
	method, ok := reflect.TypeOf((*QueryService)(nil)).MethodByName("Overview")
	if !ok {
		t.Fatal("QueryService.Overview method not found")
	}
	out := method.Type.Out(0)
	if out.PkgPath() != reflect.TypeOf(Overview{}).PkgPath() {
		t.Fatalf("QueryService.Overview return type = %s.%s, want application.Overview", out.PkgPath(), out.Name())
	}

	got := toOverview(store.Overview{
		ServersTotal:  3,
		ServersOnline: 2,
		ActiveBans:    4,
		Events24h:     []store.HourlyEventCount{{Hour: 1000, Count: 5}},
		TopSources:    []store.TopSource{{IP: "203.0.113.7", Count: 6}},
	})
	if got.ServersTotal != 3 || got.ServersOnline != 2 || got.ActiveBans != 4 ||
		len(got.Events24h) != 1 || got.Events24h[0].Hour != 1000 || got.Events24h[0].Count != 5 ||
		len(got.TopSources) != 1 || got.TopSources[0].IP != "203.0.113.7" || got.TopSources[0].Count != 6 {
		t.Fatalf("toOverview = %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal overview: %v", err)
	}
	for _, key := range []string{"servers_total", "servers_online", "active_bans", "events_24h", "top_sources"} {
		if !strings.Contains(string(raw), `"`+key+`"`) {
			t.Fatalf("overview JSON missing %q: %s", key, raw)
		}
	}
}
