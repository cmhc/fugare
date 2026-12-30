package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func testEvent(id, serverID string, ts int64, kind, ip string) protocol.Event {
	ev := protocol.Event{
		ID:       id,
		ServerID: serverID,
		TS:       ts,
		Kind:     kind,
		RuleID:   "rule-1",
		IP:       ip,
		Scope:    protocol.ScopeLocal,
		Action:   protocol.ActionBan,
		Reason:   "test reason",
		Evidence: []protocol.Evidence{{
			TS:     ts,
			Line:   "Failed password for root from " + ip,
			Fields: map[string]string{"user": "root"},
		}},
	}
	if kind == protocol.KindRuleMatch {
		ev.DecisionID = "dec-" + id
		ev.BanSeconds = 300
		ev.ExpiresAt = ts + int64(ev.BanSeconds)*1000
	}
	return ev
}

func eventIDs(events []protocol.Event) []string {
	ids := make([]string, len(events))
	for i, ev := range events {
		ids[i] = ev.ID
	}
	return ids
}

func TestEventStore(t *testing.T) {
	ctx := context.Background()
	base := int64(1_800_000_000_000)

	t.Run("insert idempotent and get", func(t *testing.T) {
		st := newTestStore(t)

		ev := testEvent("ev-1", "srv-1", base+100, protocol.KindRuleMatch, "203.0.113.10")
		ev.Scope = protocol.ScopeGlobal
		ev.RuleID = "rule-1"
		ev.DecisionID = "dec-1"
		ev.BanSeconds = 600
		ev.ExpiresAt = ev.TS + 600*1000
		ev.Evidence = []protocol.Evidence{
			{TS: ev.TS - 1, Line: "line one", Fields: map[string]string{"user": "root"}},
			{TS: ev.TS, Line: "line two"}, // nil fields normalize to {}
		}

		created, err := st.InsertEvent(ctx, ev)
		if err != nil {
			t.Fatalf("InsertEvent: %v", err)
		}
		if !created {
			t.Fatal("first InsertEvent created = false, want true")
		}

		got, err := st.GetEvent(ctx, "ev-1")
		if err != nil {
			t.Fatalf("GetEvent: %v", err)
		}
		if got.ID != ev.ID || got.ServerID != ev.ServerID || got.TS != ev.TS ||
			got.Kind != ev.Kind || got.RuleID != ev.RuleID || got.IP != ev.IP ||
			got.Scope != ev.Scope || got.Action != ev.Action || got.Reason != ev.Reason ||
			got.DecisionID != ev.DecisionID || got.BanSeconds != ev.BanSeconds ||
			got.ExpiresAt != ev.ExpiresAt {
			t.Fatalf("GetEvent = %+v, want %+v", got, ev)
		}
		if len(got.Evidence) != 2 {
			t.Fatalf("evidence len = %d, want 2", len(got.Evidence))
		}
		if got.Evidence[0].Line != "line one" || got.Evidence[0].Fields["user"] != "root" {
			t.Fatalf("evidence[0] = %+v", got.Evidence[0])
		}
		if got.Evidence[1].Fields == nil {
			t.Fatal("evidence[1].Fields = nil, want empty map")
		}

		// Same ID with different content is ignored (idempotent by id).
		dup := ev
		dup.Reason = "different reason"
		dup.IP = "198.51.100.99"
		created, err = st.InsertEvent(ctx, dup)
		if err != nil {
			t.Fatalf("duplicate InsertEvent: %v", err)
		}
		if created {
			t.Fatal("duplicate InsertEvent created = true, want false")
		}
		got, err = st.GetEvent(ctx, "ev-1")
		if err != nil {
			t.Fatalf("GetEvent after duplicate: %v", err)
		}
		if got.Reason != ev.Reason || got.IP != ev.IP {
			t.Fatalf("duplicate insert overwrote event: %+v", got)
		}
		n, err := st.CountEvents(ctx, EventFilter{})
		if err != nil || n != 1 {
			t.Fatalf("CountEvents = %d, %v; want 1", n, err)
		}

		// Non-rule_match events do not require decision fields.
		pause := testEvent("ev-pause", "srv-1", base+200, protocol.KindCircuitBreaker, "203.0.113.20")
		pause.Action = protocol.ActionPause
		pause.Scope = protocol.ScopeGlobal
		pause.Evidence = nil
		if created, err := st.InsertEvent(ctx, pause); err != nil || !created {
			t.Fatalf("InsertEvent pause = %v, %v; want true, nil", created, err)
		}
		gotPause, err := st.GetEvent(ctx, "ev-pause")
		if err != nil {
			t.Fatalf("GetEvent pause: %v", err)
		}
		if gotPause.Action != protocol.ActionPause || gotPause.Kind != protocol.KindCircuitBreaker ||
			len(gotPause.Evidence) != 0 {
			t.Fatalf("pause event = %+v", gotPause)
		}

		// Missing event.
		if _, err := st.GetEvent(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("GetEvent missing error = %v, want sql.ErrNoRows", err)
		}
		if _, err := st.GetEvent(ctx, ""); err == nil {
			t.Fatal("expected error for empty event id")
		}
	})

	t.Run("validation", func(t *testing.T) {
		st := newTestStore(t)
		valid := testEvent("ev-valid", "srv-1", base+100, protocol.KindRuleMatch, "203.0.113.10")
		longLine := strings.Repeat("x", protocol.MaxEvidenceLineBytes+1)

		cases := []struct {
			name   string
			mutate func(*protocol.Event)
		}{
			{"empty id", func(ev *protocol.Event) { ev.ID = "" }},
			{"empty server", func(ev *protocol.Event) { ev.ServerID = "" }},
			{"zero ts", func(ev *protocol.Event) { ev.TS = 0 }},
			{"invalid kind", func(ev *protocol.Event) { ev.Kind = "unknown_kind" }},
			{"invalid ip", func(ev *protocol.Event) { ev.IP = "not-an-ip" }},
			{"missing reason", func(ev *protocol.Event) { ev.Reason = " " }},
			{"invalid scope", func(ev *protocol.Event) { ev.Scope = "cluster" }},
			{"invalid action", func(ev *protocol.Event) { ev.Action = "allow" }},
			{"rule_match ban missing decision", func(ev *protocol.Event) { ev.DecisionID = "" }},
			{"rule_match ban missing ban_seconds", func(ev *protocol.Event) {
				ev.BanSeconds = 0
				ev.ExpiresAt = ev.TS
			}},
			{"rule_match ban bad expires_at", func(ev *protocol.Event) { ev.ExpiresAt = ev.TS + 1 }},
			{"too much evidence", func(ev *protocol.Event) {
				ev.Evidence = []protocol.Evidence{{Line: "a"}, {Line: "b"}, {Line: "c"}, {Line: "d"}}
			}},
			{"long evidence line", func(ev *protocol.Event) {
				ev.Evidence = []protocol.Evidence{{Line: longLine}}
			}},
			{"negative evidence ts", func(ev *protocol.Event) {
				ev.Evidence = []protocol.Evidence{{TS: -1, Line: "x"}}
			}},
		}
		for i, tc := range cases {
			ev := valid
			ev.ID = "ev-bad-" + tc.name
			tc.mutate(&ev)
			created, err := st.InsertEvent(ctx, ev)
			if err == nil {
				t.Errorf("case %q: expected validation error (created=%v)", tc.name, created)
				continue
			}
			if created {
				t.Errorf("case %q: created = true on error", tc.name)
			}
			if !protocol.IsValidationError(err) {
				t.Errorf("case %q: error %v is not a protocol validation error", tc.name, err)
			}
			_ = i
		}
		n, err := st.CountEvents(ctx, EventFilter{})
		if err != nil || n != 0 {
			t.Fatalf("invalid events were stored: count = %d, %v", n, err)
		}
		if created, err := st.InsertEvent(ctx, valid); err != nil || !created {
			t.Fatalf("valid InsertEvent after failures = %v, %v; want true, nil", created, err)
		}
	})

	t.Run("insert tx rollback and commit", func(t *testing.T) {
		st := newTestStore(t)
		ev := testEvent("ev-tx", "srv-1", base+100, protocol.KindBanApplied, "203.0.113.30")

		txErr := errors.New("abort")
		err := st.WithTx(ctx, func(tx *Tx) error {
			created, err := tx.InsertEvent(ctx, ev)
			if err != nil {
				return err
			}
			if !created {
				t.Fatal("InsertEvent created = false, want true")
			}
			return txErr
		})
		if !errors.Is(err, txErr) {
			t.Fatalf("WithTx rollback error = %v, want %v", err, txErr)
		}
		if _, err := st.GetEvent(ctx, ev.ID); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("event survived rollback: err = %v", err)
		}

		err = st.WithTx(ctx, func(tx *Tx) error {
			created, err := tx.InsertEvent(ctx, ev)
			if err != nil {
				return err
			}
			if !created {
				t.Fatal("InsertEvent commit created = false, want true")
			}
			// Duplicate inside the same transaction is ignored.
			dup, err := tx.InsertEvent(ctx, ev)
			if err != nil {
				return err
			}
			if dup {
				t.Fatal("duplicate InsertEvent created = true, want false")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("WithTx commit: %v", err)
		}
		if _, err := st.GetEvent(ctx, ev.ID); err != nil {
			t.Fatalf("GetEvent after commit: %v", err)
		}
		var nilTx *Tx
		if _, err := nilTx.InsertEvent(ctx, ev); err == nil {
			t.Fatal("expected error for nil tx")
		}
	})

	t.Run("filters count and pagination", func(t *testing.T) {
		st := newTestStore(t)

		evA := testEvent("ev-a", "srv-1", base+100, protocol.KindRuleMatch, "203.0.113.10")
		evB := testEvent("ev-b", "srv-1", base+200, protocol.KindBanApplied, "203.0.113.10")
		evC := testEvent("ev-c", "srv-2", base+300, protocol.KindRuleMatch, "203.0.113.20")
		evC.RuleID = "rule-2"
		evD := testEvent("ev-d", "srv-1", base+400, protocol.KindCircuitBreaker, "203.0.113.30")
		evD.Action = protocol.ActionPause
		evD.Scope = protocol.ScopeGlobal
		evE := testEvent("ev-e", "srv-2", base+500, protocol.KindBanExpired, "203.0.113.20")
		evE.RuleID = "rule-2"
		evE.Action = protocol.ActionUnban
		evE.DecisionID = "dec-ev-e"
		evF := testEvent("ev-f", "srv-1", base+300, protocol.KindRuleMatch, "203.0.113.10")

		for _, ev := range []protocol.Event{evA, evB, evC, evD, evE, evF} {
			if created, err := st.InsertEvent(ctx, ev); err != nil || !created {
				t.Fatalf("seed InsertEvent %s = %v, %v", ev.ID, created, err)
			}
		}

		all, err := st.ListEvents(ctx, EventFilter{})
		if err != nil {
			t.Fatalf("ListEvents all: %v", err)
		}
		wantAll := []string{"ev-e", "ev-d", "ev-f", "ev-c", "ev-b", "ev-a"}
		if got := eventIDs(all); !reflect.DeepEqual(got, wantAll) {
			t.Fatalf("ListEvents all ids = %v, want %v", got, wantAll)
		}

		filters := []struct {
			name   string
			filter EventFilter
			want   []string
		}{
			{"server", EventFilter{ServerID: "srv-1"}, []string{"ev-d", "ev-f", "ev-b", "ev-a"}},
			{"kind", EventFilter{Kind: protocol.KindRuleMatch}, []string{"ev-f", "ev-c", "ev-a"}},
			{"rule", EventFilter{RuleID: "rule-2"}, []string{"ev-e", "ev-c"}},
			{"ip", EventFilter{IP: "203.0.113.10"}, []string{"ev-f", "ev-b", "ev-a"}},
			{"time inclusive", EventFilter{SinceMS: base + 300, UntilMS: base + 400}, []string{"ev-d", "ev-f", "ev-c"}},
			{"since only", EventFilter{SinceMS: base + 400}, []string{"ev-e", "ev-d"}},
			{"until only", EventFilter{UntilMS: base + 200}, []string{"ev-b", "ev-a"}},
			{"combined", EventFilter{ServerID: "srv-2", Kind: protocol.KindRuleMatch}, []string{"ev-c"}},
			{"attacker only", EventFilter{IP: "203.0.113.20", Kind: protocol.KindBanExpired}, []string{"ev-e"}},
			{"no match", EventFilter{Kind: protocol.KindBanRemoved}, []string{}},
		}
		for _, tc := range filters {
			got, err := st.ListEvents(ctx, tc.filter)
			if err != nil {
				t.Fatalf("ListEvents %s: %v", tc.name, err)
			}
			if got == nil {
				t.Fatalf("ListEvents %s returned nil slice", tc.name)
			}
			if ids := eventIDs(got); !reflect.DeepEqual(ids, tc.want) {
				t.Errorf("ListEvents %s ids = %v, want %v", tc.name, ids, tc.want)
			}
			tc.filter.Limit = 1
			tc.filter.Offset = 0
			count, err := st.CountEvents(ctx, tc.filter)
			if err != nil {
				t.Fatalf("CountEvents %s: %v", tc.name, err)
			}
			if count != int64(len(tc.want)) {
				t.Errorf("CountEvents %s = %d, want %d", tc.name, count, len(tc.want))
			}
		}

		page1, err := st.ListEvents(ctx, EventFilter{Limit: 2, Offset: 0})
		if err != nil || !reflect.DeepEqual(eventIDs(page1), []string{"ev-e", "ev-d"}) {
			t.Fatalf("page1 = %v, %v", eventIDs(page1), err)
		}
		page2, err := st.ListEvents(ctx, EventFilter{Limit: 2, Offset: 2})
		if err != nil || !reflect.DeepEqual(eventIDs(page2), []string{"ev-f", "ev-c"}) {
			t.Fatalf("page2 = %v, %v", eventIDs(page2), err)
		}
		page3, err := st.ListEvents(ctx, EventFilter{Limit: 2, Offset: 4})
		if err != nil || !reflect.DeepEqual(eventIDs(page3), []string{"ev-b", "ev-a"}) {
			t.Fatalf("page3 = %v, %v", eventIDs(page3), err)
		}
		empty, err := st.ListEvents(ctx, EventFilter{Limit: 2, Offset: 99})
		if err != nil || empty == nil || len(empty) != 0 {
			t.Fatalf("offset past end = %#v, %v; want empty non-nil", empty, err)
		}
		total, err := st.CountEvents(ctx, EventFilter{Limit: 1, Offset: 50})
		if err != nil || total != 6 {
			t.Fatalf("CountEvents ignoring pagination = %d, %v; want 6", total, err)
		}
	})

	t.Run("limit defaults and cap", func(t *testing.T) {
		st := newTestStore(t)
		err := st.WithTx(ctx, func(tx *Tx) error {
			for i := 0; i < 210; i++ {
				ev := testEvent(fmt.Sprintf("bulk-%03d", i), "srv-1", base+int64(i)+1, protocol.KindBanApplied, "203.0.113.10")
				if _, err := tx.InsertEvent(ctx, ev); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("seed bulk events: %v", err)
		}
		def, err := st.ListEvents(ctx, EventFilter{})
		if err != nil || len(def) != DefaultEventLimit {
			t.Fatalf("default limit len = %d, %v; want %d", len(def), err, DefaultEventLimit)
		}
		capped, err := st.ListEvents(ctx, EventFilter{Limit: 1000})
		if err != nil || len(capped) != MaxEventLimit {
			t.Fatalf("capped limit len = %d, %v; want %d", len(capped), err, MaxEventLimit)
		}
		neg, err := st.ListEvents(ctx, EventFilter{Limit: -1, Offset: -5})
		if err != nil || len(neg) != DefaultEventLimit {
			t.Fatalf("negative limit/offset len = %d, %v; want %d", len(neg), err, DefaultEventLimit)
		}
		if neg[0].ID != def[0].ID {
			t.Fatalf("negative offset changed first event: %q vs %q", neg[0].ID, def[0].ID)
		}
	})
}

func TestEventOverview(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	hourStart := int64(1_800_000_000_000)
	hourStart -= hourStart % msPerHour
	now := hourStart + 30*60*1000
	windowStart := hourStart - int64(OverviewHours-1)*msPerHour

	t.Run("empty store", func(t *testing.T) {
		ov, err := st.Overview(ctx, now)
		if err != nil {
			t.Fatalf("Overview empty: %v", err)
		}
		if ov.ServersTotal != 0 || ov.ServersOnline != 0 || ov.ActiveBans != 0 {
			t.Fatalf("empty overview totals = %+v", ov)
		}
		if len(ov.Events24h) != OverviewHours {
			t.Fatalf("events_24h len = %d, want %d", len(ov.Events24h), OverviewHours)
		}
		for i, bucket := range ov.Events24h {
			wantHour := windowStart + int64(i)*msPerHour
			if bucket.Hour != wantHour || bucket.Count != 0 {
				t.Errorf("events_24h[%d] = %+v, want hour %d count 0", i, bucket, wantHour)
			}
		}
		if ov.TopSources == nil || len(ov.TopSources) != 0 {
			t.Fatalf("top_sources = %#v, want empty non-nil", ov.TopSources)
		}
		if _, err := st.Overview(ctx, 0); err == nil {
			t.Fatal("expected error for non-positive now")
		}
	})

	t.Run("aggregates servers decisions events and sources", func(t *testing.T) {
		// Servers: 3 total, 2 online.
		for i, s := range []struct {
			id     string
			online int
		}{{"srv-1", 1}, {"srv-2", 1}, {"srv-3", 0}} {
			if _, err := st.db.ExecContext(ctx,
				`INSERT INTO servers (id, hostname, agent_token_hash, online, created_at)
				 VALUES (?, ?, ?, ?, ?)`,
				s.id, "host-"+s.id, "hash-"+s.id, s.online, hourStart+int64(i)); err != nil {
				t.Fatalf("insert server %s: %v", s.id, err)
			}
		}

		// Decisions: only active, unexpired bans count, distinct by IP.
		decisions := []struct {
			id        string
			scope     string
			serverID  string
			ip        string
			action    string
			expiresAt int64
			status    string
		}{
			{"d1", protocol.ScopeGlobal, "", "198.51.100.1", protocol.ActionBan, now + 60_000, protocol.StatusActive},
			{"d2", protocol.ScopeLocal, "srv-1", "198.51.100.1", protocol.ActionBan, now + 120_000, protocol.StatusActive},
			{"d3", protocol.ScopeLocal, "srv-1", "198.51.100.2", protocol.ActionBan, now, protocol.StatusActive},
			{"d4", protocol.ScopeGlobal, "", "198.51.100.3", protocol.ActionBan, now + 60_000, protocol.StatusRemoved},
			{"d5", protocol.ScopeGlobal, "", "198.51.100.4", protocol.ActionUnban, now + 60_000, protocol.StatusActive},
			{"d6", protocol.ScopeGlobal, "", "198.51.100.5", protocol.ActionBan, now + 60_000, protocol.StatusActive},
			{"d7", protocol.ScopeGlobal, "", "198.51.100.6", protocol.ActionBan, now + 60_000, protocol.StatusExpired},
		}
		for _, d := range decisions {
			if _, err := st.db.ExecContext(ctx,
				`INSERT INTO decisions (id, scope, server_id, ip, action, rule_id, reason,
					duration_seconds, expires_at, status, source, created_by, created_at)
				 VALUES (?, ?, ?, ?, ?, '', 'test', 3600, ?, ?, 'center', 'admin', ?)`,
				d.id, d.scope, d.serverID, d.ip, d.action, d.expiresAt, d.status, hourStart-1000); err != nil {
				t.Fatalf("insert decision %s: %v", d.id, err)
			}
		}

		// Events: 9 inside [windowStart, now], 2 outside.
		events := []protocol.Event{
			testEvent("ov-0", "srv-1", windowStart, protocol.KindRuleMatch, "203.0.113.1"),
			testEvent("ov-old", "srv-1", windowStart-1, protocol.KindRuleMatch, "203.0.113.9"),
			testEvent("ov-4a", "srv-1", hourStart-2*msPerHour, protocol.KindRuleMatch, "203.0.113.4"),
			testEvent("ov-4b", "srv-1", hourStart-2*msPerHour+1000, protocol.KindRuleMatch, "203.0.113.4"),
			testEvent("ov-5", "srv-2", hourStart-2*msPerHour+2000, protocol.KindRuleMatch, "203.0.113.5"),
			testEvent("ov-6", "srv-2", hourStart-2*msPerHour+3000, protocol.KindRuleMatch, "203.0.113.6"),
			testEvent("ov-2", "srv-1", hourStart-msPerHour, protocol.KindRuleMatch, "203.0.113.2"),
			testEvent("ov-3", "srv-2", hourStart-msPerHour+1000, protocol.KindRuleMatch, "203.0.113.3"),
			testEvent("ov-1a", "srv-1", hourStart, protocol.KindRuleMatch, "203.0.113.1"),
			testEvent("ov-1b", "srv-2", now, protocol.KindRuleMatch, "203.0.113.1"),
			testEvent("ov-future", "srv-2", now+1, protocol.KindRuleMatch, "203.0.113.8"),
		}
		for _, ev := range events {
			if created, err := st.InsertEvent(ctx, ev); err != nil || !created {
				t.Fatalf("insert event %s = %v, %v", ev.ID, created, err)
			}
		}

		ov, err := st.Overview(ctx, now)
		if err != nil {
			t.Fatalf("Overview: %v", err)
		}
		if ov.ServersTotal != 3 || ov.ServersOnline != 2 {
			t.Errorf("servers = total %d online %d, want 3/2", ov.ServersTotal, ov.ServersOnline)
		}
		if ov.ActiveBans != 2 {
			t.Errorf("active_bans = %d, want 2", ov.ActiveBans)
		}

		if len(ov.Events24h) != OverviewHours {
			t.Fatalf("events_24h len = %d, want %d", len(ov.Events24h), OverviewHours)
		}
		wantCounts := make(map[int64]int64)
		wantCounts[windowStart] = 1
		wantCounts[hourStart-2*msPerHour] = 4
		wantCounts[hourStart-msPerHour] = 2
		wantCounts[hourStart] = 2
		var sum int64
		for i, bucket := range ov.Events24h {
			wantHour := windowStart + int64(i)*msPerHour
			wantCount := wantCounts[wantHour]
			if bucket.Hour != wantHour {
				t.Errorf("events_24h[%d].hour = %d, want %d", i, bucket.Hour, wantHour)
			}
			if bucket.Count != wantCount {
				t.Errorf("events_24h[%d] (hour %d) count = %d, want %d", i, bucket.Hour, bucket.Count, wantCount)
			}
			sum += bucket.Count
		}
		if sum != 9 {
			t.Errorf("events_24h total = %d, want 9", sum)
		}

		wantTop := []TopSource{
			{IP: "203.0.113.1", Count: 3},
			{IP: "203.0.113.4", Count: 2},
			{IP: "203.0.113.2", Count: 1},
			{IP: "203.0.113.3", Count: 1},
			{IP: "203.0.113.5", Count: 1},
		}
		if !reflect.DeepEqual(ov.TopSources, wantTop) {
			t.Errorf("top_sources = %+v, want %+v", ov.TopSources, wantTop)
		}

		// Advancing now past the window drops old events from the series.
		later := now + 48*msPerHour
		ovLater, err := st.Overview(ctx, later)
		if err != nil {
			t.Fatalf("Overview later: %v", err)
		}
		var laterSum int64
		for _, bucket := range ovLater.Events24h {
			laterSum += bucket.Count
		}
		if laterSum != 0 || len(ovLater.TopSources) != 0 {
			t.Errorf("later overview = %+v, want empty events", ovLater)
		}
	})
}

func testRule(id string) protocol.Rule {
	return protocol.Rule{
		ID:               id,
		Name:             "SSH brute force",
		Enabled:          false,
		Version:          0,
		Parser:           protocol.ParserSSHD,
		Conditions:       []protocol.Condition{{Field: "action", Operator: protocol.OperatorEq, Value: "failed"}},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            protocol.ScopeLocal,
		MaxBansPerMinute: 10,
	}
}

func draftIDs(drafts []AIDraft) []string {
	ids := make([]string, len(drafts))
	for i, d := range drafts {
		ids[i] = d.ID
	}
	return ids
}

func TestAIDraftStore(t *testing.T) {
	ctx := context.Background()
	base := int64(1_800_000_000_000)

	t.Run("create pending and validation", func(t *testing.T) {
		st := newTestStore(t)

		created, err := st.CreateAIDraft(ctx, AIDraft{
			Rule:      testRule("draft-rule-1"),
			Summary:   "block ssh brute force",
			CreatedBy: "ai",
			CreatedAt: base + 100,
		})
		if err != nil {
			t.Fatalf("CreateAIDraft: %v", err)
		}
		if len(created.ID) != 32 {
			t.Fatalf("generated draft id = %q, want 32 hex chars", created.ID)
		}
		if created.Status != DraftStatusPending {
			t.Fatalf("status = %q, want %q", created.Status, DraftStatusPending)
		}
		if created.CreatedAt != base+100 || created.CreatedBy != "ai" || created.Summary != "block ssh brute force" {
			t.Fatalf("created draft = %+v", created)
		}
		if created.ReviewedBy != "" || created.ReviewedAt != 0 || created.RuleID != "" || created.Replay != nil {
			t.Fatalf("new draft has review/replay state: %+v", created)
		}

		got, err := st.GetAIDraft(ctx, created.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if !reflect.DeepEqual(got, created) {
			t.Fatalf("GetAIDraft = %+v, want %+v", got, created)
		}

		// Explicit ID, auto created_at, prepopulated review state cleared.
		explicit, err := st.CreateAIDraft(ctx, AIDraft{
			ID:         "draft-explicit",
			Status:     DraftStatusPending,
			Rule:       testRule("draft-rule-2"),
			Summary:    "explicit",
			CreatedBy:  "tester",
			ReviewedBy: "should-clear",
			ReviewedAt: 123,
			RuleID:     "should-clear",
			Replay:     &DraftReplay{ScannedLines: 1},
		})
		if err != nil {
			t.Fatalf("CreateAIDraft explicit: %v", err)
		}
		if explicit.ID != "draft-explicit" || explicit.CreatedAt <= 0 {
			t.Fatalf("explicit draft = %+v", explicit)
		}
		if explicit.Status != DraftStatusPending || explicit.ReviewedBy != "" ||
			explicit.ReviewedAt != 0 || explicit.RuleID != "" || explicit.Replay != nil {
			t.Fatalf("explicit draft review state not cleared: %+v", explicit)
		}

		// Invalid creations.
		bad := []AIDraft{
			{ID: "bad-status-approved", Status: DraftStatusApproved, Rule: testRule("r1"), CreatedBy: "ai", CreatedAt: base},
			{ID: "bad-status-rejected", Status: DraftStatusRejected, Rule: testRule("r1"), CreatedBy: "ai", CreatedAt: base},
			{ID: "bad-status-unknown", Status: "published", Rule: testRule("r1"), CreatedBy: "ai", CreatedAt: base},
			{ID: "bad-no-creator", Rule: testRule("r1"), CreatedAt: base},
			{ID: "bad-neg-created", Rule: testRule("r1"), CreatedBy: "ai", CreatedAt: -1},
			{ID: "bad-invalid-rule", Rule: protocol.Rule{}, CreatedBy: "ai", CreatedAt: base},
			{ID: "bad-rule-threshold", Rule: func() protocol.Rule { r := testRule("r2"); r.Threshold = 0; return r }(), CreatedBy: "ai", CreatedAt: base},
			{ID: created.ID, Rule: testRule("r3"), CreatedBy: "ai", CreatedAt: base},
		}
		for _, d := range bad {
			if _, err := st.CreateAIDraft(ctx, d); err == nil {
				t.Errorf("CreateAIDraft %s: expected error", d.ID)
			}
		}
		list, err := st.ListAIDrafts(ctx, AIDraftFilter{})
		if err != nil || len(list) != 2 {
			t.Fatalf("ListAIDrafts after invalid creates = %d, %v; want 2", len(list), err)
		}

		if _, err := st.GetAIDraft(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("GetAIDraft missing error = %v, want sql.ErrNoRows", err)
		}
		if _, err := st.GetAIDraft(ctx, ""); err == nil {
			t.Fatal("expected error for empty draft id")
		}
	})

	t.Run("list filter and pagination", func(t *testing.T) {
		st := newTestStore(t)
		seed := []struct {
			id        string
			createdAt int64
		}{
			{"d-1", base + 100},
			{"d-2", base + 200},
			{"d-3", base + 300},
			{"d-4", base + 300},
		}
		for _, s := range seed {
			if _, err := st.CreateAIDraft(ctx, AIDraft{
				ID: s.id, Rule: testRule("rule-" + s.id), CreatedBy: "ai", CreatedAt: s.createdAt,
			}); err != nil {
				t.Fatalf("CreateAIDraft %s: %v", s.id, err)
			}
		}
		if _, err := st.ApproveAIDraft(ctx, "d-2", "admin", "", base+500); err != nil {
			t.Fatalf("approve d-2: %v", err)
		}
		if _, err := st.RejectAIDraft(ctx, "d-1", "admin", base+600); err != nil {
			t.Fatalf("reject d-1: %v", err)
		}

		all, err := st.ListAIDrafts(ctx, AIDraftFilter{})
		if err != nil {
			t.Fatalf("ListAIDrafts all: %v", err)
		}
		wantAll := []string{"d-4", "d-3", "d-2", "d-1"}
		if got := draftIDs(all); !reflect.DeepEqual(got, wantAll) {
			t.Fatalf("ListAIDrafts all = %v, want %v", got, wantAll)
		}

		pending, err := st.ListAIDrafts(ctx, AIDraftFilter{Status: DraftStatusPending})
		if err != nil || !reflect.DeepEqual(draftIDs(pending), []string{"d-4", "d-3"}) {
			t.Fatalf("pending drafts = %v, %v", draftIDs(pending), err)
		}
		approved, err := st.ListAIDrafts(ctx, AIDraftFilter{Status: DraftStatusApproved})
		if err != nil || !reflect.DeepEqual(draftIDs(approved), []string{"d-2"}) {
			t.Fatalf("approved drafts = %v, %v", draftIDs(approved), err)
		}
		rejected, err := st.ListAIDrafts(ctx, AIDraftFilter{Status: DraftStatusRejected})
		if err != nil || !reflect.DeepEqual(draftIDs(rejected), []string{"d-1"}) {
			t.Fatalf("rejected drafts = %v, %v", draftIDs(rejected), err)
		}
		if _, err := st.ListAIDrafts(ctx, AIDraftFilter{Status: "bogus"}); err == nil {
			t.Fatal("expected error for invalid status filter")
		}

		page1, err := st.ListAIDrafts(ctx, AIDraftFilter{Limit: 2, Offset: 0})
		if err != nil || !reflect.DeepEqual(draftIDs(page1), []string{"d-4", "d-3"}) {
			t.Fatalf("draft page1 = %v, %v", draftIDs(page1), err)
		}
		page2, err := st.ListAIDrafts(ctx, AIDraftFilter{Limit: 2, Offset: 2})
		if err != nil || !reflect.DeepEqual(draftIDs(page2), []string{"d-2", "d-1"}) {
			t.Fatalf("draft page2 = %v, %v", draftIDs(page2), err)
		}
		empty, err := st.ListAIDrafts(ctx, AIDraftFilter{Offset: 50})
		if err != nil || empty == nil || len(empty) != 0 {
			t.Fatalf("draft list past end = %#v, %v; want empty non-nil", empty, err)
		}
	})

	t.Run("replay persistence", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.CreateAIDraft(ctx, AIDraft{
			ID: "draft-replay", Rule: testRule("rule-replay"), Summary: "replay", CreatedBy: "ai", CreatedAt: base,
		}); err != nil {
			t.Fatalf("create draft: %v", err)
		}

		replay := DraftReplay{
			ScannedLines: 120,
			MatchCount:   3,
			SampleIPs:    []string{"203.0.113.7", "2001:db8::1"},
			Samples: []protocol.Evidence{
				{TS: base + 1, Line: "Failed password for root", Fields: map[string]string{"user": "root"}},
				{TS: base + 2, Line: "Failed password for admin"},
			},
		}
		saved, err := st.SaveDraftReplay(ctx, "draft-replay", replay)
		if err != nil {
			t.Fatalf("SaveDraftReplay: %v", err)
		}
		if saved.Status != DraftStatusPending || saved.Replay == nil {
			t.Fatalf("saved draft = %+v", saved)
		}
		if saved.Replay.ReplayedAt <= 0 {
			t.Fatalf("replayed_at = %d, want positive", saved.Replay.ReplayedAt)
		}
		if saved.Replay.ScannedLines != 120 || saved.Replay.MatchCount != 3 ||
			!reflect.DeepEqual(saved.Replay.SampleIPs, replay.SampleIPs) ||
			len(saved.Replay.Samples) != 2 ||
			saved.Replay.Samples[1].Fields == nil {
			t.Fatalf("saved replay = %+v", saved.Replay)
		}

		got, err := st.GetAIDraft(ctx, "draft-replay")
		if err != nil {
			t.Fatalf("GetAIDraft after replay: %v", err)
		}
		if !reflect.DeepEqual(got, saved) {
			t.Fatalf("GetAIDraft = %+v, want %+v", got, saved)
		}

		// Second replay overwrites the stored result.
		saved2, err := st.SaveDraftReplay(ctx, "draft-replay", DraftReplay{
			ScannedLines: 10, MatchCount: 0, ReplayedAt: base + 999,
		})
		if err != nil {
			t.Fatalf("SaveDraftReplay overwrite: %v", err)
		}
		if saved2.Replay.ScannedLines != 10 || saved2.Replay.ReplayedAt != base+999 ||
			saved2.Replay.SampleIPs == nil || len(saved2.Replay.SampleIPs) != 0 ||
			saved2.Replay.Samples == nil || len(saved2.Replay.Samples) != 0 {
			t.Fatalf("overwritten replay = %+v", saved2.Replay)
		}

		// Invalid replays are rejected without changing stored content.
		longLine := strings.Repeat("y", protocol.MaxEvidenceLineBytes+1)
		badReplays := []DraftReplay{
			{ScannedLines: -1},
			{MatchCount: -1},
			{ReplayedAt: -1},
			{SampleIPs: []string{"not-an-ip"}},
			{Samples: []protocol.Evidence{{Line: longLine}}},
			{Samples: []protocol.Evidence{{TS: -1, Line: "x"}}},
		}
		for i, r := range badReplays {
			if _, err := st.SaveDraftReplay(ctx, "draft-replay", r); err == nil {
				t.Errorf("bad replay %d: expected error", i)
			}
		}
		afterBad, err := st.GetAIDraft(ctx, "draft-replay")
		if err != nil {
			t.Fatalf("GetAIDraft after bad replays: %v", err)
		}
		if !reflect.DeepEqual(afterBad, saved2) {
			t.Fatalf("bad replay changed draft: %+v, want %+v", afterBad, saved2)
		}

		if _, err := st.SaveDraftReplay(ctx, "missing", DraftReplay{}); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("SaveDraftReplay missing error = %v, want sql.ErrNoRows", err)
		}
		if _, err := st.SaveDraftReplay(ctx, "", DraftReplay{}); err == nil {
			t.Fatal("expected error for empty draft id")
		}
	})

	t.Run("approve and reject transitions", func(t *testing.T) {
		st := newTestStore(t)

		for _, id := range []string{"flow-approve-default", "flow-approve-explicit", "flow-reject"} {
			if _, err := st.CreateAIDraft(ctx, AIDraft{
				ID: id, Rule: testRule("rule-" + id), CreatedBy: "ai", CreatedAt: base,
			}); err != nil {
				t.Fatalf("create %s: %v", id, err)
			}
		}
		if _, err := st.SaveDraftReplay(ctx, "flow-approve-default", DraftReplay{ScannedLines: 5, MatchCount: 1}); err != nil {
			t.Fatalf("save replay: %v", err)
		}

		approved, err := st.ApproveAIDraft(ctx, "flow-approve-default", "admin", "", base+700)
		if err != nil {
			t.Fatalf("ApproveAIDraft default rule id: %v", err)
		}
		if approved.Status != DraftStatusApproved || approved.ReviewedBy != "admin" ||
			approved.ReviewedAt != base+700 || approved.RuleID != "rule-flow-approve-default" ||
			approved.Replay == nil || approved.Replay.MatchCount != 1 {
			t.Fatalf("approved draft = %+v", approved)
		}
		got, err := st.GetAIDraft(ctx, "flow-approve-default")
		if err != nil || !reflect.DeepEqual(got, approved) {
			t.Fatalf("GetAIDraft approved = %+v, %v; want %+v", got, err, approved)
		}

		approved2, err := st.ApproveAIDraft(ctx, "flow-approve-explicit", "admin2", "rule-created-99", 0)
		if err != nil {
			t.Fatalf("ApproveAIDraft explicit rule id: %v", err)
		}
		if approved2.RuleID != "rule-created-99" || approved2.ReviewedBy != "admin2" || approved2.ReviewedAt <= 0 {
			t.Fatalf("approved2 draft = %+v", approved2)
		}

		rejected, err := st.RejectAIDraft(ctx, "flow-reject", "admin", base+800)
		if err != nil {
			t.Fatalf("RejectAIDraft: %v", err)
		}
		if rejected.Status != DraftStatusRejected || rejected.ReviewedBy != "admin" ||
			rejected.ReviewedAt != base+800 || rejected.RuleID != "" {
			t.Fatalf("rejected draft = %+v", rejected)
		}
		gotRejected, err := st.GetAIDraft(ctx, "flow-reject")
		if err != nil || !reflect.DeepEqual(gotRejected, rejected) {
			t.Fatalf("GetAIDraft rejected = %+v, %v; want %+v", gotRejected, err, rejected)
		}

		// Terminal statuses reject every further transition.
		if _, err := st.ApproveAIDraft(ctx, "flow-approve-default", "admin", "", base+900); !errors.Is(err, ErrDraftNotPending) {
			t.Errorf("re-approve error = %v, want ErrDraftNotPending", err)
		}
		if _, err := st.RejectAIDraft(ctx, "flow-approve-default", "admin", base+900); !errors.Is(err, ErrDraftNotPending) {
			t.Errorf("reject approved error = %v, want ErrDraftNotPending", err)
		}
		if _, err := st.SaveDraftReplay(ctx, "flow-approve-default", DraftReplay{}); !errors.Is(err, ErrDraftNotPending) {
			t.Errorf("replay approved error = %v, want ErrDraftNotPending", err)
		}
		if _, err := st.ApproveAIDraft(ctx, "flow-reject", "admin", "", base+900); !errors.Is(err, ErrDraftNotPending) {
			t.Errorf("approve rejected error = %v, want ErrDraftNotPending", err)
		}
		if _, err := st.RejectAIDraft(ctx, "flow-reject", "admin", base+900); !errors.Is(err, ErrDraftNotPending) {
			t.Errorf("re-reject error = %v, want ErrDraftNotPending", err)
		}
		if _, err := st.SaveDraftReplay(ctx, "flow-reject", DraftReplay{}); !errors.Is(err, ErrDraftNotPending) {
			t.Errorf("replay rejected error = %v, want ErrDraftNotPending", err)
		}

		// Validation and missing drafts.
		if _, err := st.ApproveAIDraft(ctx, "", "admin", "", 0); err == nil {
			t.Error("expected error for empty draft id on approve")
		}
		if _, err := st.ApproveAIDraft(ctx, "missing", "admin", "", 0); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("approve missing error = %v, want sql.ErrNoRows", err)
		}
		if _, err := st.ApproveAIDraft(ctx, "flow-approve-default", "", "", 0); err == nil {
			t.Error("expected error for empty reviewer on approve")
		}
		if _, err := st.ApproveAIDraft(ctx, "flow-approve-default", "admin", "", -1); err == nil {
			t.Error("expected error for negative reviewed_at on approve")
		}
		if _, err := st.RejectAIDraft(ctx, "", "admin", 0); err == nil {
			t.Error("expected error for empty draft id on reject")
		}
		if _, err := st.RejectAIDraft(ctx, "missing", "admin", 0); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("reject missing error = %v, want sql.ErrNoRows", err)
		}
		if _, err := st.RejectAIDraft(ctx, "flow-reject", "", 0); err == nil {
			t.Error("expected error for empty reviewer on reject")
		}
		if _, err := st.RejectAIDraft(ctx, "flow-reject", "admin", -1); err == nil {
			t.Error("expected error for negative reviewed_at on reject")
		}

		counts := map[string]int{}
		list, err := st.ListAIDrafts(ctx, AIDraftFilter{})
		if err != nil {
			t.Fatalf("ListAIDrafts final: %v", err)
		}
		for _, d := range list {
			counts[d.Status]++
		}
		if counts[DraftStatusApproved] != 2 || counts[DraftStatusRejected] != 1 || counts[DraftStatusPending] != 0 {
			t.Fatalf("final draft status counts = %v", counts)
		}
	})
}
