package application

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/ai"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestAIDraftServiceCreateListGet(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	now := int64(1_700_200_000_000)
	svc := NewAIDraftService(st, AIDraftServiceOptions{Now: func() int64 { return now }})

	rule := aiBackendTestRule("rule-draft-create")
	created, err := svc.CreateDraft(ctx, CreateAIDraftInput{
		Rule:      rule,
		Summary:   "review ssh brute force",
		CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateDraft: %v", err)
	}
	if created.ID == "" || created.Status != store.DraftStatusPending ||
		created.CreatedBy != "admin" || created.Summary != "review ssh brute force" ||
		!reflect.DeepEqual(created.Rule, rule) || created.CreatedAt <= 0 ||
		created.ReviewedBy != "" || created.ReviewedAt != 0 || created.RuleID != "" || created.Replay != nil {
		t.Fatalf("created draft = %+v", created)
	}
	stored, err := st.GetAIDraft(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetAIDraft: %v", err)
	}
	if stored.Status != store.DraftStatusPending || stored.CreatedBy != "admin" ||
		stored.ReviewedBy != "" || stored.RuleID != "" || stored.Replay != nil {
		t.Fatalf("stored draft = %+v", stored)
	}

	defaulted, err := svc.CreateDraft(ctx, CreateAIDraftInput{
		Rule:    aiBackendTestRule("rule-draft-default"),
		Summary: "default creator",
	})
	if err != nil {
		t.Fatalf("CreateDraft default creator: %v", err)
	}
	if defaulted.CreatedBy != ai.DefaultDraftCreatedBy || defaulted.Status != store.DraftStatusPending {
		t.Fatalf("defaulted draft = %+v", defaulted)
	}

	// Seed drafts with explicit timestamps so ordering and pagination are
	// deterministic and newer than the service-created drafts above.
	base := time.Now().UnixMilli() + 1_000_000
	seed := func(id string, createdAt int64) {
		t.Helper()
		if _, err := st.CreateAIDraft(ctx, store.AIDraft{
			ID:        id,
			Status:    store.DraftStatusPending,
			Rule:      aiBackendTestRule("rule-" + id),
			Summary:   "summary " + id,
			CreatedBy: "admin",
			CreatedAt: createdAt,
		}); err != nil {
			t.Fatalf("CreateAIDraft(%s): %v", id, err)
		}
	}
	seed("draft-old", base-3000)
	seed("draft-mid", base-2000)
	seed("draft-new", base-1000)
	if _, err := st.RejectAIDraft(ctx, "draft-old", "admin", base-500); err != nil {
		t.Fatalf("RejectAIDraft: %v", err)
	}

	paged, err := svc.ListDrafts(ctx, " pending ", 2, 0)
	if err != nil {
		t.Fatalf("ListDrafts pending: %v", err)
	}
	if len(paged) != 2 || paged[0].ID != "draft-new" || paged[1].ID != "draft-mid" {
		t.Fatalf("ListDrafts pending = %+v, want draft-new/draft-mid", paged)
	}
	nextPage, err := svc.ListDrafts(ctx, store.DraftStatusPending, 1, 1)
	if err != nil {
		t.Fatalf("ListDrafts paginated: %v", err)
	}
	if len(nextPage) != 1 || nextPage[0].ID != "draft-mid" {
		t.Fatalf("ListDrafts paginated = %+v, want draft-mid", nextPage)
	}
	rejected, err := svc.ListDrafts(ctx, store.DraftStatusRejected, 10, 0)
	if err != nil {
		t.Fatalf("ListDrafts rejected: %v", err)
	}
	if len(rejected) != 1 || rejected[0].ID != "draft-old" || rejected[0].ReviewedBy != "admin" ||
		rejected[0].ReviewedAt != base-500 || rejected[0].Status != store.DraftStatusRejected {
		t.Fatalf("ListDrafts rejected = %+v", rejected)
	}
	approved, err := svc.ListDrafts(ctx, store.DraftStatusApproved, 10, 0)
	if err != nil {
		t.Fatalf("ListDrafts approved: %v", err)
	}
	if len(approved) != 0 {
		t.Fatalf("ListDrafts approved = %+v, want none", approved)
	}

	invalidStatus := "bogus"
	if _, err := svc.ListDrafts(ctx, invalidStatus, 10, 0); !protocol.IsValidationError(err) ||
		apperr.Code(err) != protocol.ErrCodeValidationError ||
		err.Error() != `store: invalid AI draft status "bogus"` {
		t.Fatalf("ListDrafts invalid status err = %v code=%q", err, apperr.Code(err))
	}
	if _, err := svc.ListDrafts(ctx, "", -1, 0); !protocol.IsValidationError(err) || err.Error() != "limit must not be negative" {
		t.Fatalf("ListDrafts negative limit err = %v", err)
	}
	if _, err := svc.ListDrafts(ctx, "", 10, -1); !protocol.IsValidationError(err) || err.Error() != "offset must not be negative" {
		t.Fatalf("ListDrafts negative offset err = %v", err)
	}

	got, err := svc.GetDraft(ctx, " draft-new ")
	if err != nil {
		t.Fatalf("GetDraft: %v", err)
	}
	if got.ID != "draft-new" || got.Summary != "summary draft-new" || got.Status != store.DraftStatusPending {
		t.Fatalf("GetDraft = %+v", got)
	}
	if _, err := svc.GetDraft(ctx, "missing"); !errors.Is(err, ErrAIDraftNotFound) ||
		apperr.Code(err) != protocol.ErrCodeNotFound || err.Error() != "ai: draft not found: missing" {
		t.Fatalf("GetDraft missing err = %v code=%q", err, apperr.Code(err))
	}
	if _, err := svc.GetDraft(ctx, "   "); !errors.Is(err, ErrAIDraftNotFound) || err.Error() != "ai: draft not found" {
		t.Fatalf("GetDraft blank err = %v", err)
	}
}

type fakeAIDraftRelay struct {
	calls []fakeAIDraftRelayCall
	fn    func(serverID, draftID string, rule protocol.Rule, timeout time.Duration) (protocol.DryrunResult, error)
}

type fakeAIDraftRelayCall struct {
	serverID string
	draftID  string
	rule     protocol.Rule
	timeout  time.Duration
}

func (r *fakeAIDraftRelay) RequestDryrun(ctx context.Context, serverID, draftID string, rule protocol.Rule, timeout time.Duration) (protocol.DryrunResult, error) {
	r.calls = append(r.calls, fakeAIDraftRelayCall{serverID: serverID, draftID: draftID, rule: rule, timeout: timeout})
	if r.fn != nil {
		return r.fn(serverID, draftID, rule, timeout)
	}
	return protocol.DryrunResult{}, nil
}

type stubAIDraftDryrunner struct {
	reqs   []ai.DryrunRequest
	result engine.ReplayResult
	err    error
}

func (d *stubAIDraftDryrunner) DryrunRule(ctx context.Context, req ai.DryrunRequest) (engine.ReplayResult, error) {
	d.reqs = append(d.reqs, req)
	return d.result, d.err
}

func newReplayTestService(t *testing.T, st *store.Store, relay ai.DryrunRelay, now int64) *AIDraftService {
	t.Helper()
	backend := NewAIBackend(st, AIBackendOptions{
		Dryrun:        relay,
		DryrunTimeout: 2 * time.Second,
		Now:           func() int64 { return now },
	})
	return NewAIDraftService(st, AIDraftServiceOptions{
		Dryrun: backend,
		Now:    func() int64 { return now },
	})
}

func TestAIDraftReplay(t *testing.T) {
	t.Run("sample logs replay persists result without side effects", func(t *testing.T) {
		ctx := context.Background()
		st, _ := newApplicationTestStore(t)
		now := int64(1_700_200_000_100)
		svc := newReplayTestService(t, st, nil, now)
		rule := aiBackendTestRule("rule-replay")
		draft, err := svc.CreateDraft(ctx, CreateAIDraftInput{Rule: rule, Summary: "replay ssh rule", CreatedBy: "admin"})
		if err != nil {
			t.Fatalf("CreateDraft: %v", err)
		}
		lines := []string{
			"Failed password for root from 203.0.113.9 port 2222 ssh2",
			"Failed password for admin from 203.0.113.10 port 2200 ssh2",
			"Failed password for root from 203.0.113.9 port 2223 ssh2",
			"Accepted password for root from 198.51.100.7 port 22 ssh2",
			"not a log line at all",
		}
		replay, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{SampleLogs: lines})
		if err != nil {
			t.Fatalf("Replay: %v", err)
		}
		if replay.ScannedLines != 5 || replay.MatchCount != 3 || replay.ReplayedAt != now {
			t.Fatalf("replay counts = %+v, want scanned 5 match 3 replayed_at %d", replay, now)
		}
		if len(replay.SampleIPs) != 2 || replay.SampleIPs[0] != "203.0.113.9" || replay.SampleIPs[1] != "203.0.113.10" {
			t.Fatalf("sample_ips = %v", replay.SampleIPs)
		}
		if len(replay.Samples) != 3 {
			t.Fatalf("samples = %d, want 3", len(replay.Samples))
		}
		for i, sample := range replay.Samples {
			if sample.TS != now || sample.Line == "" ||
				sample.Fields["src_ip"] == "" || sample.Fields["result"] != "failed" {
				t.Fatalf("sample %d = %+v", i, sample)
			}
		}
		if decisions, _ := st.ListDecisions(ctx, store.DecisionFilter{}); len(decisions) != 0 {
			t.Fatalf("decisions after replay = %+v, want none", decisions)
		}
		if events, _ := st.ListEvents(ctx, store.EventFilter{}); len(events) != 0 {
			t.Fatalf("events after replay = %+v, want none", events)
		}
		if rules, _ := st.ListRules(ctx); len(rules) != 0 {
			t.Fatalf("rules after replay = %+v, want none", rules)
		}
		stored, err := st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if stored.Replay == nil || stored.Replay.ScannedLines != 5 || stored.Replay.MatchCount != 3 ||
			len(stored.Replay.SampleIPs) != 2 || len(stored.Replay.Samples) != 3 ||
			stored.Replay.ReplayedAt != now {
			t.Fatalf("stored replay = %+v", stored.Replay)
		}

		// A later replay on the same pending draft replaces the stored result.
		updated, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{SampleLogs: []string{lines[0]}})
		if err != nil {
			t.Fatalf("Replay update: %v", err)
		}
		if updated.ScannedLines != 1 || updated.MatchCount != 1 {
			t.Fatalf("updated replay = %+v", updated)
		}
		stored, err = st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft after update: %v", err)
		}
		if stored.Replay == nil || stored.Replay.ScannedLines != 1 || stored.Replay.MatchCount != 1 {
			t.Fatalf("stored replay after update = %+v", stored.Replay)
		}
	})

	t.Run("replay validation and non-pending conflict", func(t *testing.T) {
		ctx := context.Background()
		st, _ := newApplicationTestStore(t)
		now := int64(1_700_200_000_200)
		svc := newReplayTestService(t, st, nil, now)
		draft, err := svc.CreateDraft(ctx, CreateAIDraftInput{Rule: aiBackendTestRule("rule-replay-validate"), CreatedBy: "admin"})
		if err != nil {
			t.Fatalf("CreateDraft: %v", err)
		}
		cases := []struct {
			req  AIDraftReplayRequest
			want string
		}{
			{AIDraftReplayRequest{}, "server_id or non-empty sample_logs is required"},
			{AIDraftReplayRequest{ServerID: "srv-1", SampleLogs: []string{"Failed password"}}, "provide exactly one of server_id or sample_logs"},
			{AIDraftReplayRequest{ServerID: strings.Repeat("s", 129)}, "server_id is too long"},
			{AIDraftReplayRequest{SampleLogs: make([]string, protocol.MaxDryrunLines+1)}, fmt.Sprintf("sample_logs must not exceed %d lines", protocol.MaxDryrunLines)},
			{AIDraftReplayRequest{SampleLogs: []string{strings.Repeat("x", parser.MaxLineBytes+1)}}, fmt.Sprintf("sample_logs lines must not exceed %d bytes", parser.MaxLineBytes)},
		}
		for i, tc := range cases {
			_, err := svc.Replay(ctx, draft.ID, tc.req)
			if !protocol.IsValidationError(err) || apperr.Code(err) != protocol.ErrCodeValidationError || err.Error() != tc.want {
				t.Fatalf("replay validation case %d err = %v code=%q, want %q", i, err, apperr.Code(err), tc.want)
			}
		}
		stored, err := st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if stored.Replay != nil {
			t.Fatalf("failed validation persisted replay: %+v", stored.Replay)
		}

		if _, err := svc.Replay(ctx, "missing", AIDraftReplayRequest{SampleLogs: []string{"x"}}); !errors.Is(err, ErrAIDraftNotFound) ||
			apperr.Code(err) != protocol.ErrCodeNotFound || err.Error() != "ai: draft not found: missing" {
			t.Fatalf("replay missing draft err = %v code=%q", err, apperr.Code(err))
		}
		if _, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{}); !protocol.IsValidationError(err) {
			t.Fatalf("replay blank req err = %v", err)
		}
		if _, err := st.RejectAIDraft(ctx, draft.ID, "admin", now); err != nil {
			t.Fatalf("RejectAIDraft: %v", err)
		}
		if _, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{SampleLogs: []string{"x"}}); !errors.Is(err, store.ErrDraftNotPending) ||
			apperr.Code(err) != protocol.ErrCodeConflict || !strings.Contains(err.Error(), "is rejected") {
			t.Fatalf("replay rejected draft err = %v code=%q, want CONFLICT", err, apperr.Code(err))
		}
		stored, err = st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft rejected: %v", err)
		}
		if stored.Replay != nil {
			t.Fatalf("rejected draft gained replay: %+v", stored.Replay)
		}
	})

	t.Run("online agent dryrun and offline error", func(t *testing.T) {
		ctx := context.Background()
		st, _ := newApplicationTestStore(t)
		now := int64(1_700_200_000_300)
		relay := &fakeAIDraftRelay{fn: func(serverID, draftID string, rule protocol.Rule, timeout time.Duration) (protocol.DryrunResult, error) {
			return protocol.DryrunResult{
				ScannedLines: 12,
				MatchCount:   2,
				SampleIPs:    []string{"203.0.113.50"},
				Samples: []protocol.Evidence{{
					TS:     now,
					Line:   "Failed password for root from 203.0.113.50 port 22 ssh2",
					Fields: map[string]string{"src_ip": "203.0.113.50", "user": "root"},
				}},
			}, nil
		}}
		svc := newReplayTestService(t, st, relay, now)
		rule := aiBackendTestRule("rule-agent-replay")
		draft, err := svc.CreateDraft(ctx, CreateAIDraftInput{Rule: rule, CreatedBy: "admin"})
		if err != nil {
			t.Fatalf("CreateDraft: %v", err)
		}
		replay, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{ServerID: " srv-online "})
		if err != nil {
			t.Fatalf("Replay server_id: %v", err)
		}
		if replay.ScannedLines != 12 || replay.MatchCount != 2 || replay.ReplayedAt != now ||
			len(replay.SampleIPs) != 1 || replay.SampleIPs[0] != "203.0.113.50" ||
			len(replay.Samples) != 1 || replay.Samples[0].Fields["user"] != "root" {
			t.Fatalf("online replay = %+v", replay)
		}
		if len(relay.calls) != 1 {
			t.Fatalf("relay calls = %d, want 1", len(relay.calls))
		}
		call := relay.calls[0]
		if call.serverID != "srv-online" || call.draftID != draft.ID || call.rule.ID != rule.ID || call.timeout != 2*time.Second {
			t.Fatalf("relay call = %+v", call)
		}
		stored, err := st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if stored.Replay == nil || stored.Replay.ScannedLines != 12 || stored.Replay.MatchCount != 2 {
			t.Fatalf("stored online replay = %+v", stored.Replay)
		}

		offlineSvc := newReplayTestService(t, st, nil, now)
		offlineDraft, err := offlineSvc.CreateDraft(ctx, CreateAIDraftInput{Rule: aiBackendTestRule("rule-offline"), CreatedBy: "admin"})
		if err != nil {
			t.Fatalf("CreateDraft offline: %v", err)
		}
		if _, err := offlineSvc.Replay(ctx, offlineDraft.ID, AIDraftReplayRequest{ServerID: "srv-offline"}); !errors.Is(err, apperr.ErrAgentOffline) ||
			apperr.Code(err) != protocol.ErrCodeAgentOffline {
			t.Fatalf("offline replay err = %v code=%q, want AGENT_OFFLINE", err, apperr.Code(err))
		}
		stored, err = st.GetAIDraft(ctx, offlineDraft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft offline: %v", err)
		}
		if stored.Replay != nil {
			t.Fatalf("offline replay must not be saved: %+v", stored.Replay)
		}
	})

	t.Run("replay result validation and normalization", func(t *testing.T) {
		ctx := context.Background()
		st, _ := newApplicationTestStore(t)
		now := int64(1_700_200_000_400)
		dryrunner := &stubAIDraftDryrunner{}
		svc := NewAIDraftService(st, AIDraftServiceOptions{
			Dryrun: dryrunner,
			Now:    func() int64 { return now },
		})
		draft, err := svc.CreateDraft(ctx, CreateAIDraftInput{Rule: aiBackendTestRule("rule-result-validate"), CreatedBy: "admin"})
		if err != nil {
			t.Fatalf("CreateDraft: %v", err)
		}

		invalid := []struct {
			name      string
			result    engine.ReplayResult
			wantMsg   string
			wantValid bool
		}{
			{
				name:    "negative counts",
				result:  engine.ReplayResult{ScannedLines: -1},
				wantMsg: "ai: replay returned negative counts",
			},
			{
				name:    "match exceeds scanned",
				result:  engine.ReplayResult{ScannedLines: 1, MatchCount: 2},
				wantMsg: "ai: replay match_count exceeds scanned_lines",
			},
			{
				name:      "invalid sample ip",
				result:    engine.ReplayResult{ScannedLines: 1, MatchCount: 1, SampleIPs: []string{"not-an-ip"}},
				wantMsg:   `ai: replay sample ip: invalid IP address "not-an-ip"`,
				wantValid: true,
			},
			{
				name:      "invalid sample",
				result:    engine.ReplayResult{ScannedLines: 1, MatchCount: 1, Samples: []protocol.Evidence{{TS: -1}}},
				wantMsg:   "ai: replay sample: evidence ts must not be negative",
				wantValid: true,
			},
		}
		for _, tc := range invalid {
			t.Run(tc.name, func(t *testing.T) {
				dryrunner.result = tc.result
				_, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{ServerID: "srv-1"})
				if err == nil || err.Error() != tc.wantMsg {
					t.Fatalf("Replay err = %v, want %q", err, tc.wantMsg)
				}
				if tc.wantValid && !protocol.IsValidationError(err) {
					t.Fatalf("Replay err = %v, want validation error", err)
				}
				if !tc.wantValid && apperr.Code(err) != protocol.ErrCodeInternal {
					t.Fatalf("Replay err code = %q, want INTERNAL", apperr.Code(err))
				}
				stored, getErr := st.GetAIDraft(ctx, draft.ID)
				if getErr != nil {
					t.Fatalf("GetAIDraft: %v", getErr)
				}
				if stored.Replay != nil {
					t.Fatalf("invalid result persisted replay: %+v", stored.Replay)
				}
			})
		}

		dryrunner.result = engine.ReplayResult{
			ScannedLines: 1,
			MatchCount:   1,
			SampleIPs:    nil,
			Samples:      []protocol.Evidence{{TS: now, Line: "line", Fields: nil}},
		}
		replay, err := svc.Replay(ctx, draft.ID, AIDraftReplayRequest{ServerID: "srv-1"})
		if err != nil {
			t.Fatalf("Replay normalized: %v", err)
		}
		if replay.SampleIPs == nil || len(replay.SampleIPs) != 0 ||
			len(replay.Samples) != 1 || replay.Samples[0].Fields == nil || replay.ReplayedAt != now {
			t.Fatalf("normalized replay = %+v", replay)
		}
		stored, err := st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft normalized: %v", err)
		}
		if stored.Replay == nil || stored.Replay.Samples[0].Fields == nil || stored.Replay.ReplayedAt != now {
			t.Fatalf("stored normalized replay = %+v", stored.Replay)
		}
		if len(dryrunner.reqs) == 0 {
			t.Fatal("dryrun service was not called")
		}
		last := dryrunner.reqs[len(dryrunner.reqs)-1]
		if last.Rule.ID != draft.Rule.ID || last.DraftID != draft.ID || last.ServerID != "srv-1" || last.MaxLines != protocol.MaxDryrunLines {
			t.Fatalf("dryrun request = %+v", last)
		}
	})
}
