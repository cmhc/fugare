package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

type reviewTestPublisher struct {
	mu        sync.Mutex
	calls     int
	onPublish func(context.Context) error
}

func (p *reviewTestPublisher) PublishPolicy(ctx context.Context) error {
	p.mu.Lock()
	p.calls++
	fn := p.onPublish
	p.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return nil
}

func (p *reviewTestPublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *reviewTestPublisher) setOnPublish(fn func(context.Context) error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.onPublish = fn
}

type aiReviewEnv struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	drafts *AIDraftService
	svc    *AIReviewService
	pub    *reviewTestPublisher
	now    int64
}

func newAIReviewEnv(t *testing.T, nowMS int64) *aiReviewEnv {
	t.Helper()
	if nowMS == 0 {
		nowMS = 1_700_200_100_000
	}
	st, _ := newApplicationTestStore(t)
	pub := &reviewTestPublisher{onPublish: func(ctx context.Context) error {
		_, err := st.BumpPolicyRevision(ctx)
		return err
	}}
	svc := NewAIReviewService(st, AIReviewServiceOptions{
		Publisher: pub,
		Now:       func() int64 { return nowMS },
		Logger:    &recordingLogger{},
	})
	return &aiReviewEnv{
		t:      t,
		ctx:    context.Background(),
		st:     st,
		drafts: NewAIDraftService(st, AIDraftServiceOptions{Now: func() int64 { return nowMS }}),
		svc:    svc,
		pub:    pub,
		now:    nowMS,
	}
}

func (e *aiReviewEnv) createDraft(rule protocol.Rule, summary string) AIDraft {
	e.t.Helper()
	created, err := e.drafts.CreateDraft(e.ctx, CreateAIDraftInput{
		Rule:      rule,
		Summary:   summary,
		CreatedBy: "admin",
	})
	if err != nil {
		e.t.Fatalf("CreateDraft: %v", err)
	}
	return created
}

func TestAIReviewReject(t *testing.T) {
	t.Run("records reviewer and audit without creating rule or publishing", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		rule := aiBackendTestRule("rule-ai-review-reject")
		draft := env.createDraft(rule, "reject me")

		rejected, err := env.svc.Reject(env.ctx, " "+draft.ID+" ", " admin ", "203.0.113.5")
		if err != nil {
			t.Fatalf("Reject: %v", err)
		}
		if rejected.ID != draft.ID || rejected.Status != store.DraftStatusRejected ||
			rejected.ReviewedBy != "admin" || rejected.ReviewedAt != env.now || rejected.RuleID != "" {
			t.Fatalf("rejected draft = %+v", rejected)
		}
		if rules, err := env.st.ListRules(env.ctx); err != nil || len(rules) != 0 {
			t.Fatalf("rules after reject = %+v, err=%v; want none", rules, err)
		}
		if env.pub.count() != 0 {
			t.Fatalf("publish calls after reject = %d, want 0", env.pub.count())
		}
		if entries, err := env.st.ListOutbox(env.ctx, 10); err != nil || len(entries) != 0 {
			t.Fatalf("outbox after reject = %+v, err=%v; want none", entries, err)
		}
		audits := auditEntriesFor(t, env.st, audit.AuditActionDraftReject, draft.ID)
		if len(audits) != 1 {
			t.Fatalf("reject audit entries = %+v, want 1", audits)
		}
		entry := audits[0]
		if entry.Actor != "admin" || entry.TargetType != audit.AuditTargetAIDraft ||
			entry.TargetID != draft.ID || entry.RemoteIP != "203.0.113.5" ||
			entry.Detail != "rule_id="+rule.ID {
			t.Fatalf("reject audit entry = %+v", entry)
		}

		if _, err := env.svc.Reject(env.ctx, draft.ID, "admin", ""); !errors.Is(err, store.ErrDraftNotPending) ||
			apperr.Code(err) != protocol.ErrCodeConflict || !strings.Contains(err.Error(), "is rejected") {
			t.Fatalf("second reject err = %v code=%q, want CONFLICT", err, apperr.Code(err))
		}
		if got := len(auditEntriesFor(t, env.st, audit.AuditActionDraftReject, draft.ID)); got != 1 {
			t.Fatalf("reject audit entries after conflict = %d, want 1", got)
		}
	})

	t.Run("works without publisher and validates inputs", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		svc := NewAIReviewService(env.st, AIReviewServiceOptions{
			Now: func() int64 { return env.now },
		})
		draft := env.createDraft(aiBackendTestRule("rule-reject-no-pub"), "reject without publisher")
		rejected, err := svc.Reject(env.ctx, draft.ID, "admin", "")
		if err != nil {
			t.Fatalf("Reject without publisher: %v", err)
		}
		if rejected.Status != store.DraftStatusRejected || rejected.ReviewedBy != "admin" {
			t.Fatalf("rejected draft = %+v", rejected)
		}

		if _, err := svc.Reject(env.ctx, "   ", "admin", ""); !errors.Is(err, ErrAIDraftNotFound) {
			t.Fatalf("Reject blank id err = %v, want ErrAIDraftNotFound", err)
		}
		if _, err := svc.Reject(env.ctx, "missing", "admin", ""); !errors.Is(err, ErrAIDraftNotFound) ||
			apperr.Code(err) != protocol.ErrCodeNotFound || err.Error() != "ai: draft not found: missing" {
			t.Fatalf("Reject missing err = %v code=%q", err, apperr.Code(err))
		}
		if _, err := svc.Reject(env.ctx, draft.ID, "   ", ""); !protocol.IsValidationError(err) ||
			apperr.Code(err) != protocol.ErrCodeValidationError || err.Error() != "reviewer is required" {
			t.Fatalf("Reject blank reviewer err = %v code=%q", err, apperr.Code(err))
		}
	})

	t.Run("rejected draft cannot be approved", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		draft := env.createDraft(aiBackendTestRule("rule-reject-then-approve"), "rejected")
		if _, err := env.svc.Reject(env.ctx, draft.ID, "admin", ""); err != nil {
			t.Fatalf("Reject: %v", err)
		}
		if _, err := env.svc.Approve(env.ctx, draft.ID, "admin", ""); !errors.Is(err, store.ErrDraftNotPending) ||
			apperr.Code(err) != protocol.ErrCodeConflict || !strings.Contains(err.Error(), "is rejected") {
			t.Fatalf("Approve rejected draft err = %v code=%q, want CONFLICT", err, apperr.Code(err))
		}
		if rules, err := env.st.ListRules(env.ctx); err != nil || len(rules) != 0 {
			t.Fatalf("rules after rejected approve = %+v, err=%v; want none", rules, err)
		}
		if env.pub.count() != 0 {
			t.Fatalf("publish calls after rejected approve = %d, want 0", env.pub.count())
		}
	})
}

func TestAIReviewApprove(t *testing.T) {
	t.Run("creates enabled rule, audit, outbox and publishes policy", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		rule := aiBackendTestRule("rule-ai-approve")
		rule.Enabled = false
		draft := env.createDraft(rule, "approve me")

		approved, err := env.svc.Approve(env.ctx, draft.ID, " admin ", "203.0.113.5")
		if err != nil {
			t.Fatalf("Approve: %v", err)
		}
		if approved.ID != draft.ID || approved.Status != store.DraftStatusApproved ||
			approved.ReviewedBy != "admin" || approved.ReviewedAt != env.now || approved.RuleID != rule.ID {
			t.Fatalf("approved draft = %+v", approved)
		}
		saved, err := env.st.GetRule(env.ctx, rule.ID)
		if err != nil {
			t.Fatalf("GetRule: %v", err)
		}
		if !saved.Enabled || saved.Version != 1 || saved.Threshold != rule.Threshold {
			t.Fatalf("saved rule = %+v, want enabled version 1", saved)
		}
		versions, err := env.st.ListRuleVersions(env.ctx, rule.ID)
		if err != nil || len(versions) != 1 || versions[0].Version != 1 || versions[0].CreatedBy != "admin" {
			t.Fatalf("rule versions = %+v, err=%v", versions, err)
		}
		if env.pub.count() != 1 {
			t.Fatalf("publish calls = %d, want 1", env.pub.count())
		}
		settings, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		if settings.PolicyRevision < 2 {
			t.Fatalf("policy revision = %d, want rule bump + publish bump", settings.PolicyRevision)
		}
		audits := auditEntriesFor(t, env.st, audit.AuditActionDraftApprove, draft.ID)
		if len(audits) != 1 {
			t.Fatalf("approve audit entries = %+v, want 1", audits)
		}
		entry := audits[0]
		if entry.Actor != "admin" || entry.TargetType != audit.AuditTargetAIDraft ||
			entry.TargetID != draft.ID || entry.RemoteIP != "203.0.113.5" ||
			entry.Detail != fmt.Sprintf("rule_id=%s version=1", rule.ID) {
			t.Fatalf("approve audit entry = %+v", entry)
		}
		if entries, err := env.st.ListOutbox(env.ctx, 10); err != nil || len(entries) != 0 {
			t.Fatalf("outbox after delivered approval = %+v, err=%v; want none", entries, err)
		}
		snap, err := env.st.PolicySnapshot(env.ctx, "srv-any", env.now)
		if err != nil {
			t.Fatalf("PolicySnapshot: %v", err)
		}
		if snap.Revision != settings.PolicyRevision {
			t.Fatalf("snapshot revision = %d, want %d", snap.Revision, settings.PolicyRevision)
		}
		found := false
		for _, r := range snap.Rules {
			if r.ID == rule.ID && r.Enabled && r.Version == saved.Version {
				found = true
			}
		}
		if !found {
			t.Fatalf("snapshot rules = %+v, want enabled %s", snap.Rules, rule.ID)
		}
		if _, err := env.svc.Approve(env.ctx, draft.ID, "admin", ""); !errors.Is(err, store.ErrDraftNotPending) ||
			apperr.Code(err) != protocol.ErrCodeConflict {
			t.Fatalf("second approve err = %v code=%q, want CONFLICT", err, apperr.Code(err))
		}
		if env.pub.count() != 1 {
			t.Fatalf("publish calls after rejected second approve = %d, want 1", env.pub.count())
		}
	})

	t.Run("existing rule gains a new enabled version", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		existing := aiBackendTestRule("rule-existing")
		existing.Enabled = false
		if _, err := env.st.CreateRule(env.ctx, existing, "admin"); err != nil {
			t.Fatalf("CreateRule existing: %v", err)
		}
		proposed := existing
		proposed.Enabled = false
		proposed.Threshold = 9
		draft := env.createDraft(proposed, "update rule")
		approved, err := env.svc.Approve(env.ctx, draft.ID, "admin", "")
		if err != nil {
			t.Fatalf("Approve update: %v", err)
		}
		if approved.Status != store.DraftStatusApproved || approved.RuleID != existing.ID {
			t.Fatalf("approved = %+v", approved)
		}
		saved, err := env.st.GetRule(env.ctx, existing.ID)
		if err != nil {
			t.Fatalf("GetRule: %v", err)
		}
		if saved.Version != 2 || !saved.Enabled || saved.Threshold != 9 {
			t.Fatalf("updated rule = %+v, want version 2 enabled", saved)
		}
		versions, err := env.st.ListRuleVersions(env.ctx, existing.ID)
		if err != nil || len(versions) != 2 {
			t.Fatalf("rule versions = %+v, err=%v", versions, err)
		}
		if env.pub.count() != 1 {
			t.Fatalf("publish calls = %d, want 1", env.pub.count())
		}
		audits := auditEntriesFor(t, env.st, audit.AuditActionDraftApprove, draft.ID)
		if len(audits) != 1 || audits[0].Detail != fmt.Sprintf("rule_id=%s version=2", existing.ID) {
			t.Fatalf("approve audit = %+v", audits)
		}
	})

	t.Run("nil publisher fails before any write", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		noPublisher := NewAIReviewService(env.st, AIReviewServiceOptions{
			Now: func() int64 { return env.now },
		})
		rule := aiBackendTestRule("rule-no-publisher")
		draft := env.createDraft(rule, "approve without publisher")
		_, err := noPublisher.Approve(env.ctx, draft.ID, "admin", "203.0.113.5")
		if err == nil || apperr.Code(err) != protocol.ErrCodeInternal || err.Error() != "policy publisher is not configured" {
			t.Fatalf("Approve with nil publisher err = %v code=%q, want INTERNAL", err, apperr.Code(err))
		}
		stored, err := env.st.GetAIDraft(env.ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if stored.Status != store.DraftStatusPending || stored.ReviewedBy != "" || stored.RuleID != "" {
			t.Fatalf("draft changed after failed approve: %+v", stored)
		}
		if rules, err := env.st.ListRules(env.ctx); err != nil || len(rules) != 0 {
			t.Fatalf("rules after failed approve = %+v, err=%v; want none", rules, err)
		}
		if entries := auditEntriesFor(t, env.st, audit.AuditActionDraftApprove, draft.ID); len(entries) != 0 {
			t.Fatalf("draft audits after failed approve = %+v, want none", entries)
		}
		if entries, err := env.st.ListOutbox(env.ctx, 10); err != nil || len(entries) != 0 {
			t.Fatalf("outbox after failed approve = %+v, err=%v; want none", entries, err)
		}
		settings, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		if settings.PolicyRevision != 0 || env.pub.count() != 0 {
			t.Fatalf("policy revision/publish = %d/%d, want 0/0", settings.PolicyRevision, env.pub.count())
		}

		approved, err := env.svc.Approve(env.ctx, draft.ID, "admin", "")
		if err != nil {
			t.Fatalf("Approve after failed attempt: %v", err)
		}
		if approved.Status != store.DraftStatusApproved || approved.RuleID != rule.ID {
			t.Fatalf("approved = %+v", approved)
		}
		if saved, err := env.st.GetRule(env.ctx, rule.ID); err != nil || saved.Version != 1 || !saved.Enabled {
			t.Fatalf("saved rule = %+v, err=%v", saved, err)
		}
	})

	t.Run("publish failure keeps committed approval and retries outbox", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		rule := aiBackendTestRule("rule-approve-outbox")
		draft := env.createDraft(rule, "approve with failing publisher")
		env.pub.setOnPublish(func(context.Context) error { return errors.New("publish down") })

		approved, err := env.svc.Approve(env.ctx, draft.ID, "admin", "203.0.113.5")
		if err != nil {
			t.Fatalf("Approve with publish failure returned error: %v", err)
		}
		if approved.Status != store.DraftStatusApproved || approved.RuleID != rule.ID {
			t.Fatalf("approved draft = %+v, want approved %s", approved, rule.ID)
		}
		if _, err := env.st.GetRule(env.ctx, rule.ID); err != nil {
			t.Fatalf("approved rule missing: %v", err)
		}
		entries, err := env.st.ListOutbox(env.ctx, 10)
		if err != nil {
			t.Fatalf("ListOutbox: %v", err)
		}
		if len(entries) != 1 || entries[0].Kind != store.OutboxKindPolicy {
			t.Fatalf("outbox after publish failure = %+v, want one policy entry", entries)
		}
		if env.pub.count() != 1 {
			t.Fatalf("publish attempts after failure = %d, want 1", env.pub.count())
		}
		settings, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		if settings.PolicyRevision != 1 {
			t.Fatalf("policy revision after failed publish = %d, want 1", settings.PolicyRevision)
		}

		// The dispatcher retries the durable outbox row once publishing recovers.
		env.pub.setOnPublish(func(ctx context.Context) error {
			_, err := env.st.BumpPolicyRevision(ctx)
			return err
		})
		outbox.NewDispatcher(env.st, env.pub, nil, &recordingLogger{}).Drain(env.ctx)
		if env.pub.count() != 2 {
			t.Fatalf("publish calls after dispatcher retry = %d, want 2", env.pub.count())
		}
		entries, err = env.st.ListOutbox(env.ctx, 10)
		if err != nil || len(entries) != 0 {
			t.Fatalf("outbox after dispatcher retry = %+v, err=%v; want none", entries, err)
		}
		settings, err = env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings after retry: %v", err)
		}
		if settings.PolicyRevision != 2 {
			t.Fatalf("policy revision after retry = %d, want 2", settings.PolicyRevision)
		}
	})

	t.Run("dispatcher does not duplicate immediate publish", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		rule := aiBackendTestRule("rule-approve-outbox-race")
		draft := env.createDraft(rule, "approve with concurrent dispatcher")
		entered := make(chan struct{}, 2)
		release := make(chan struct{})
		env.pub.setOnPublish(func(context.Context) error {
			entered <- struct{}{}
			<-release
			return nil
		})

		approveDone := make(chan error, 1)
		go func() {
			_, err := env.svc.Approve(env.ctx, draft.ID, "admin", "203.0.113.5")
			approveDone <- err
		}()
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("approve did not start publishing")
		}

		drainDone := make(chan struct{})
		go func() {
			outbox.NewDispatcher(env.st, env.pub, nil, &recordingLogger{}).Drain(env.ctx)
			close(drainDone)
		}()
		select {
		case <-entered:
			t.Errorf("dispatcher published the same outbox row during immediate publish")
		case <-drainDone:
		case <-time.After(2 * time.Second):
			t.Fatal("dispatcher drain did not finish")
		}
		close(release)
		if err := <-approveDone; err != nil {
			t.Fatalf("Approve: %v", err)
		}
		select {
		case <-drainDone:
		case <-time.After(2 * time.Second):
			t.Fatal("dispatcher drain did not finish")
		}
		if got := env.pub.count(); got != 1 {
			t.Fatalf("publish calls = %d, want 1", got)
		}
		entries, err := env.st.ListOutbox(env.ctx, 10)
		if err != nil || len(entries) != 0 {
			t.Fatalf("outbox after approval = %+v, err=%v; want none", entries, err)
		}
	})

	t.Run("concurrent duplicate approve is single-use", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		rule := aiBackendTestRule("rule-concurrent-approve")
		draft := env.createDraft(rule, "concurrent approve")
		before, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		beforePublish := env.pub.count()

		const workers = 8
		start := make(chan struct{})
		results := make(chan error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := env.svc.Approve(env.ctx, draft.ID, "admin", "")
				results <- err
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		successes, conflicts := 0, 0
		for err := range results {
			switch {
			case err == nil:
				successes++
			case apperr.Code(err) == protocol.ErrCodeConflict && errors.Is(err, store.ErrDraftNotPending):
				conflicts++
			default:
				t.Fatalf("concurrent approve returned unexpected error: %v (code %q)", err, apperr.Code(err))
			}
		}
		if successes != 1 || conflicts != workers-1 {
			t.Fatalf("concurrent approve successes=%d conflicts=%d, want 1/%d", successes, conflicts, workers-1)
		}
		saved, err := env.st.GetRule(env.ctx, rule.ID)
		if err != nil || saved.Version != 1 || !saved.Enabled {
			t.Fatalf("saved rule = %+v, err=%v", saved, err)
		}
		versions, err := env.st.ListRuleVersions(env.ctx, rule.ID)
		if err != nil || len(versions) != 1 {
			t.Fatalf("rule versions = %+v, err=%v, want 1", versions, err)
		}
		after, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		if after.PolicyRevision != before.PolicyRevision+2 {
			t.Fatalf("policy revision = %d, want %d", after.PolicyRevision, before.PolicyRevision+2)
		}
		if env.pub.count() != beforePublish+1 {
			t.Fatalf("publish calls = %d, want %d", env.pub.count(), beforePublish+1)
		}
		if audits := auditEntriesFor(t, env.st, audit.AuditActionDraftApprove, draft.ID); len(audits) != 1 {
			t.Fatalf("approve audits = %+v, want 1", audits)
		}
	})

	t.Run("concurrent duplicate approve on existing rule writes one version", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		existing := aiBackendTestRule("rule-concurrent-update")
		existing.Enabled = false
		if _, err := env.st.CreateRule(env.ctx, existing, "admin"); err != nil {
			t.Fatalf("CreateRule: %v", err)
		}
		proposed := existing
		proposed.Enabled = false
		proposed.Threshold = 7
		draft := env.createDraft(proposed, "concurrent update")
		before, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		beforePublish := env.pub.count()

		const workers = 5
		start := make(chan struct{})
		results := make(chan error, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := env.svc.Approve(env.ctx, draft.ID, "admin", "")
				results <- err
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		successes, conflicts := 0, 0
		for err := range results {
			switch {
			case err == nil:
				successes++
			case apperr.Code(err) == protocol.ErrCodeConflict && errors.Is(err, store.ErrDraftNotPending):
				conflicts++
			default:
				t.Fatalf("concurrent update approve returned unexpected error: %v (code %q)", err, apperr.Code(err))
			}
		}
		if successes != 1 || conflicts != workers-1 {
			t.Fatalf("concurrent update successes=%d conflicts=%d, want 1/%d", successes, conflicts, workers-1)
		}
		saved, err := env.st.GetRule(env.ctx, existing.ID)
		if err != nil || saved.Version != 2 || !saved.Enabled || saved.Threshold != 7 {
			t.Fatalf("saved rule = %+v, err=%v", saved, err)
		}
		versions, err := env.st.ListRuleVersions(env.ctx, existing.ID)
		if err != nil || len(versions) != 2 {
			t.Fatalf("rule versions = %+v, err=%v, want 2", versions, err)
		}
		after, err := env.st.GetSettings(env.ctx)
		if err != nil {
			t.Fatalf("GetSettings: %v", err)
		}
		if after.PolicyRevision != before.PolicyRevision+2 {
			t.Fatalf("policy revision = %d, want %d", after.PolicyRevision, before.PolicyRevision+2)
		}
		if env.pub.count() != beforePublish+1 {
			t.Fatalf("publish calls = %d, want %d", env.pub.count(), beforePublish+1)
		}
	})

	t.Run("concurrent approve and reject leave consistent state", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		for i := 0; i < 20; i++ {
			rule := aiBackendTestRule(fmt.Sprintf("rule-race-%d", i))
			draft := env.createDraft(rule, "race approve vs reject")
			before, err := env.st.GetSettings(env.ctx)
			if err != nil {
				t.Fatalf("GetSettings: %v", err)
			}
			beforePublish := env.pub.count()

			type outcome struct {
				op  string
				err error
			}
			start := make(chan struct{})
			results := make(chan outcome, 2)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				_, err := env.svc.Approve(env.ctx, draft.ID, "admin", "")
				results <- outcome{op: "approve", err: err}
			}()
			go func() {
				defer wg.Done()
				<-start
				_, err := env.svc.Reject(env.ctx, draft.ID, "admin", "")
				results <- outcome{op: "reject", err: err}
			}()
			close(start)
			wg.Wait()
			close(results)

			winner := ""
			var loserErr error
			for r := range results {
				if r.err == nil {
					winner = r.op
				} else {
					loserErr = r.err
				}
			}
			if winner == "" || loserErr == nil {
				t.Fatalf("iteration %d: winner=%q loserErr=%v", i, winner, loserErr)
			}
			if apperr.Code(loserErr) != protocol.ErrCodeConflict || !errors.Is(loserErr, store.ErrDraftNotPending) {
				t.Fatalf("iteration %d: loser error = %v code=%q, want CONFLICT", i, loserErr, apperr.Code(loserErr))
			}

			stored, err := env.st.GetAIDraft(env.ctx, draft.ID)
			if err != nil {
				t.Fatalf("iteration %d: GetAIDraft: %v", i, err)
			}
			after, err := env.st.GetSettings(env.ctx)
			if err != nil {
				t.Fatalf("iteration %d: GetSettings: %v", i, err)
			}
			approveAudits := auditEntriesFor(t, env.st, audit.AuditActionDraftApprove, draft.ID)
			rejectAudits := auditEntriesFor(t, env.st, audit.AuditActionDraftReject, draft.ID)
			switch winner {
			case "approve":
				if stored.Status != store.DraftStatusApproved {
					t.Fatalf("iteration %d: draft status = %q, want approved", i, stored.Status)
				}
				saved, err := env.st.GetRule(env.ctx, rule.ID)
				if err != nil || !saved.Enabled || saved.Version != 1 {
					t.Fatalf("iteration %d: rule = %+v, err=%v", i, saved, err)
				}
				if versions, err := env.st.ListRuleVersions(env.ctx, rule.ID); err != nil || len(versions) != 1 {
					t.Fatalf("iteration %d: versions = %+v, err=%v", i, versions, err)
				}
				if after.PolicyRevision != before.PolicyRevision+2 {
					t.Fatalf("iteration %d: policy revision = %d, want %d", i, after.PolicyRevision, before.PolicyRevision+2)
				}
				if env.pub.count() != beforePublish+1 {
					t.Fatalf("iteration %d: publish calls = %d, want %d", i, env.pub.count(), beforePublish+1)
				}
				if len(approveAudits) != 1 || len(rejectAudits) != 0 {
					t.Fatalf("iteration %d: audits approve=%d reject=%d, want 1/0", i, len(approveAudits), len(rejectAudits))
				}
			case "reject":
				if stored.Status != store.DraftStatusRejected {
					t.Fatalf("iteration %d: draft status = %q, want rejected", i, stored.Status)
				}
				if _, err := env.st.GetRule(env.ctx, rule.ID); !errors.Is(err, store.ErrRuleNotFound) {
					t.Fatalf("iteration %d: GetRule err = %v, want ErrRuleNotFound", i, err)
				}
				if _, err := env.st.ListRuleVersions(env.ctx, rule.ID); !errors.Is(err, store.ErrRuleNotFound) {
					t.Fatalf("iteration %d: ListRuleVersions err = %v, want ErrRuleNotFound", i, err)
				}
				if after.PolicyRevision != before.PolicyRevision {
					t.Fatalf("iteration %d: policy revision = %d, want unchanged %d", i, after.PolicyRevision, before.PolicyRevision)
				}
				if env.pub.count() != beforePublish {
					t.Fatalf("iteration %d: publish calls = %d, want unchanged %d", i, env.pub.count(), beforePublish)
				}
				if len(approveAudits) != 0 || len(rejectAudits) != 1 {
					t.Fatalf("iteration %d: audits approve=%d reject=%d, want 0/1", i, len(approveAudits), len(rejectAudits))
				}
			}
		}
	})

	t.Run("invalid draft rule schema is rejected without side effects", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		draft := env.createDraft(aiBackendTestRule("rule-invalid"), "bad schema")
		bad := draft.Rule
		bad.Threshold = 0
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatalf("marshal bad rule: %v", err)
		}
		if err := env.st.WithTx(env.ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(env.ctx, `UPDATE ai_drafts SET rule_json = ? WHERE id = ?`, string(raw), draft.ID)
			return err
		}); err != nil {
			t.Fatalf("corrupt draft rule: %v", err)
		}
		_, err = env.svc.Approve(env.ctx, draft.ID, "admin", "")
		if apperr.Code(err) != protocol.ErrCodeValidationError || !protocol.IsValidationError(err) ||
			!strings.HasPrefix(err.Error(), "draft rule:") {
			t.Fatalf("Approve invalid rule err = %v code=%q, want VALIDATION_ERROR", err, apperr.Code(err))
		}
		if rules, err := env.st.ListRules(env.ctx); err != nil || len(rules) != 0 {
			t.Fatalf("rules after invalid approve = %+v, err=%v; want none", rules, err)
		}
		stored, err := env.st.GetAIDraft(env.ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if stored.Status != store.DraftStatusPending {
			t.Fatalf("draft status = %q, want pending", stored.Status)
		}
		if env.pub.count() != 0 {
			t.Fatalf("publish calls = %d, want 0", env.pub.count())
		}
		if entries := auditEntriesFor(t, env.st, audit.AuditActionDraftApprove, draft.ID); len(entries) != 0 {
			t.Fatalf("approve audit entries = %+v, want none", entries)
		}
		if entries, err := env.st.ListOutbox(env.ctx, 10); err != nil || len(entries) != 0 {
			t.Fatalf("outbox after invalid approve = %+v, err=%v; want none", entries, err)
		}
	})

	t.Run("missing draft and validation errors leave state untouched", func(t *testing.T) {
		env := newAIReviewEnv(t, 0)
		if _, err := env.svc.Approve(env.ctx, "  ", "admin", ""); !errors.Is(err, ErrAIDraftNotFound) ||
			err.Error() != "ai: draft not found" {
			t.Fatalf("Approve blank id err = %v, want ErrAIDraftNotFound", err)
		}
		if _, err := env.svc.Approve(env.ctx, "missing", "admin", ""); !errors.Is(err, ErrAIDraftNotFound) ||
			apperr.Code(err) != protocol.ErrCodeNotFound || err.Error() != "ai: draft not found: missing" {
			t.Fatalf("Approve missing err = %v code=%q", err, apperr.Code(err))
		}
		draft := env.createDraft(aiBackendTestRule("rule-blank-reviewer"), "blank reviewer")
		if _, err := env.svc.Approve(env.ctx, draft.ID, "  ", ""); !protocol.IsValidationError(err) ||
			apperr.Code(err) != protocol.ErrCodeValidationError || err.Error() != "reviewer is required" {
			t.Fatalf("Approve blank reviewer err = %v code=%q", err, apperr.Code(err))
		}
		if entries, err := env.st.ListOutbox(env.ctx, 10); err != nil || len(entries) != 0 {
			t.Fatalf("outbox after input errors = %+v, err=%v; want none", entries, err)
		}
		if env.pub.count() != 0 {
			t.Fatalf("publish calls after input errors = %d, want 0", env.pub.count())
		}
	})

	t.Run("audit failure rolls back approval and outbox", func(t *testing.T) {
		ctx := context.Background()
		st, path := newApplicationTestStore(t)
		pub := &reviewTestPublisher{}
		svc := NewAIReviewService(st, AIReviewServiceOptions{
			Publisher: pub,
			Now:       func() int64 { return 1_700_200_100_000 },
		})
		rule := aiBackendTestRule("rule-audit-failure")
		draft, err := NewAIDraftService(st, AIDraftServiceOptions{}).CreateDraft(ctx, CreateAIDraftInput{
			Rule: rule, CreatedBy: "admin",
		})
		if err != nil {
			t.Fatalf("CreateDraft: %v", err)
		}
		restore := hideAuditLog(t, path)
		_, err = svc.Approve(ctx, draft.ID, "admin", "203.0.113.5")
		restore()
		if err == nil || apperr.Code(err) != protocol.ErrCodeInternal {
			t.Fatalf("Approve with hidden audit err = %v code=%q, want INTERNAL", err, apperr.Code(err))
		}
		stored, err := st.GetAIDraft(ctx, draft.ID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if stored.Status != store.DraftStatusPending || stored.ReviewedBy != "" || stored.RuleID != "" {
			t.Fatalf("draft changed after audit failure: %+v", stored)
		}
		if rules, err := st.ListRules(ctx); err != nil || len(rules) != 0 {
			t.Fatalf("rules after audit failure = %+v, err=%v; want none", rules, err)
		}
		if entries, err := st.ListOutbox(ctx, 10); err != nil || len(entries) != 0 {
			t.Fatalf("outbox after audit failure = %+v, err=%v; want none", entries, err)
		}
		if pub.count() != 0 {
			t.Fatalf("publish calls after audit failure = %d, want 0", pub.count())
		}
	})
}
