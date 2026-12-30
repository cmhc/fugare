package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

type businessUnbanCall struct {
	DecisionID string
	Actor      string
}

type fakeBusinessHub struct {
	mu                   sync.Mutex
	banReqs              []application.ManualBanInput
	unbanCalls           []businessUnbanCall
	updateAgentInputs    []application.AgentUpdateInput
	publishCalls         int
	publishLogSourcesIDs []string
	banFunc              func(context.Context, application.ManualBanInput) (protocol.Decision, error)
	unbanFunc            func(context.Context, string, string) (protocol.Decision, error)
	updateAgentFunc      func(context.Context, application.AgentUpdateInput) (protocol.AgentUpdateResult, error)
	publishErr           error
	publishLogSourcesErr error
}

func (f *fakeBusinessHub) Ban(ctx context.Context, req application.ManualBanInput) (protocol.Decision, error) {
	f.mu.Lock()
	f.banReqs = append(f.banReqs, req)
	fn := f.banFunc
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	now := protocol.NowMS()
	dur := protocol.NormalizeManualBanDuration(req.DurationSeconds)
	serverID := req.ServerID
	if req.Scope == protocol.ScopeGlobal {
		serverID = ""
	}
	return protocol.Decision{
		ID:              protocol.NewID(),
		Scope:           req.Scope,
		ServerID:        serverID,
		IP:              req.IP,
		Action:          protocol.ActionBan,
		Reason:          req.Reason,
		DurationSeconds: dur,
		ExpiresAt:       now + int64(dur)*1000,
		Status:          protocol.StatusActive,
		Source:          protocol.SourceCenter,
		CreatedBy:       req.Actor,
		CreatedAt:       now,
	}, nil
}

var errTestDecisionNotFound = &apperr.Error{Code: protocol.ErrCodeNotFound, Message: "decision not found"}

func (f *fakeBusinessHub) Unban(ctx context.Context, decisionID, actor string) (protocol.Decision, error) {
	f.mu.Lock()
	f.unbanCalls = append(f.unbanCalls, businessUnbanCall{DecisionID: decisionID, Actor: actor})
	fn := f.unbanFunc
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, decisionID, actor)
	}
	now := protocol.NowMS()
	return protocol.Decision{
		ID:              decisionID,
		Scope:           protocol.ScopeGlobal,
		IP:              "203.0.113.1",
		Action:          protocol.ActionBan,
		Reason:          "manual",
		DurationSeconds: 300,
		ExpiresAt:       now + 300*1000,
		Status:          protocol.StatusRemoved,
		Source:          protocol.SourceCenter,
		CreatedBy:       actor,
		CreatedAt:       now,
	}, nil
}

func (f *fakeBusinessHub) PublishPolicy(ctx context.Context) error {
	f.mu.Lock()
	f.publishCalls++
	err := f.publishErr
	f.mu.Unlock()
	return err
}

func (f *fakeBusinessHub) PublishLogSources(ctx context.Context, serverID string) error {
	f.mu.Lock()
	f.publishLogSourcesIDs = append(f.publishLogSourcesIDs, serverID)
	err := f.publishLogSourcesErr
	f.mu.Unlock()
	return err
}

func (f *fakeBusinessHub) RequestAgentUpdate(ctx context.Context, input application.AgentUpdateInput) (protocol.AgentUpdateResult, error) {
	f.mu.Lock()
	f.updateAgentInputs = append(f.updateAgentInputs, input)
	fn := f.updateAgentFunc
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, input)
	}
	return protocol.AgentUpdateResult{
		RequestID: "req-update",
		Status:    protocol.AgentUpdateStatusUpdated,
		Message:   "updated aaaaaaaaaaaa -> bbbbbbbbbbbb",
	}, nil
}

func (f *fakeBusinessHub) banRequestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.banReqs)
}

func (f *fakeBusinessHub) unbanCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.unbanCalls)
}

func (f *fakeBusinessHub) publishCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.publishCalls
}

func (f *fakeBusinessHub) logSourcesPublishIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.publishLogSourcesIDs...)
}

func formatInt(v int64) string { return strconv.FormatInt(v, 10) }

func newBusinessTestHandler(t *testing.T) (http.Handler, *store.Store, *fakeBusinessHub) {
	t.Helper()
	h, st, fake, _ := newBusinessTestHandlerWithDB(t)
	return h, st, fake
}

func newBusinessTestHandlerWithDB(t *testing.T) (http.Handler, *store.Store, *fakeBusinessHub, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	if _, err := application.NewAdminBootstrapService(st, nil).BootstrapAdmin(context.Background(), testAdminUser, testAdminPass, nil); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	srv, err := New(newTestServices(st, nil), testAPIConfig(testStaticFS()))
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	fake := &fakeBusinessHub{}
	srv.RegisterRulesAPI(application.NewRuleService(st, fake, nil))
	srv.RegisterDecisionsAPI(fake)
	srv.RegisterEventsAPI()
	srv.RegisterLogSourcesAPI(application.NewLogSourceService(st, fake, nil))
	srv.RegisterServerOperationsAPI(fake)
	return srv.Handler(), st, fake, dbPath
}

// hideAuditLog renames audit_log so audit writes inside a transaction fail.
// The returned function restores the table and must be called before
// inspecting the store again.
func hideAuditLog(t *testing.T, dbPath string) func() {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := raw.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		_ = raw.Close()
		t.Fatalf("set raw busy_timeout: %v", err)
	}
	if _, err := raw.Exec(`ALTER TABLE audit_log RENAME TO audit_log_hidden`); err != nil {
		_ = raw.Close()
		t.Fatalf("hide audit_log: %v", err)
	}
	return func() {
		if _, err := raw.Exec(`ALTER TABLE audit_log_hidden RENAME TO audit_log`); err != nil {
			t.Errorf("restore audit_log: %v", err)
		}
		if err := raw.Close(); err != nil {
			t.Errorf("close raw sqlite: %v", err)
		}
	}
}

func decodeBusinessResponse[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return out
}

func businessValidRuleBody(id string) map[string]any {
	return map[string]any{
		"id":                  id,
		"name":                "ssh brute force",
		"enabled":             true,
		"parser":              "sshd",
		"conditions":          []map[string]any{{"field": "event", "operator": "eq", "value": "ssh_failed_password"}},
		"threshold":           5,
		"window_seconds":      60,
		"ban_seconds":         600,
		"scope":               "global",
		"max_bans_per_minute": 10,
	}
}

func businessAuditActions(t *testing.T, st *store.Store, targetID string) map[string]int {
	t.Helper()
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{
		TargetType: audit.AuditTargetRule,
		TargetID:   targetID,
		Limit:      protocol.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	actions := make(map[string]int)
	for _, e := range entries {
		if e.Actor != testAdminUser || e.RemoteIP != "192.0.2.1" {
			t.Fatalf("audit entry actor/remote_ip = %q/%q, want %q/192.0.2.1", e.Actor, e.RemoteIP, testAdminUser)
		}
		actions[e.Action]++
	}
	return actions
}

func TestRulesAPI(t *testing.T) {
	h, st, fake := newBusinessTestHandler(t)
	ctx := context.Background()

	// Unauthenticated GET and CSRF-less POST are rejected before any change.
	unauth := doRequest(t, h, http.MethodGet, "/api/rules", nil, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/rules status = %d, want 401", unauth.Code)
	}
	if errResp := decodeError(t, unauth); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}

	cookie, csrf, _ := loginForTest(t, h)

	noCSRF := doRequest(t, h, http.MethodPost, "/api/rules", businessValidRuleBody("rule-1"), []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST /api/rules without CSRF status = %d, want 403", noCSRF.Code)
	}
	if errResp := decodeError(t, noCSRF); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("missing CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}
	if fake.publishCount() != 0 {
		t.Fatalf("publish calls after rejected request = %d, want 0", fake.publishCount())
	}

	// Initial list is an empty JSON array, not null.
	empty := doRequest(t, h, http.MethodGet, "/api/rules", nil, []*http.Cookie{cookie}, nil)
	if empty.Code != http.StatusOK {
		t.Fatalf("GET /api/rules status = %d, body = %s", empty.Code, empty.Body.String())
	}
	if got := decodeBusinessResponse[rulesListResponse](t, empty); got.Rules == nil || len(got.Rules) != 0 {
		t.Fatalf("empty rules list = %+v, want non-nil empty slice", got)
	}

	// Create rule v1 and publish policy.
	createdRec := doRequest(t, h, http.MethodPost, "/api/rules", businessValidRuleBody("rule-1"), []*http.Cookie{cookie}, csrfHeaders(csrf))
	if createdRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/rules status = %d, body = %s", createdRec.Code, createdRec.Body.String())
	}
	created := decodeBusinessResponse[protocol.Rule](t, createdRec)
	if created.ID != "rule-1" || created.Version != 1 || !created.Enabled || created.Parser != "sshd" ||
		created.Threshold != 5 || created.Scope != protocol.ScopeGlobal || created.MaxBansPerMinute != 10 {
		t.Fatalf("created rule = %+v", created)
	}
	if len(created.Conditions) != 1 || created.Conditions[0].Operator != protocol.OperatorEq {
		t.Fatalf("created rule conditions = %+v", created.Conditions)
	}
	if fake.publishCount() != 1 {
		t.Fatalf("publish calls after create = %d, want 1", fake.publishCount())
	}

	// Duplicate id conflicts without publishing.
	dup := doRequest(t, h, http.MethodPost, "/api/rules", businessValidRuleBody("rule-1"), []*http.Cookie{cookie}, csrfHeaders(csrf))
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /api/rules status = %d, want 409; body = %s", dup.Code, dup.Body.String())
	}
	if errResp := decodeError(t, dup); errResp.Error.Code != protocol.ErrCodeConflict {
		t.Fatalf("duplicate rule error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeConflict)
	}

	// Invalid rules are rejected with 400 VALIDATION_ERROR (empty conditions,
	// bad operator, out-of-range numeric field).
	for name, mutate := range map[string]func(map[string]any){
		"empty conditions": func(b map[string]any) { b["id"] = "bad-1"; b["conditions"] = []map[string]any{} },
		"bad operator": func(b map[string]any) {
			b["id"] = "bad-2"
			b["conditions"] = []map[string]any{{"field": "event", "operator": "contains", "value": "x"}}
		},
		"zero threshold": func(b map[string]any) { b["id"] = "bad-3"; b["threshold"] = 0 },
		"zero window":    func(b map[string]any) { b["id"] = "bad-4"; b["window_seconds"] = 0 },
		"bad scope":      func(b map[string]any) { b["id"] = "bad-5"; b["scope"] = "cluster" },
		"empty in item": func(b map[string]any) {
			b["id"] = "bad-6"
			b["conditions"] = []map[string]any{{"field": "user", "operator": "in", "value": "root,,admin"}}
		},
	} {
		body := businessValidRuleBody("ignored")
		mutate(body)
		rec := doRequest(t, h, http.MethodPost, "/api/rules", body, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400; body = %s", name, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("%s: error code = %q, want %q", name, errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}
	if fake.publishCount() != 1 {
		t.Fatalf("publish calls after rejected creates = %d, want 1", fake.publishCount())
	}

	// Get and list.
	getRec := doRequest(t, h, http.MethodGet, "/api/rules/rule-1", nil, []*http.Cookie{cookie}, nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /api/rules/rule-1 status = %d, body = %s", getRec.Code, getRec.Body.String())
	}
	if got := decodeBusinessResponse[protocol.Rule](t, getRec); got.Version != 1 || got.Name != created.Name {
		t.Fatalf("GET rule = %+v, want version 1", got)
	}
	missing := doRequest(t, h, http.MethodGet, "/api/rules/does-not-exist", nil, []*http.Cookie{cookie}, nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("GET missing rule status = %d, want 404", missing.Code)
	}
	if errResp := decodeError(t, missing); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("missing rule error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}

	// Update content -> v2, publishes policy, audits rule.update.
	updateRec := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{
		"name":      "updated name",
		"threshold": 7,
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if updateRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/rules/rule-1 status = %d, body = %s", updateRec.Code, updateRec.Body.String())
	}
	v2 := decodeBusinessResponse[protocol.Rule](t, updateRec)
	if v2.Version != 2 || v2.Name != "updated name" || v2.Threshold != 7 || !v2.Enabled {
		t.Fatalf("updated rule = %+v, want version 2 with preserved enabled", v2)
	}
	if fake.publishCount() != 2 {
		t.Fatalf("publish calls after update = %d, want 2", fake.publishCount())
	}

	// PUT with only enabled=false disables, bumps version, publishes, audits.
	disableRec := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{"enabled": false}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if disableRec.Code != http.StatusOK {
		t.Fatalf("disable rule status = %d, body = %s", disableRec.Code, disableRec.Body.String())
	}
	v3 := decodeBusinessResponse[protocol.Rule](t, disableRec)
	if v3.Version != 3 || v3.Enabled || v3.Name != "updated name" || v3.Threshold != 7 {
		t.Fatalf("disabled rule = %+v, want version 3 disabled with other fields preserved", v3)
	}
	if fake.publishCount() != 3 {
		t.Fatalf("publish calls after disable = %d, want 3", fake.publishCount())
	}

	// PUT with only enabled=true re-enables, bumps version, publishes.
	enableRec := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{"enabled": true}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if enableRec.Code != http.StatusOK {
		t.Fatalf("enable rule status = %d, body = %s", enableRec.Code, enableRec.Body.String())
	}
	v4 := decodeBusinessResponse[protocol.Rule](t, enableRec)
	if v4.Version != 4 || !v4.Enabled {
		t.Fatalf("enabled rule = %+v, want version 4 enabled", v4)
	}
	if fake.publishCount() != 4 {
		t.Fatalf("publish calls after enable = %d, want 4", fake.publishCount())
	}

	// Identical PUT is a no-op: no version bump, no publish, no audit entry.
	noopRec := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{"enabled": true}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if noopRec.Code != http.StatusOK {
		t.Fatalf("no-op PUT status = %d, body = %s", noopRec.Code, noopRec.Body.String())
	}
	if noop := decodeBusinessResponse[protocol.Rule](t, noopRec); noop.Version != 4 {
		t.Fatalf("no-op PUT version = %d, want 4", noop.Version)
	}
	if fake.publishCount() != 4 {
		t.Fatalf("publish calls after no-op PUT = %d, want 4", fake.publishCount())
	}

	// Invalid PUT and mismatched id are rejected without side effects.
	badPut := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{"threshold": 0}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if badPut.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, want 400; body = %s", badPut.Code, badPut.Body.String())
	}
	if errResp := decodeError(t, badPut); errResp.Error.Code != protocol.ErrCodeValidationError {
		t.Fatalf("invalid PUT error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
	}
	mismatch := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{"id": "other", "name": "x"}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if mismatch.Code != http.StatusBadRequest {
		t.Fatalf("mismatched id PUT status = %d, want 400", mismatch.Code)
	}
	missingPut := doRequest(t, h, http.MethodPut, "/api/rules/does-not-exist", map[string]any{"name": "x"}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if missingPut.Code != http.StatusNotFound {
		t.Fatalf("PUT missing rule status = %d, want 404", missingPut.Code)
	}
	if fake.publishCount() != 4 {
		t.Fatalf("publish calls after rejected PUTs = %d, want 4", fake.publishCount())
	}

	// Version history is newest first with the actor recorded.
	versionsRec := doRequest(t, h, http.MethodGet, "/api/rules/rule-1/versions", nil, []*http.Cookie{cookie}, nil)
	if versionsRec.Code != http.StatusOK {
		t.Fatalf("GET rule versions status = %d, body = %s", versionsRec.Code, versionsRec.Body.String())
	}
	versions := decodeBusinessResponse[ruleVersionsResponse](t, versionsRec)
	if len(versions.Versions) != 4 {
		t.Fatalf("rule versions count = %d, want 4", len(versions.Versions))
	}
	for i, wantVersion := range []int{4, 3, 2, 1} {
		v := versions.Versions[i]
		if v.Version != wantVersion || v.Rule.Version != wantVersion || v.RuleID != "rule-1" || v.CreatedBy != testAdminUser || v.CreatedAt <= 0 {
			t.Fatalf("version[%d] = %+v, want version %d by %q", i, v, wantVersion, testAdminUser)
		}
	}
	if !versions.Versions[0].Rule.Enabled || versions.Versions[1].Rule.Enabled {
		t.Fatalf("version enabled snapshots = v4:%t v3:%t, want true,false", versions.Versions[0].Rule.Enabled, versions.Versions[1].Rule.Enabled)
	}
	if versions.Versions[2].Rule.Threshold != 7 || versions.Versions[3].Rule.Threshold != 5 {
		t.Fatalf("version history thresholds = v2:%d v1:%d, want 7,5", versions.Versions[2].Rule.Threshold, versions.Versions[3].Rule.Threshold)
	}
	missingVersions := doRequest(t, h, http.MethodGet, "/api/rules/does-not-exist/versions", nil, []*http.Cookie{cookie}, nil)
	if missingVersions.Code != http.StatusNotFound {
		t.Fatalf("GET missing rule versions status = %d, want 404", missingVersions.Code)
	}

	// Every rule mutation wrote one audit entry with the session actor.
	actions := businessAuditActions(t, st, "rule-1")
	wantActions := map[string]int{
		audit.AuditActionRuleCreate:  1,
		audit.AuditActionRuleUpdate:  1,
		audit.AuditActionRuleDisable: 1,
		audit.AuditActionRuleEnable:  1,
	}
	if len(actions) != len(wantActions) {
		t.Fatalf("rule audit actions = %v, want %v", actions, wantActions)
	}
	for action, want := range wantActions {
		if actions[action] != want {
			t.Fatalf("rule audit action %q count = %d, want %d (all=%v)", action, actions[action], want, actions)
		}
	}

	// POST without an id generates one and still creates v1.
	noIDBody := businessValidRuleBody("")
	delete(noIDBody, "id")
	genRec := doRequest(t, h, http.MethodPost, "/api/rules", noIDBody, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if genRec.Code != http.StatusCreated {
		t.Fatalf("POST without id status = %d, body = %s", genRec.Code, genRec.Body.String())
	}
	gen := decodeBusinessResponse[protocol.Rule](t, genRec)
	if gen.ID == "" || gen.Version != 1 {
		t.Fatalf("generated rule = %+v, want non-empty id and version 1", gen)
	}

	// Publish failures are logged and still return success after the rule
	// commit: create returns 201 and update returns 200 with rule and audit
	// persisted.
	fake.mu.Lock()
	fake.publishErr = errors.New("publish exploded")
	fake.mu.Unlock()

	createFailRec := doRequest(t, h, http.MethodPost, "/api/rules", businessValidRuleBody("rule-publish-fail"), []*http.Cookie{cookie}, csrfHeaders(csrf))
	if createFailRec.Code != http.StatusCreated {
		t.Fatalf("POST with publish failure status = %d, want 201; body = %s", createFailRec.Code, createFailRec.Body.String())
	}
	createFail := decodeBusinessResponse[protocol.Rule](t, createFailRec)
	if createFail.ID != "rule-publish-fail" || createFail.Version != 1 {
		t.Fatalf("POST with publish failure rule = %+v, want version 1", createFail)
	}
	if stored, err := st.GetRule(ctx, "rule-publish-fail"); err != nil || stored.Version != 1 || stored.Threshold != 5 {
		t.Fatalf("GetRule after create publish failure = %+v, %v", stored, err)
	}
	createFailEntries, err := st.ListAudit(ctx, store.AuditFilter{
		Action:   audit.AuditActionRuleCreate,
		TargetID: "rule-publish-fail",
		Limit:    protocol.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit create publish failure: %v", err)
	}
	if len(createFailEntries) != 1 || createFailEntries[0].Actor != testAdminUser || createFailEntries[0].RemoteIP != "192.0.2.1" {
		t.Fatalf("rule.create audit after publish failure = %+v", createFailEntries)
	}
	if fake.publishCount() != 6 {
		t.Fatalf("publish calls after create publish failure = %d, want 6", fake.publishCount())
	}

	failRec := doRequest(t, h, http.MethodPut, "/api/rules/rule-1", map[string]any{"threshold": 99}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if failRec.Code != http.StatusOK {
		t.Fatalf("PUT with publish failure status = %d, want 200; body = %s", failRec.Code, failRec.Body.String())
	}
	failUpdated := decodeBusinessResponse[protocol.Rule](t, failRec)
	if failUpdated.Version != 5 || failUpdated.Threshold != 99 {
		t.Fatalf("PUT with publish failure rule = %+v, want version 5 threshold 99", failUpdated)
	}
	storedFail, err := st.GetRule(ctx, "rule-1")
	if err != nil || storedFail.Version != 5 || storedFail.Threshold != 99 {
		t.Fatalf("GetRule after update publish failure = %+v, %v", storedFail, err)
	}
	updateFailEntries, err := st.ListAudit(ctx, store.AuditFilter{
		Action:   audit.AuditActionRuleUpdate,
		TargetID: "rule-1",
		Limit:    protocol.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit update publish failure: %v", err)
	}
	if len(updateFailEntries) != 2 {
		t.Fatalf("rule.update audit entries after publish failure = %+v, want 2", updateFailEntries)
	}
	for _, entry := range updateFailEntries {
		if entry.Actor != testAdminUser || entry.RemoteIP != "192.0.2.1" {
			t.Fatalf("rule.update audit after publish failure = %+v, want actor/remote_ip", entry)
		}
	}
	if fake.publishCount() != 7 {
		t.Fatalf("publish calls after update publish failure = %d, want 7", fake.publishCount())
	}
}

func TestRulesAPIAuditFailureRollback(t *testing.T) {
	h, st, fake, dbPath := newBusinessTestHandlerWithDB(t)
	ctx := context.Background()
	cookie, csrf, _ := loginForTest(t, h)

	// Audit failure on create returns 500 and rolls the rule back.
	restore := hideAuditLog(t, dbPath)
	createRec := doRequest(t, h, http.MethodPost, "/api/rules", businessValidRuleBody("rule-audit-fail"), []*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()
	if createRec.Code != http.StatusInternalServerError {
		t.Fatalf("POST with audit failure status = %d, want 500; body = %s", createRec.Code, createRec.Body.String())
	}
	if errResp := decodeError(t, createRec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("POST audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	if _, err := st.GetRule(ctx, "rule-audit-fail"); !errors.Is(err, store.ErrRuleNotFound) {
		t.Fatalf("GetRule after create audit failure error = %v, want ErrRuleNotFound", err)
	}
	if fake.publishCount() != 0 {
		t.Fatalf("publish calls after create audit failure = %d, want 0", fake.publishCount())
	}

	// Seed a rule, then fail its update audit: 500 with the old rule kept.
	seedRec := doRequest(t, h, http.MethodPost, "/api/rules", businessValidRuleBody("rule-audit-update"), []*http.Cookie{cookie}, csrfHeaders(csrf))
	if seedRec.Code != http.StatusCreated {
		t.Fatalf("seed POST /api/rules status = %d, body = %s", seedRec.Code, seedRec.Body.String())
	}
	restore = hideAuditLog(t, dbPath)
	updateRec := doRequest(t, h, http.MethodPut, "/api/rules/rule-audit-update", map[string]any{"threshold": 42}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()
	if updateRec.Code != http.StatusInternalServerError {
		t.Fatalf("PUT with audit failure status = %d, want 500; body = %s", updateRec.Code, updateRec.Body.String())
	}
	if errResp := decodeError(t, updateRec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("PUT audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	stored, err := st.GetRule(ctx, "rule-audit-update")
	if err != nil || stored.Version != 1 || stored.Threshold != 5 {
		t.Fatalf("GetRule after update audit failure = %+v, %v, want version 1 threshold 5", stored, err)
	}
	versions, err := st.ListRuleVersions(ctx, "rule-audit-update")
	if err != nil || len(versions) != 1 {
		t.Fatalf("ListRuleVersions after update audit failure = %d, %v, want 1", len(versions), err)
	}
	if fake.publishCount() != 1 {
		t.Fatalf("publish calls after update audit failure = %d, want 1", fake.publishCount())
	}
	createEntries, err := st.ListAudit(ctx, store.AuditFilter{
		Action:   audit.AuditActionRuleCreate,
		TargetID: "rule-audit-update",
		Limit:    protocol.MaxAuditLimit,
	})
	if err != nil || len(createEntries) != 1 || createEntries[0].Actor != testAdminUser || createEntries[0].RemoteIP != "192.0.2.1" {
		t.Fatalf("rule.create audit after update audit failure = %+v, %v", createEntries, err)
	}
	updateEntries, err := st.ListAudit(ctx, store.AuditFilter{
		Action:   audit.AuditActionRuleUpdate,
		TargetID: "rule-audit-update",
		Limit:    protocol.MaxAuditLimit,
	})
	if err != nil || len(updateEntries) != 0 {
		t.Fatalf("rule.update audit after audit failure = %+v, %v, want none", updateEntries, err)
	}
}

func businessDecision(id, scope, serverID, ip, action, status, source, ruleID string, createdAt, expiresAt int64) protocol.Decision {
	return protocol.Decision{
		ID:              id,
		Scope:           scope,
		ServerID:        serverID,
		IP:              ip,
		Action:          action,
		RuleID:          ruleID,
		Reason:          "test decision",
		DurationSeconds: 300,
		ExpiresAt:       expiresAt,
		Status:          status,
		Source:          source,
		CreatedBy:       testAdminUser,
		CreatedAt:       createdAt,
	}
}

func seedBusinessDecision(t *testing.T, st *store.Store, d protocol.Decision) protocol.Decision {
	t.Helper()
	out, _, err := st.CreateDecision(context.Background(), d)
	if err != nil {
		t.Fatalf("CreateDecision %q: %v", d.ID, err)
	}
	return out
}

func TestManualBanUnbanAPI(t *testing.T) {
	h, _, fake := newBusinessTestHandler(t)

	// Both mutation routes require authentication and CSRF.
	if rec := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{"ip": "198.51.100.7", "scope": "global"}, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated manual ban status = %d, want 401", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodPost, "/api/decisions/dec-1/unban", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated unban status = %d, want 401", rec.Code)
	}

	cookie, csrf, _ := loginForTest(t, h)

	noCSRF := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip": "198.51.100.7", "scope": "global", "duration_seconds": 300, "reason": "manual",
	}, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("manual ban without CSRF status = %d, want 403", noCSRF.Code)
	}
	if errResp := decodeError(t, noCSRF); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("manual ban CSRF error = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}
	unbanNoCSRF := doRequest(t, h, http.MethodPost, "/api/decisions/dec-1/unban", nil, []*http.Cookie{cookie}, nil)
	if unbanNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("unban without CSRF status = %d, want 403", unbanNoCSRF.Code)
	}
	if fake.banRequestCount() != 0 || fake.unbanCallCount() != 0 {
		t.Fatalf("hub calls after CSRF rejection: ban=%d unban=%d, want 0,0", fake.banRequestCount(), fake.unbanCallCount())
	}

	// Global manual ban calls hub Ban with the session actor and returns 201.
	globalRec := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip":               "198.51.100.7",
		"scope":            "global",
		"duration_seconds": 300,
		"reason":           "manual global ban",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if globalRec.Code != http.StatusCreated {
		t.Fatalf("POST global manual ban status = %d, body = %s", globalRec.Code, globalRec.Body.String())
	}
	globalDecision := decodeBusinessResponse[protocol.Decision](t, globalRec)
	if globalDecision.Scope != protocol.ScopeGlobal || globalDecision.IP != "198.51.100.7" ||
		globalDecision.ServerID != "" || globalDecision.DurationSeconds != 300 ||
		globalDecision.Action != protocol.ActionBan || globalDecision.Status != protocol.StatusActive ||
		globalDecision.Source != protocol.SourceCenter || globalDecision.CreatedBy != testAdminUser {
		t.Fatalf("global manual ban decision = %+v", globalDecision)
	}
	if fake.banRequestCount() != 1 {
		t.Fatalf("hub Ban calls = %d, want 1", fake.banRequestCount())
	}
	gotReq := fake.banReqs[0]
	if gotReq.IP != "198.51.100.7" || gotReq.Scope != protocol.ScopeGlobal || gotReq.ServerID != "" ||
		gotReq.DurationSeconds != 300 || gotReq.Reason != "manual global ban" || gotReq.Actor != testAdminUser {
		t.Fatalf("hub Ban request = %+v", gotReq)
	}

	// Local manual ban forwards server_id and duration; 0 uses hub default.
	localRec := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip":               "198.51.100.8",
		"scope":            "local",
		"server_id":        "srv-1",
		"duration_seconds": 0,
		"reason":           "manual local ban",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if localRec.Code != http.StatusCreated {
		t.Fatalf("POST local manual ban status = %d, body = %s", localRec.Code, localRec.Body.String())
	}
	localDecision := decodeBusinessResponse[protocol.Decision](t, localRec)
	if localDecision.Scope != protocol.ScopeLocal || localDecision.ServerID != "srv-1" || localDecision.DurationSeconds != protocol.DefaultManualBanSeconds {
		t.Fatalf("local manual ban decision = %+v", localDecision)
	}
	if fake.banRequestCount() != 2 {
		t.Fatalf("hub Ban calls = %d, want 2", fake.banRequestCount())
	}
	gotLocal := fake.banReqs[1]
	if gotLocal.Scope != protocol.ScopeLocal || gotLocal.ServerID != "srv-1" || gotLocal.DurationSeconds != 0 || gotLocal.Actor != testAdminUser {
		t.Fatalf("local hub Ban request = %+v", gotLocal)
	}

	// Malformed JSON and hub validation errors map to 400 VALIDATION_ERROR.
	badJSON := doRequest(t, h, http.MethodPost, "/api/decisions", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if badJSON.Code != http.StatusBadRequest {
		t.Fatalf("empty manual ban body status = %d, want 400", badJSON.Code)
	}
	if errResp := decodeError(t, badJSON); errResp.Error.Code != protocol.ErrCodeValidationError {
		t.Fatalf("empty manual ban body error = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
	}

	fake.mu.Lock()
	fake.banFunc = func(context.Context, application.ManualBanInput) (protocol.Decision, error) {
		return protocol.Decision{}, &apperr.Error{Code: protocol.ErrCodeValidationError, Message: "invalid IP"}
	}
	fake.mu.Unlock()
	invalidBan := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip": "not-an-ip", "scope": "global", "duration_seconds": 300, "reason": "x",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if invalidBan.Code != http.StatusBadRequest {
		t.Fatalf("hub validation error status = %d, want 400", invalidBan.Code)
	}
	if errResp := decodeError(t, invalidBan); errResp.Error.Code != protocol.ErrCodeValidationError || errResp.Error.Message != "invalid IP" {
		t.Fatalf("hub validation error body = %+v", errResp.Error)
	}

	// Unknown hub failures become 500 INTERNAL without leaking details.
	fake.mu.Lock()
	fake.banFunc = func(context.Context, application.ManualBanInput) (protocol.Decision, error) {
		return protocol.Decision{}, errors.New("database exploded")
	}
	fake.mu.Unlock()
	internalRec := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip": "198.51.100.9", "scope": "global", "duration_seconds": 300, "reason": "x",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if internalRec.Code != http.StatusInternalServerError {
		t.Fatalf("hub internal error status = %d, want 500", internalRec.Code)
	}
	errResp := decodeError(t, internalRec)
	if errResp.Error.Code != protocol.ErrCodeInternal || errResp.Error.Message != "internal server error" {
		t.Fatalf("hub internal error body = %+v, want INTERNAL/internal server error", errResp.Error)
	}
	fake.mu.Lock()
	fake.banFunc = nil
	fake.mu.Unlock()

	// Unban calls hub Unban with the decision id and session actor.
	unbanRec := doRequest(t, h, http.MethodPost, "/api/decisions/dec-42/unban", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if unbanRec.Code != http.StatusOK {
		t.Fatalf("unban status = %d, body = %s", unbanRec.Code, unbanRec.Body.String())
	}
	unbanned := decodeBusinessResponse[protocol.Decision](t, unbanRec)
	if unbanned.ID != "dec-42" || unbanned.Status != protocol.StatusRemoved {
		t.Fatalf("unban response = %+v, want removed dec-42", unbanned)
	}
	if fake.unbanCallCount() != 1 {
		t.Fatalf("hub Unban calls = %d, want 1", fake.unbanCallCount())
	}
	if got := fake.unbanCalls[0]; got.DecisionID != "dec-42" || got.Actor != testAdminUser {
		t.Fatalf("hub Unban call = %+v, want dec-42 by %q", got, testAdminUser)
	}

	// Unknown decision maps to 404 NOT_FOUND.
	fake.mu.Lock()
	fake.unbanFunc = func(context.Context, string, string) (protocol.Decision, error) {
		return protocol.Decision{}, errTestDecisionNotFound
	}
	fake.mu.Unlock()
	missingUnban := doRequest(t, h, http.MethodPost, "/api/decisions/missing/unban", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if missingUnban.Code != http.StatusNotFound {
		t.Fatalf("unban missing decision status = %d, want 404", missingUnban.Code)
	}
	if errResp := decodeError(t, missingUnban); errResp.Error.Code != protocol.ErrCodeNotFound || errResp.Error.Message != "decision not found" {
		t.Fatalf("unban missing error = %+v, want NOT_FOUND/decision not found", errResp.Error)
	}
}

func TestDecisionsAPI(t *testing.T) {
	h, st, _ := newBusinessTestHandler(t)

	base := int64(1_800_000_000_000)
	seedBusinessDecision(t, st, businessDecision("dec-1", protocol.ScopeGlobal, "", "203.0.113.1",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, "", base+100, base+100_000))
	seedBusinessDecision(t, st, businessDecision("dec-2", protocol.ScopeLocal, "srv-1", "203.0.113.2",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceAgentRule, "rule-1", base+200, base+200_000))
	seedBusinessDecision(t, st, businessDecision("dec-3", protocol.ScopeLocal, "srv-1", "203.0.113.3",
		protocol.ActionBan, protocol.StatusRemoved, protocol.SourceCenter, "", base+300, base+300_000))
	seedBusinessDecision(t, st, businessDecision("dec-4", protocol.ScopeLocal, "srv-2", "203.0.113.4",
		protocol.ActionBan, protocol.StatusExpired, protocol.SourceAgentRule, "rule-1", base+400, base+400_000))
	seedBusinessDecision(t, st, businessDecision("dec-5", protocol.ScopeGlobal, "", "203.0.113.5",
		protocol.ActionUnban, protocol.StatusRemoved, protocol.SourceCenter, "", base+500, base+500_000))

	if rec := doRequest(t, h, http.MethodGet, "/api/decisions", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/decisions status = %d, want 401", rec.Code)
	}
	cookie, _, _ := loginForTest(t, h)

	get := func(query string) decisionsListResponse {
		t.Helper()
		target := "/api/decisions"
		if query != "" {
			target += "?" + query
		}
		rec := doRequest(t, h, http.MethodGet, target, nil, []*http.Cookie{cookie}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", target, rec.Code, rec.Body.String())
		}
		return decodeBusinessResponse[decisionsListResponse](t, rec)
	}
	ids := func(resp decisionsListResponse) []string {
		out := make([]string, len(resp.Decisions))
		for i, d := range resp.Decisions {
			out[i] = d.ID
		}
		return out
	}
	equalIDs := func(t *testing.T, got, want []string, label string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s ids = %v, want %v", label, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s ids = %v, want %v", label, got, want)
			}
		}
	}

	// Default listing is newest first with pagination defaults.
	all := get("")
	if all.Total != 5 || all.Limit != protocol.DefaultDecisionLimit || all.Offset != 0 {
		t.Fatalf("default decisions page = total %d limit %d offset %d", all.Total, all.Limit, all.Offset)
	}
	equalIDs(t, ids(all), []string{"dec-5", "dec-4", "dec-3", "dec-2", "dec-1"}, "default")

	cases := []struct {
		query string
		want  []string
		total int64
	}{
		{"server_id=srv-1", []string{"dec-3", "dec-2"}, 2},
		{"scope=global", []string{"dec-5", "dec-1"}, 2},
		{"scope=local", []string{"dec-4", "dec-3", "dec-2"}, 3},
		{"status=active", []string{"dec-2", "dec-1"}, 2},
		{"status=removed", []string{"dec-5", "dec-3"}, 2},
		{"source=agent_rule", []string{"dec-4", "dec-2"}, 2},
		{"source=center", []string{"dec-5", "dec-3", "dec-1"}, 3},
		{"action=unban", []string{"dec-5"}, 1},
		{"action=ban", []string{"dec-4", "dec-3", "dec-2", "dec-1"}, 4},
		{"rule_id=rule-1", []string{"dec-4", "dec-2"}, 2},
		{"ip=203.0.113.1", []string{"dec-1"}, 1},
		{"since=" + url.QueryEscape("0") + "&until=" + url.QueryEscape(formatInt(base+200)) + "&status=active", []string{"dec-2", "dec-1"}, 2},
		{"since=" + formatInt(base+200) + "&until=" + formatInt(base+400), []string{"dec-4", "dec-3", "dec-2"}, 3},
		{"since=" + formatInt(base+500), []string{"dec-5"}, 1},
		{"until=" + formatInt(base+100), []string{"dec-1"}, 1},
		{"scope=local&status=active&source=agent_rule&rule_id=rule-1", []string{"dec-2"}, 1},
	}
	for _, tc := range cases {
		resp := get(tc.query)
		if resp.Total != tc.total {
			t.Fatalf("GET %s total = %d, want %d", tc.query, resp.Total, tc.total)
		}
		equalIDs(t, ids(resp), tc.want, tc.query)
	}

	page := get("limit=2&offset=1")
	if page.Total != 5 || page.Limit != 2 || page.Offset != 1 {
		t.Fatalf("paged decisions meta = total %d limit %d offset %d", page.Total, page.Limit, page.Offset)
	}
	equalIDs(t, ids(page), []string{"dec-4", "dec-3"}, "limit=2&offset=1")
	secondPage := get("limit=2&offset=3")
	equalIDs(t, ids(secondPage), []string{"dec-2", "dec-1"}, "limit=2&offset=3")
	capped := get("limit=999")
	if capped.Limit != protocol.MaxDecisionLimit || len(capped.Decisions) != 5 {
		t.Fatalf("capped decisions page = limit %d len %d", capped.Limit, len(capped.Decisions))
	}

	// Invalid filters and pagination return 400 VALIDATION_ERROR.
	for _, query := range []string{
		"since=-1", "until=abc", "since=x", "limit=0", "limit=-2", "limit=abc",
		"offset=-1", "offset=x", "scope=cluster", "status=unknown", "source=human", "action=pause",
	} {
		rec := doRequest(t, h, http.MethodGet, "/api/decisions?"+query, nil, []*http.Cookie{cookie}, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /api/decisions?%s status = %d, want 400; body = %s", query, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("GET /api/decisions?%s error code = %q, want %q", query, errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}

	// Empty result is an empty array, not null.
	empty := get("server_id=missing")
	if empty.Total != 0 || empty.Decisions == nil || len(empty.Decisions) != 0 {
		t.Fatalf("empty decisions response = %+v, want non-nil empty slice", empty)
	}
}

func businessTestEvent(id, serverID string, ts int64, kind, ip, ruleID string) protocol.Event {
	ev := protocol.Event{
		ID:       id,
		ServerID: serverID,
		TS:       ts,
		Kind:     kind,
		RuleID:   ruleID,
		IP:       ip,
		Scope:    protocol.ScopeLocal,
		Action:   protocol.ActionBan,
		Reason:   "test reason",
		Evidence: []protocol.Evidence{{
			TS:     ts,
			Line:   "Failed password for root from " + ip,
			Fields: map[string]string{"user": "root", "ip": ip},
		}},
	}
	if kind == protocol.KindRuleMatch {
		ev.DecisionID = "dec-" + id
		ev.BanSeconds = 600
		ev.ExpiresAt = ts + int64(ev.BanSeconds)*1000
	}
	return ev
}

func seedBusinessEvent(t *testing.T, st *store.Store, ev protocol.Event) {
	t.Helper()
	created, err := st.InsertEvent(context.Background(), ev)
	if err != nil {
		t.Fatalf("InsertEvent %q: %v", ev.ID, err)
	}
	if !created {
		t.Fatalf("InsertEvent %q created = false, want true", ev.ID)
	}
}

func TestEventsAPI(t *testing.T) {
	h, st, _ := newBusinessTestHandler(t)

	base := int64(1_800_000_000_000)
	e1 := businessTestEvent("ev-1", "srv-1", base+100, protocol.KindRuleMatch, "203.0.113.10", "rule-1")
	e1.Evidence = append(e1.Evidence, protocol.Evidence{TS: base + 99, Line: "second log line", Fields: map[string]string{"service": "sshd"}})
	seedBusinessEvent(t, st, e1)

	e2 := businessTestEvent("ev-2", "srv-1", base+200, protocol.KindBanRemoved, "203.0.113.10", "rule-1")
	e2.Action = protocol.ActionUnban
	e2.DecisionID = "dec-ev-1"
	e2.Reason = "expired or reconciled"
	e2.Evidence = []protocol.Evidence{{TS: base + 200, Line: "removed banned ip", Fields: map[string]string{"reason": "reconciled"}}}
	seedBusinessEvent(t, st, e2)

	e3 := businessTestEvent("ev-3", "srv-2", base+300, protocol.KindBanRejectedWhitelist, "127.0.0.1", "rule-1")
	e3.Reason = "loopback protected"
	e3.Evidence = []protocol.Evidence{{TS: base + 300, Line: "loopback attempt", Fields: map[string]string{"whitelisted": "true"}}}
	seedBusinessEvent(t, st, e3)

	e4 := businessTestEvent("ev-4", "srv-2", base+400, protocol.KindCircuitBreaker, "203.0.113.20", "rule-1")
	e4.Action = protocol.ActionPause
	e4.Reason = "max bans per minute exceeded"
	e4.Evidence = nil
	seedBusinessEvent(t, st, e4)

	if rec := doRequest(t, h, http.MethodGet, "/api/events", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/events status = %d, want 401", rec.Code)
	}
	if rec := doRequest(t, h, http.MethodGet, "/api/events/ev-1", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/events/ev-1 status = %d, want 401", rec.Code)
	}
	cookie, _, _ := loginForTest(t, h)

	get := func(query string) eventsListResponse {
		t.Helper()
		target := "/api/events"
		if query != "" {
			target += "?" + query
		}
		rec := doRequest(t, h, http.MethodGet, target, nil, []*http.Cookie{cookie}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", target, rec.Code, rec.Body.String())
		}
		return decodeBusinessResponse[eventsListResponse](t, rec)
	}
	ids := func(resp eventsListResponse) []string {
		out := make([]string, len(resp.Events))
		for i, ev := range resp.Events {
			out[i] = ev.ID
		}
		return out
	}
	equalIDs := func(t *testing.T, got, want []string, label string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s ids = %v, want %v", label, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s ids = %v, want %v", label, got, want)
			}
		}
	}

	all := get("")
	if all.Total != 4 || all.Limit != protocol.DefaultEventLimit || all.Offset != 0 {
		t.Fatalf("default events page = total %d limit %d offset %d", all.Total, all.Limit, all.Offset)
	}
	equalIDs(t, ids(all), []string{"ev-4", "ev-3", "ev-2", "ev-1"}, "default")
	if len(all.Events[0].Evidence) != 0 {
		t.Fatalf("ev-4 evidence = %+v, want empty", all.Events[0].Evidence)
	}

	cases := []struct {
		query string
		want  []string
		total int64
	}{
		{"server_id=srv-1", []string{"ev-2", "ev-1"}, 2},
		{"server_id=srv-2", []string{"ev-4", "ev-3"}, 2},
		{"kind=ban_removed", []string{"ev-2"}, 1},
		{"kind=rule_match", []string{"ev-1"}, 1},
		{"kind=ban_rejected_whitelist", []string{"ev-3"}, 1},
		{"kind=circuit_breaker", []string{"ev-4"}, 1},
		{"rule_id=rule-1", []string{"ev-4", "ev-3", "ev-2", "ev-1"}, 4},
		{"ip=203.0.113.10", []string{"ev-2", "ev-1"}, 2},
		{"ip=127.0.0.1", []string{"ev-3"}, 1},
		{"since=" + formatInt(base+200) + "&until=" + formatInt(base+300), []string{"ev-3", "ev-2"}, 2},
		{"since=" + formatInt(base+400), []string{"ev-4"}, 1},
		{"until=" + formatInt(base+100), []string{"ev-1"}, 1},
		{"server_id=srv-1&kind=ban_removed&ip=203.0.113.10", []string{"ev-2"}, 1},
	}
	for _, tc := range cases {
		resp := get(tc.query)
		if resp.Total != tc.total {
			t.Fatalf("GET %s total = %d, want %d", tc.query, resp.Total, tc.total)
		}
		equalIDs(t, ids(resp), tc.want, tc.query)
	}

	page := get("limit=2&offset=2")
	if page.Total != 4 || page.Limit != 2 || page.Offset != 2 {
		t.Fatalf("paged events meta = total %d limit %d offset %d", page.Total, page.Limit, page.Offset)
	}
	equalIDs(t, ids(page), []string{"ev-2", "ev-1"}, "limit=2&offset=2")
	capped := get("limit=999")
	if capped.Limit != protocol.MaxEventLimit || len(capped.Events) != 4 {
		t.Fatalf("capped events page = limit %d len %d", capped.Limit, len(capped.Events))
	}

	// Detail includes evidence, parsed fields, ban_removed kind, and decision
	// linkage.
	detailRec := doRequest(t, h, http.MethodGet, "/api/events/ev-1", nil, []*http.Cookie{cookie}, nil)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET /api/events/ev-1 status = %d, body = %s", detailRec.Code, detailRec.Body.String())
	}
	detail := decodeBusinessResponse[protocol.Event](t, detailRec)
	if detail.Kind != protocol.KindRuleMatch || detail.DecisionID != "dec-ev-1" || detail.BanSeconds != 600 ||
		detail.ExpiresAt != base+100+600*1000 || len(detail.Evidence) != 2 {
		t.Fatalf("event detail = %+v", detail)
	}
	if detail.Evidence[0].Fields["user"] != "root" || detail.Evidence[0].Fields["ip"] != "203.0.113.10" ||
		detail.Evidence[1].Line != "second log line" || detail.Evidence[1].Fields["service"] != "sshd" {
		t.Fatalf("event detail evidence = %+v", detail.Evidence)
	}
	removedRec := doRequest(t, h, http.MethodGet, "/api/events/ev-2", nil, []*http.Cookie{cookie}, nil)
	if removedRec.Code != http.StatusOK {
		t.Fatalf("GET /api/events/ev-2 status = %d, body = %s", removedRec.Code, removedRec.Body.String())
	}
	removed := decodeBusinessResponse[protocol.Event](t, removedRec)
	if removed.Kind != protocol.KindBanRemoved || removed.Action != protocol.ActionUnban || removed.DecisionID != "dec-ev-1" ||
		len(removed.Evidence) != 1 || removed.Evidence[0].Line != "removed banned ip" || removed.Evidence[0].Fields["reason"] != "reconciled" {
		t.Fatalf("ban_removed event detail = %+v", removed)
	}

	missing := doRequest(t, h, http.MethodGet, "/api/events/does-not-exist", nil, []*http.Cookie{cookie}, nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("GET missing event status = %d, want 404", missing.Code)
	}
	if errResp := decodeError(t, missing); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("missing event error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}

	for _, query := range []string{"kind=unknown", "since=-1", "until=abc", "limit=0", "limit=-1", "offset=-1"} {
		rec := doRequest(t, h, http.MethodGet, "/api/events?"+query, nil, []*http.Cookie{cookie}, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /api/events?%s status = %d, want 400; body = %s", query, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("GET /api/events?%s error code = %q, want %q", query, errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}

	empty := get("server_id=missing")
	if empty.Total != 0 || empty.Events == nil || len(empty.Events) != 0 {
		t.Fatalf("empty events response = %+v, want non-nil empty slice", empty)
	}
}

func TestOverviewAPI(t *testing.T) {
	h, st, _ := newBusinessTestHandler(t)
	ctx := context.Background()

	// Two servers: one online (hello received), one never seen.
	issued1, err := st.CreateEnrollmentToken(ctx, testAdminUser, 3600_000_000_000)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res1, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued1.Token, Hostname: "web-1", Version: "0.1.0", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	if err := st.UpdateServerHello(ctx, res1.Server.ID, protocol.AgentHello{
		Hostname: "web-1", Version: "0.1.0", OS: "linux", Arch: "amd64", EnforcerMode: protocol.EnforcerMemory,
	}); err != nil {
		t.Fatalf("UpdateServerHello: %v", err)
	}
	issued2, err := st.CreateEnrollmentToken(ctx, testAdminUser, 3600_000_000_000)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken second: %v", err)
	}
	res2, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued2.Token, Hostname: "web-2", Version: "0.1.0", OS: "linux", Arch: "arm64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken second: %v", err)
	}

	now := protocol.NowMS()
	created := now - 10_000

	// Active bans count distinct IPs with an active, unexpired ban decision.
	activeExpiry := now + 600_000
	seedBusinessDecision(t, st, businessDecision("ban-a1", protocol.ScopeGlobal, "", "203.0.113.50",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, "", created, activeExpiry))
	seedBusinessDecision(t, st, businessDecision("ban-a2", protocol.ScopeLocal, res1.Server.ID, "203.0.113.50",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, "", created+1, activeExpiry))
	seedBusinessDecision(t, st, businessDecision("ban-b", protocol.ScopeLocal, res2.Server.ID, "203.0.113.51",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceAgentRule, "rule-1", created+2, activeExpiry))
	expiredDecision := businessDecision("ban-expired", protocol.ScopeGlobal, "", "203.0.113.52",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, "", now-20_000, now-1_000)
	seedBusinessDecision(t, st, expiredDecision)
	seedBusinessDecision(t, st, businessDecision("ban-removed", protocol.ScopeGlobal, "", "203.0.113.53",
		protocol.ActionBan, protocol.StatusRemoved, protocol.SourceCenter, "", created+3, activeExpiry))
	seedBusinessDecision(t, st, businessDecision("unban-row", protocol.ScopeGlobal, "", "203.0.113.54",
		protocol.ActionUnban, protocol.StatusActive, protocol.SourceCenter, "", created+4, activeExpiry))

	// Events: two in the bucket two hours ago for .9, one in the current hour
	// for .8, and one outside the 24-hour window for .99.
	const msPerHour = int64(3_600_000)
	hourStart := now - now%msPerHour
	twoHoursAgo := hourStart - 2*msPerHour
	oldTS := hourStart - 24*msPerHour - 1000
	seedBusinessEvent(t, st, businessTestEvent("ov-1", res1.Server.ID, twoHoursAgo+1000, protocol.KindRuleMatch, "198.51.100.9", "rule-1"))
	seedBusinessEvent(t, st, businessTestEvent("ov-2", res1.Server.ID, twoHoursAgo+2000, protocol.KindRuleMatch, "198.51.100.9", "rule-1"))
	seedBusinessEvent(t, st, businessTestEvent("ov-3", res2.Server.ID, hourStart, protocol.KindBanRejectedWhitelist, "198.51.100.8", "rule-1"))
	seedBusinessEvent(t, st, businessTestEvent("ov-old", res2.Server.ID, oldTS, protocol.KindRuleMatch, "203.0.113.99", "rule-1"))

	if rec := doRequest(t, h, http.MethodGet, "/api/overview", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/overview status = %d, want 401", rec.Code)
	}
	cookie, _, _ := loginForTest(t, h)

	rec := doRequest(t, h, http.MethodGet, "/api/overview", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode overview raw: %v", err)
	}
	for _, key := range []string{"servers_total", "servers_online", "active_bans", "events_24h", "top_sources"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("overview missing key %q: %s", key, rec.Body.String())
		}
	}
	overview := decodeBusinessResponse[application.Overview](t, rec)
	if overview.ServersTotal != 2 || overview.ServersOnline != 1 || overview.ActiveBans != 2 {
		t.Fatalf("overview counts = total %d online %d active_bans %d, want 2,1,2",
			overview.ServersTotal, overview.ServersOnline, overview.ActiveBans)
	}
	if len(overview.Events24h) != application.OverviewHours {
		t.Fatalf("overview events_24h len = %d, want %d", len(overview.Events24h), application.OverviewHours)
	}
	var totalEvents int64
	for i, bucket := range overview.Events24h {
		wantHour := hourStart - int64(application.OverviewHours-1-i)*msPerHour
		if bucket.Hour != wantHour {
			t.Fatalf("events_24h[%d].hour = %d, want %d", i, bucket.Hour, wantHour)
		}
		totalEvents += bucket.Count
	}
	if totalEvents != 3 {
		t.Fatalf("overview events_24h total = %d, want 3", totalEvents)
	}
	if overview.Events24h[21].Count != 2 {
		t.Fatalf("events_24h[21] (two hours ago) count = %d, want 2", overview.Events24h[21].Count)
	}
	if overview.Events24h[23].Count != 1 {
		t.Fatalf("events_24h[23] (current hour) count = %d, want 1", overview.Events24h[23].Count)
	}
	if len(overview.TopSources) != 2 {
		t.Fatalf("top_sources = %+v, want 2 entries", overview.TopSources)
	}
	if overview.TopSources[0].IP != "198.51.100.9" || overview.TopSources[0].Count != 2 ||
		overview.TopSources[1].IP != "198.51.100.8" || overview.TopSources[1].Count != 1 {
		t.Fatalf("top_sources = %+v, want .9:2 then .8:1", overview.TopSources)
	}
}

func TestWhitelistReject(t *testing.T) {
	h, st, fake := newBusinessTestHandler(t)
	ctx := context.Background()

	// Add a global whitelist entry; loopback is always protected.
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.GlobalWhitelist = []string{"203.0.113.77/32"}
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}

	// Make the fake hub mirror the real hub's whitelist gate and decision
	// creation so rejected bans never touch the decisions table.
	fake.mu.Lock()
	fake.banFunc = func(ctx context.Context, req application.ManualBanInput) (protocol.Decision, error) {
		cur, err := st.GetSettings(ctx)
		if err != nil {
			return protocol.Decision{}, err
		}
		protected, err := protocol.IsProtectedIP(req.IP, cur.GlobalWhitelist)
		if err != nil {
			return protocol.Decision{}, &apperr.Error{Code: protocol.ErrCodeValidationError, Message: err.Error()}
		}
		if protected {
			return protocol.Decision{}, application.ErrWhitelistProtected
		}
		if err := protocol.ValidateIP(req.IP); err != nil {
			return protocol.Decision{}, &apperr.Error{Code: protocol.ErrCodeValidationError, Message: err.Error()}
		}
		if err := protocol.ValidateScope(req.Scope); err != nil {
			return protocol.Decision{}, &apperr.Error{Code: protocol.ErrCodeValidationError, Message: err.Error()}
		}
		now := protocol.NowMS()
		dur := protocol.NormalizeManualBanDuration(req.DurationSeconds)
		serverID := req.ServerID
		if req.Scope == protocol.ScopeGlobal {
			serverID = ""
		} else if serverID == "" {
			return protocol.Decision{}, &apperr.Error{Code: protocol.ErrCodeValidationError, Message: "server_id is required for local bans"}
		}
		decision := protocol.Decision{
			ID:              protocol.NewID(),
			Scope:           req.Scope,
			ServerID:        serverID,
			IP:              req.IP,
			Action:          protocol.ActionBan,
			Reason:          req.Reason,
			DurationSeconds: dur,
			ExpiresAt:       now + int64(dur)*1000,
			Status:          protocol.StatusActive,
			Source:          protocol.SourceCenter,
			CreatedBy:       req.Actor,
			CreatedAt:       now,
		}
		out, _, err := st.CreateDecision(ctx, decision)
		return out, err
	}
	fake.unbanFunc = func(ctx context.Context, decisionID, actor string) (protocol.Decision, error) {
		existing, err := st.GetDecision(ctx, decisionID)
		if err != nil {
			if errors.Is(err, store.ErrDecisionNotFound) {
				return protocol.Decision{}, errTestDecisionNotFound
			}
			return protocol.Decision{}, err
		}
		if existing.Status != protocol.StatusActive {
			return existing, nil
		}
		return st.UpdateDecisionStatus(ctx, decisionID, protocol.StatusRemoved)
	}
	fake.mu.Unlock()

	cookie, csrf, _ := loginForTest(t, h)

	// Loopback (IPv4 and IPv6) and global whitelist entries are rejected with
	// 422 WHITELIST_PROTECTED and no decision is written.
	for _, ip := range []string{"127.0.0.1", "::1", "203.0.113.77"} {
		rec := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
			"ip":               ip,
			"scope":            "global",
			"duration_seconds": 300,
			"reason":           "should be rejected",
		}, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("whitelist ban %s status = %d, want 422; body = %s", ip, rec.Code, rec.Body.String())
		}
		errResp := decodeError(t, rec)
		if errResp.Error.Code != protocol.ErrCodeWhitelistProtected {
			t.Fatalf("whitelist ban %s error code = %q, want %q", ip, errResp.Error.Code, protocol.ErrCodeWhitelistProtected)
		}
		if errResp.Error.Message == "" {
			t.Fatalf("whitelist ban %s error message is empty", ip)
		}
		// The rejection body must not leak a decision object.
		var asMap map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &asMap); err != nil {
			t.Fatalf("decode whitelist error body: %v", err)
		}
		if _, hasErr := asMap["error"]; !hasErr || len(asMap) != 1 {
			t.Fatalf("whitelist rejection body = %s, want only error envelope", rec.Body.String())
		}
	}
	count, err := st.CountDecisions(ctx, store.DecisionFilter{})
	if err != nil {
		t.Fatalf("CountDecisions: %v", err)
	}
	if count != 0 {
		t.Fatalf("decisions after whitelist rejections = %d, want 0", count)
	}
	if fake.banRequestCount() != 3 {
		t.Fatalf("hub Ban calls after whitelist rejections = %d, want 3", fake.banRequestCount())
	}

	// Local scope with a missing server_id is a validation error from the hub.
	localMissing := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip": "198.51.100.20", "scope": "local", "duration_seconds": 300, "reason": "local without server",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if localMissing.Code != http.StatusBadRequest {
		t.Fatalf("local ban without server_id status = %d, want 400; body = %s", localMissing.Code, localMissing.Body.String())
	}

	// A non-protected IP succeeds and persists an active decision.
	okRec := doRequest(t, h, http.MethodPost, "/api/decisions", map[string]any{
		"ip":               "198.51.100.20",
		"scope":            "global",
		"duration_seconds": 300,
		"reason":           "allowed manual ban",
	}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if okRec.Code != http.StatusCreated {
		t.Fatalf("allowed manual ban status = %d, body = %s", okRec.Code, okRec.Body.String())
	}
	allowed := decodeBusinessResponse[protocol.Decision](t, okRec)
	if allowed.IP != "198.51.100.20" || allowed.Status != protocol.StatusActive || allowed.Source != protocol.SourceCenter {
		t.Fatalf("allowed manual ban = %+v", allowed)
	}

	// Unban is not subject to the whitelist: a decision for a whitelisted IP
	// can still be removed.
	loopbackDecision := businessDecision("ban-loopback", protocol.ScopeGlobal, "", "127.0.0.1",
		protocol.ActionBan, protocol.StatusActive, protocol.SourceCenter, "", protocol.NowMS()-1000, protocol.NowMS()+60_000)
	seeded := seedBusinessDecision(t, st, loopbackDecision)
	unbanRec := doRequest(t, h, http.MethodPost, "/api/decisions/"+seeded.ID+"/unban", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if unbanRec.Code != http.StatusOK {
		t.Fatalf("unban whitelisted IP status = %d, want 200; body = %s", unbanRec.Code, unbanRec.Body.String())
	}
	unbanned := decodeBusinessResponse[protocol.Decision](t, unbanRec)
	if unbanned.ID != seeded.ID || unbanned.Status != protocol.StatusRemoved {
		t.Fatalf("unban whitelisted IP response = %+v, want removed", unbanned)
	}
	stored, err := st.GetDecision(ctx, seeded.ID)
	if err != nil {
		t.Fatalf("GetDecision after unban: %v", err)
	}
	if stored.Status != protocol.StatusRemoved {
		t.Fatalf("stored decision status = %q, want %q", stored.Status, protocol.StatusRemoved)
	}
}

func TestRulesAPIConditionValidationMessages(t *testing.T) {
	h, _, _ := newBusinessTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)

	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "missing condition value",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"field": "event", "operator": "eq"}}
			},
			want: `rule condition 0: condition value is required for field "event"`,
		},
		{
			name: "null condition operator",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"field": "event", "operator": nil, "value": "x"}}
			},
			want: `rule condition 0: invalid condition operator ""`,
		},
		{
			name: "missing condition field",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"operator": "eq", "value": "x"}}
			},
			want: "rule condition 0: condition field is required",
		},
		{
			name: "empty condition list",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{}
			},
			want: "rule conditions must not be empty",
		},
		{
			name: "invalid in list",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"field": "user", "operator": "in", "value": "root,,admin"}}
			},
			want: `rule condition 0: condition value for operator "in" must be non-empty comma-separated items`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := businessValidRuleBody("rule-invalid")
			tc.mutate(body)
			rec := doRequest(t, h, http.MethodPost, "/api/rules", body, []*http.Cookie{cookie}, csrfHeaders(csrf))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body = %s", rec.Code, rec.Body.String())
			}
			errResp := decodeError(t, rec)
			if errResp.Error.Code != protocol.ErrCodeValidationError {
				t.Fatalf("error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
			}
			if errResp.Error.Message != tc.want {
				t.Fatalf("error message = %q, want %q", errResp.Error.Message, tc.want)
			}
		})
	}

	t.Run("malformed request keeps decode prefix", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"name":`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		for key, value := range csrfHeaders(csrf) {
			req.Header.Set(key, value)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body = %s", rec.Code, rec.Body.String())
		}
		errResp := decodeError(t, rec)
		if errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
		}
		if !strings.HasPrefix(errResp.Error.Message, "invalid rule request: ") {
			t.Fatalf("error message = %q, want prefix %q", errResp.Error.Message, "invalid rule request: ")
		}
	})
}
