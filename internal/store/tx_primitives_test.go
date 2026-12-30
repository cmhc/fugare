package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

func TestTxEventPrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	base := int64(1_800_000_000_000)
	ev := testEvent("tx-ev-1", "srv-1", base+100, protocol.KindRuleMatch, "203.0.113.10")
	txErr := errors.New("abort")

	var inTx protocol.Event
	err := st.WithTx(ctx, func(tx *Tx) error {
		created, err := tx.InsertEvent(ctx, ev)
		if err != nil {
			return err
		}
		if !created {
			t.Fatal("InsertEvent created = false, want true")
		}
		inTx, err = tx.GetEvent(ctx, ev.ID)
		if err != nil {
			return err
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("WithTx rollback error = %v, want %v", err, txErr)
	}
	if inTx.ID != ev.ID || inTx.ServerID != ev.ServerID || inTx.Kind != ev.Kind {
		t.Fatalf("tx.GetEvent inside transaction = %+v, want event %s", inTx, ev.ID)
	}
	if _, err := st.GetEvent(ctx, ev.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("event survived rollback: err = %v, want sql.ErrNoRows", err)
	}

	// Committed tx.GetEvent matches Store.GetEvent.
	if created, err := st.InsertEvent(ctx, ev); err != nil || !created {
		t.Fatalf("InsertEvent commit = %v, %v; want true, nil", created, err)
	}
	var txGot protocol.Event
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txGot, err = tx.GetEvent(ctx, ev.ID)
		return err
	}); err != nil {
		t.Fatalf("tx.GetEvent committed: %v", err)
	}
	storeGot, err := st.GetEvent(ctx, ev.ID)
	if err != nil {
		t.Fatalf("Store.GetEvent: %v", err)
	}
	if !reflect.DeepEqual(txGot, storeGot) {
		t.Fatalf("tx.GetEvent = %+v, want Store.GetEvent %+v", txGot, storeGot)
	}

	// Missing and invalid IDs share the Store sentinels and validation errors.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetEvent(ctx, "missing")
		return err
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.GetEvent missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetEvent(ctx, " ")
		return err
	}); err == nil {
		t.Fatal("tx.GetEvent empty id: expected error")
	}
	var nilTx *Tx
	if _, err := nilTx.GetEvent(ctx, ev.ID); err == nil {
		t.Fatal("nil tx.GetEvent: expected error")
	}
}

func TestTxSettingsPrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	txErr := errors.New("abort")

	var txSettings Settings
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txSettings, err = tx.GetSettings(ctx)
		return err
	}); err != nil {
		t.Fatalf("tx.GetSettings: %v", err)
	}
	storeSettings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("Store.GetSettings: %v", err)
	}
	if !reflect.DeepEqual(txSettings, storeSettings) {
		t.Fatalf("tx.GetSettings = %+v, want Store.GetSettings %+v", txSettings, storeSettings)
	}

	updated := txSettings
	updated.RetentionDays = 7
	updated.GlobalWhitelist = []string{"203.0.113.5", "10.0.0.0/8"}
	updated.PolicyRevision = 99
	updated.LLMBaseURL = "https://llm.example.com/v1"
	updated.LLMAPIKey = "tx-secret"
	updated.LLMModel = "gpt-test"
	updated.LLMTimeoutSeconds = 45

	err = st.WithTx(ctx, func(tx *Tx) error {
		if err := tx.PutSettings(ctx, updated); err != nil {
			return err
		}
		inside, err := tx.GetSettings(ctx)
		if err != nil {
			return err
		}
		if inside.RetentionDays != updated.RetentionDays || !reflect.DeepEqual(inside.GlobalWhitelist, updated.GlobalWhitelist) {
			t.Fatalf("tx.GetSettings after PutSettings = %+v", inside)
		}
		if inside.LLMBaseURL != updated.LLMBaseURL || inside.LLMModel != updated.LLMModel || inside.LLMTimeoutSeconds != updated.LLMTimeoutSeconds {
			t.Fatalf("tx.GetSettings LLM fields = %+v", inside)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("PutSettings rollback error = %v, want %v", err, txErr)
	}
	afterRollback, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("Store.GetSettings after rollback: %v", err)
	}
	if !reflect.DeepEqual(afterRollback, storeSettings) {
		t.Fatalf("settings changed by rolled back PutSettings: %+v, want %+v", afterRollback, storeSettings)
	}

	// Commit via Tx matches Store.PutSettings semantics: PolicyRevision is ignored.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.PutSettings(ctx, updated)
	}); err != nil {
		t.Fatalf("tx.PutSettings commit: %v", err)
	}
	got, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("Store.GetSettings after tx commit: %v", err)
	}
	want := updated
	want.PolicyRevision = 0
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("settings after tx.PutSettings = %+v, want %+v", got, want)
	}
	updated.LLMAPIKey = ""
	updated.GlobalWhitelist = nil
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.PutSettings(ctx, updated)
	}); err != nil {
		t.Fatalf("tx.PutSettings nil whitelist: %v", err)
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("Store.GetSettings after nil whitelist: %v", err)
	}
	if got.LLMAPIKey != "" || got.GlobalWhitelist == nil || len(got.GlobalWhitelist) != 0 {
		t.Fatalf("settings after nil whitelist = %+v", got)
	}

	// Validation errors match Store.PutSettings and leave stored values intact.
	invalid := got
	invalid.RetentionDays = 0
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.PutSettings(ctx, invalid)
	}); err == nil {
		t.Fatal("tx.PutSettings invalid retention_days: expected error")
	}

	// BumpPolicyRevision participates in the parent transaction.
	var rev int64
	err = st.WithTx(ctx, func(tx *Tx) error {
		var err error
		rev, err = tx.BumpPolicyRevision(ctx)
		return err
	})
	if err != nil || rev != 1 {
		t.Fatalf("tx.BumpPolicyRevision commit = %d, %v; want 1", rev, err)
	}
	err = st.WithTx(ctx, func(tx *Tx) error {
		bumped, err := tx.BumpPolicyRevision(ctx)
		if err != nil {
			return err
		}
		if bumped != 2 {
			t.Fatalf("tx.BumpPolicyRevision inside tx = %d, want 2", bumped)
		}
		inside, err := tx.GetSettings(ctx)
		if err != nil {
			return err
		}
		if inside.PolicyRevision != 2 {
			t.Fatalf("tx.GetSettings policy_revision = %d, want 2", inside.PolicyRevision)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("BumpPolicyRevision rollback error = %v, want %v", err, txErr)
	}
	got, err = st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("Store.GetSettings after bump rollback: %v", err)
	}
	if got.PolicyRevision != 1 {
		t.Fatalf("policy_revision after rolled back bump = %d, want 1", got.PolicyRevision)
	}
	storeRev, err := st.BumpPolicyRevision(ctx)
	if err != nil || storeRev != 2 {
		t.Fatalf("Store.BumpPolicyRevision after rollback = %d, %v; want 2", storeRev, err)
	}

	var nilTx *Tx
	if _, err := nilTx.GetSettings(ctx); err == nil {
		t.Fatal("nil tx.GetSettings: expected error")
	}
	if err := nilTx.PutSettings(ctx, got); err == nil {
		t.Fatal("nil tx.PutSettings: expected error")
	}
	if _, err := nilTx.BumpPolicyRevision(ctx); err == nil {
		t.Fatal("nil tx.BumpPolicyRevision: expected error")
	}
}

func TestTxDecisionPrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := int64(1_800_000_000_000)
	base := now - 100_000
	txErr := errors.New("abort")

	active := rdDecision("tx-dec-active", protocol.ScopeGlobal, "", "203.0.113.20", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base+1000, now+60_000, 60)
	local := rdDecision("tx-dec-local", protocol.ScopeLocal, "srv-1", "203.0.113.21", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base+2000, now+90_000, 90)

	var inside []protocol.Decision
	err := st.WithTx(ctx, func(tx *Tx) error {
		for _, d := range []protocol.Decision{active, local} {
			if _, created, err := tx.CreateDecision(ctx, d); err != nil || !created {
				return err
			}
		}
		var err error
		inside, err = tx.ListAllActiveDecisions(ctx, now)
		if err != nil {
			return err
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("ListAllActiveDecisions rollback error = %v, want %v", err, txErr)
	}
	if !reflect.DeepEqual(rdIDs(inside), []string{"tx-dec-active", "tx-dec-local"}) {
		t.Fatalf("tx.ListAllActiveDecisions inside tx = %v, want [tx-dec-active tx-dec-local]", rdIDs(inside))
	}

	// Rows created in the aborted transaction disappear.
	afterRollback, err := st.ListAllActiveDecisions(ctx, now)
	if err != nil {
		t.Fatalf("Store.ListAllActiveDecisions after rollback: %v", err)
	}
	if len(afterRollback) != 0 || afterRollback == nil {
		t.Fatalf("active decisions after rollback = %#v, want empty non-nil", afterRollback)
	}

	// Commit fixture set and compare Tx vs Store results.
	removed := rdDecision("tx-dec-removed", protocol.ScopeGlobal, "", "203.0.113.23", protocol.ActionBan,
		protocol.StatusRemoved, protocol.SourceCenter, base+4000, now+60_000, 60)
	expired := rdDecision("tx-dec-expired", protocol.ScopeLocal, "srv-1", "203.0.113.24", protocol.ActionBan,
		protocol.StatusExpired, protocol.SourceCenter, base+5000, now+60_000, 60)
	past := rdDecision("tx-dec-past", protocol.ScopeGlobal, "", "203.0.113.25", protocol.ActionBan,
		protocol.StatusActive, protocol.SourceCenter, base+6000, now, 60)
	if _, created, err := st.CreateDecision(ctx, active); err != nil || !created {
		t.Fatalf("seed active: created=%v err=%v", created, err)
	}
	if _, created, err := st.CreateDecision(ctx, local); err != nil || !created {
		t.Fatalf("seed local: created=%v err=%v", created, err)
	}
	for _, d := range []protocol.Decision{removed, expired, past} {
		if _, created, err := st.CreateDecision(ctx, d); err != nil || !created {
			t.Fatalf("seed %s: created=%v err=%v", d.ID, created, err)
		}
	}
	var txActive []protocol.Decision
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txActive, err = tx.ListAllActiveDecisions(ctx, now)
		return err
	}); err != nil {
		t.Fatalf("tx.ListAllActiveDecisions committed: %v", err)
	}
	storeActive, err := st.ListAllActiveDecisions(ctx, now)
	if err != nil {
		t.Fatalf("Store.ListAllActiveDecisions: %v", err)
	}
	if !reflect.DeepEqual(rdIDs(txActive), []string{"tx-dec-active", "tx-dec-local"}) {
		t.Fatalf("tx.ListAllActiveDecisions = %v, want only active unexpired", rdIDs(txActive))
	}
	if !reflect.DeepEqual(txActive, storeActive) {
		t.Fatalf("tx.ListAllActiveDecisions = %+v, want Store.ListAllActiveDecisions %+v", txActive, storeActive)
	}

	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.ListAllActiveDecisions(ctx, 0)
		return err
	}); err == nil {
		t.Fatal("tx.ListAllActiveDecisions zero now: expected error")
	}
	var nilTx *Tx
	if _, err := nilTx.ListAllActiveDecisions(ctx, now); err == nil {
		t.Fatal("nil tx.ListAllActiveDecisions: expected error")
	}
}

func TestTxRulePrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	txErr := errors.New("abort")

	// CreateRule inside an aborted transaction leaves no rule, version, or revision bump.
	rule := rdValidRule("tx-rule")
	rule.Version = 7
	var created protocol.Rule
	err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		created, err = tx.CreateRule(ctx, rule, "admin")
		if err != nil {
			return err
		}
		if created.Version != 1 {
			t.Fatalf("tx.CreateRule version = %d, want 1", created.Version)
		}
		got, err := tx.GetRule(ctx, rule.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(got, created) {
			t.Fatalf("tx.GetRule after tx.CreateRule = %+v, want %+v", got, created)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("CreateRule rollback error = %v, want %v", err, txErr)
	}
	if _, err := st.GetRule(ctx, rule.ID); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("rule survived rollback: err = %v, want ErrRuleNotFound", err)
	}
	var versionCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rule_versions WHERE rule_id = ?`, rule.ID).Scan(&versionCount); err != nil {
		t.Fatalf("count rule_versions after rollback: %v", err)
	}
	if versionCount != 0 {
		t.Fatalf("rule_versions after rollback = %d, want 0", versionCount)
	}
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("Store.GetSettings: %v", err)
	}
	if settings.PolicyRevision != 0 {
		t.Fatalf("policy_revision after rolled back create = %d, want 0", settings.PolicyRevision)
	}

	// Commit via Tx and verify semantic parity with Store methods.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		created, err = tx.CreateRule(ctx, rule, "admin")
		return err
	}); err != nil {
		t.Fatalf("tx.CreateRule commit: %v", err)
	}
	if created.Version != 1 || created.ID != rule.ID || created.Name != rule.Name {
		t.Fatalf("tx.CreateRule = %+v, want version 1 rule %s", created, rule.ID)
	}
	storeRule, err := st.GetRule(ctx, rule.ID)
	if err != nil {
		t.Fatalf("Store.GetRule: %v", err)
	}
	if !reflect.DeepEqual(storeRule, created) {
		t.Fatalf("Store.GetRule = %+v, want tx.CreateRule result %+v", storeRule, created)
	}
	var txRule protocol.Rule
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txRule, err = tx.GetRule(ctx, rule.ID)
		return err
	}); err != nil {
		t.Fatalf("tx.GetRule committed: %v", err)
	}
	if !reflect.DeepEqual(txRule, storeRule) {
		t.Fatalf("tx.GetRule = %+v, want Store.GetRule %+v", txRule, storeRule)
	}
	versions, err := st.ListRuleVersions(ctx, rule.ID)
	if err != nil || len(versions) != 1 || versions[0].Version != 1 || versions[0].CreatedBy != "admin" {
		t.Fatalf("ListRuleVersions after tx.CreateRule = %+v, %v", versions, err)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 1 {
		t.Fatalf("policy_revision after tx.CreateRule = %d, %v; want 1", settings.PolicyRevision, err)
	}

	// Duplicate create matches ErrRuleExists.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.CreateRule(ctx, rule, "admin")
		return err
	}); !errors.Is(err, ErrRuleExists) {
		t.Fatalf("tx.CreateRule duplicate error = %v, want ErrRuleExists", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.CreateRule(ctx, rdValidRule("tx-rule-missing-creator"), " ")
		return err
	}); err == nil {
		t.Fatal("tx.CreateRule missing created_by: expected error")
	}

	// UpdateRule inside aborted transaction does not change rule, versions, or revision.
	updatedInput := created
	updatedInput.Version = 99
	updatedInput.Name = "updated in tx"
	updatedInput.Threshold = 9
	err = st.WithTx(ctx, func(tx *Tx) error {
		out, err := tx.UpdateRule(ctx, updatedInput, "ops")
		if err != nil {
			return err
		}
		if out.Version != 2 || out.Name != updatedInput.Name {
			t.Fatalf("tx.UpdateRule = %+v, want version 2", out)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("UpdateRule rollback error = %v, want %v", err, txErr)
	}
	afterRollbackRule, err := st.GetRule(ctx, rule.ID)
	if err != nil || !reflect.DeepEqual(afterRollbackRule, created) {
		t.Fatalf("rule after rolled back update = %+v, %v; want %+v", afterRollbackRule, err, created)
	}
	versions, err = st.ListRuleVersions(ctx, rule.ID)
	if err != nil || len(versions) != 1 {
		t.Fatalf("rule_versions after rolled back update = %+v, %v; want 1", versions, err)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 1 {
		t.Fatalf("policy_revision after rolled back update = %d, %v; want 1", settings.PolicyRevision, err)
	}

	// Commit UpdateRule via Tx.
	var updated protocol.Rule
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		updated, err = tx.UpdateRule(ctx, updatedInput, "ops")
		return err
	}); err != nil {
		t.Fatalf("tx.UpdateRule commit: %v", err)
	}
	wantUpdated := updatedInput
	wantUpdated.Version = 2
	if !reflect.DeepEqual(updated, wantUpdated) {
		t.Fatalf("tx.UpdateRule = %+v, want %+v", updated, wantUpdated)
	}
	versions, err = st.ListRuleVersions(ctx, rule.ID)
	if err != nil || len(versions) != 2 || versions[0].Version != 2 || versions[0].CreatedBy != "ops" {
		t.Fatalf("rule_versions after tx.UpdateRule = %+v, %v", versions, err)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 2 {
		t.Fatalf("policy_revision after tx.UpdateRule = %d, %v; want 2", settings.PolicyRevision, err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.UpdateRule(ctx, rdValidRule("missing"), "ops")
		return err
	}); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("tx.UpdateRule missing error = %v, want ErrRuleNotFound", err)
	}

	// SetRuleEnabled inside an aborted transaction does not change state.
	err = st.WithTx(ctx, func(tx *Tx) error {
		out, err := tx.SetRuleEnabled(ctx, rule.ID, false, "ops")
		if err != nil {
			return err
		}
		if out.Enabled || out.Version != 3 {
			t.Fatalf("tx.SetRuleEnabled = %+v, want disabled version 3", out)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("SetRuleEnabled rollback error = %v, want %v", err, txErr)
	}
	afterRollbackRule, err = st.GetRule(ctx, rule.ID)
	if err != nil || !reflect.DeepEqual(afterRollbackRule, updated) {
		t.Fatalf("rule after rolled back SetRuleEnabled = %+v, %v; want %+v", afterRollbackRule, err, updated)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 2 {
		t.Fatalf("policy_revision after rolled back toggle = %d, %v; want 2", settings.PolicyRevision, err)
	}

	// No-op enable call inside a transaction returns the rule unchanged and commits cleanly.
	var same protocol.Rule
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		same, err = tx.SetRuleEnabled(ctx, rule.ID, updated.Enabled, "ops")
		return err
	}); err != nil {
		t.Fatalf("tx.SetRuleEnabled no-op: %v", err)
	}
	if !reflect.DeepEqual(same, updated) {
		t.Fatalf("tx.SetRuleEnabled no-op = %+v, want %+v", same, updated)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 2 {
		t.Fatalf("policy_revision after tx no-op toggle = %d, %v; want 2", settings.PolicyRevision, err)
	}

	// Commit a real toggle via Tx and verify version history and revision bump.
	var toggled protocol.Rule
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		toggled, err = tx.SetRuleEnabled(ctx, rule.ID, false, "ops")
		return err
	}); err != nil {
		t.Fatalf("tx.SetRuleEnabled commit: %v", err)
	}
	if toggled.Enabled || toggled.Version != 3 {
		t.Fatalf("tx.SetRuleEnabled = %+v, want disabled version 3", toggled)
	}
	versions, err = st.ListRuleVersions(ctx, rule.ID)
	if err != nil || len(versions) != 3 || versions[0].Version != 3 {
		t.Fatalf("rule_versions after tx.SetRuleEnabled = %+v, %v", versions, err)
	}
	settings, err = st.GetSettings(ctx)
	if err != nil || settings.PolicyRevision != 3 {
		t.Fatalf("policy_revision after tx.SetRuleEnabled = %d, %v; want 3", settings.PolicyRevision, err)
	}

	// Error sentinels and nil transaction validation.
	if _, err := st.GetRule(ctx, rule.ID); err != nil {
		t.Fatalf("Store.GetRule final: %v", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetRule(ctx, "missing")
		return err
	}); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("tx.GetRule missing error = %v, want ErrRuleNotFound", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetRule(ctx, " ")
		return err
	}); err == nil {
		t.Fatal("tx.GetRule empty id: expected error")
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.SetRuleEnabled(ctx, "missing", true, "ops")
		return err
	}); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("tx.SetRuleEnabled missing error = %v, want ErrRuleNotFound", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.SetRuleEnabled(ctx, " ", true, "ops")
		return err
	}); err == nil {
		t.Fatal("tx.SetRuleEnabled empty id: expected error")
	}

	var nilTx *Tx
	if _, err := nilTx.GetRule(ctx, rule.ID); err == nil {
		t.Fatal("nil tx.GetRule: expected error")
	}
	if _, err := nilTx.CreateRule(ctx, rule, "admin"); err == nil {
		t.Fatal("nil tx.CreateRule: expected error")
	}
	if _, err := nilTx.UpdateRule(ctx, rule, "admin"); err == nil {
		t.Fatal("nil tx.UpdateRule: expected error")
	}
	if _, err := nilTx.SetRuleEnabled(ctx, rule.ID, true, "admin"); err == nil {
		t.Fatal("nil tx.SetRuleEnabled: expected error")
	}
}

func TestTxServerPrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	res := enrollTestServer(t, st, "tx-host", "1.0.0")
	srv := res.Server
	txErr := errors.New("abort")

	var txServer Server
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txServer, err = tx.GetServer(ctx, srv.ID)
		return err
	}); err != nil {
		t.Fatalf("tx.GetServer: %v", err)
	}
	storeServer, err := st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("Store.GetServer: %v", err)
	}
	if !reflect.DeepEqual(txServer, storeServer) {
		t.Fatalf("tx.GetServer = %+v, want Store.GetServer %+v", txServer, storeServer)
	}

	sources := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}

	// SaveServerLogSources inside an aborted transaction rolls back revision and desired config.
	err = st.WithTx(ctx, func(tx *Tx) error {
		saved, err := tx.SaveServerLogSources(ctx, srv.ID, sources)
		if err != nil {
			return err
		}
		if saved.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(saved.LogSourcesDesired, sources) {
			t.Fatalf("tx.SaveServerLogSources = rev %d desired %#v, want rev 1 %#v",
				saved.LogSourcesDesiredRevision, saved.LogSourcesDesired, sources)
		}
		reloaded, err := tx.GetServer(ctx, srv.ID)
		if err != nil {
			return err
		}
		if reloaded.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(reloaded.LogSourcesDesired, sources) {
			t.Fatalf("tx.GetServer after save = rev %d desired %#v", reloaded.LogSourcesDesiredRevision, reloaded.LogSourcesDesired)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("SaveServerLogSources rollback error = %v, want %v", err, txErr)
	}
	afterRollback, err := st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("Store.GetServer after rollback: %v", err)
	}
	if afterRollback.LogSourcesDesiredRevision != 0 || afterRollback.LogSourcesDesired == nil || len(afterRollback.LogSourcesDesired) != 0 {
		t.Fatalf("server after rolled back log sources save = %+v, want rev 0 empty", afterRollback)
	}

	// Commit via Tx and compare with Store.SaveServerLogSources.
	var saved Server
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		saved, err = tx.SaveServerLogSources(ctx, srv.ID, sources)
		return err
	}); err != nil {
		t.Fatalf("tx.SaveServerLogSources commit: %v", err)
	}
	if saved.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(saved.LogSourcesDesired, sources) {
		t.Fatalf("tx.SaveServerLogSources = %+v, want rev 1 desired %#v", saved, sources)
	}
	storeSaved, err := st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("Store.GetServer after tx save: %v", err)
	}
	if !reflect.DeepEqual(storeSaved, saved) {
		t.Fatalf("Store.GetServer after tx save = %+v, want %+v", storeSaved, saved)
	}
	next, err := st.SaveServerLogSources(ctx, srv.ID, nil)
	if err != nil {
		t.Fatalf("Store.SaveServerLogSources next: %v", err)
	}
	if next.LogSourcesDesiredRevision != 2 || next.LogSourcesDesired == nil || len(next.LogSourcesDesired) != 0 {
		t.Fatalf("Store.SaveServerLogSources next = %+v, want rev 2 empty", next)
	}
	txNext, err := func() (Server, error) {
		var out Server
		err := st.WithTx(ctx, func(tx *Tx) error {
			var err error
			out, err = tx.SaveServerLogSources(ctx, srv.ID, []protocol.LogSource{})
			return err
		})
		return out, err
	}()
	if err != nil {
		t.Fatalf("tx.SaveServerLogSources clear: %v", err)
	}
	if txNext.LogSourcesDesiredRevision != 3 || txNext.LogSourcesDesired == nil || len(txNext.LogSourcesDesired) != 0 {
		t.Fatalf("tx.SaveServerLogSources clear = %+v, want rev 3 empty", txNext)
	}

	// Validation, missing server, and nil tx errors.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.SaveServerLogSources(ctx, srv.ID, []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/tmp/app.log"}})
		return err
	}); err == nil {
		t.Fatal("tx.SaveServerLogSources invalid path: expected error")
	}
	finalSrv, err := st.GetServer(ctx, srv.ID)
	if err != nil || finalSrv.LogSourcesDesiredRevision != 3 {
		t.Fatalf("server after invalid save = %+v, %v; want rev 3", finalSrv, err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.SaveServerLogSources(ctx, "missing", sources)
		return err
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.SaveServerLogSources missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.SaveServerLogSources(ctx, "", sources)
		return err
	}); err == nil {
		t.Fatal("tx.SaveServerLogSources empty id: expected error")
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetServer(ctx, "missing")
		return err
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.GetServer missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetServer(ctx, " ")
		return err
	}); err == nil {
		t.Fatal("tx.GetServer empty id: expected error")
	}

	var nilTx *Tx
	if _, err := nilTx.GetServer(ctx, srv.ID); err == nil {
		t.Fatal("nil tx.GetServer: expected error")
	}
	if _, err := nilTx.SaveServerLogSources(ctx, srv.ID, sources); err == nil {
		t.Fatal("nil tx.SaveServerLogSources: expected error")
	}
}

func TestTxAuthPrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	hash, err := HashPassword("initial-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	seedUser, err := st.CreateUser(ctx, "admin", hash)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	userID := seedUser.ID
	txErr := errors.New("abort")

	// GetUserByID matches Store.GetUserByID.
	var txUser User
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txUser, err = tx.GetUserByID(ctx, userID)
		return err
	}); err != nil {
		t.Fatalf("tx.GetUserByID: %v", err)
	}
	storeUser, err := st.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("Store.GetUserByID: %v", err)
	}
	if !reflect.DeepEqual(txUser, storeUser) {
		t.Fatalf("tx.GetUserByID = %+v, want Store.GetUserByID %+v", txUser, storeUser)
	}

	sessionToken, _, err := st.CreateSession(ctx, userID)
	if err != nil {
		t.Fatalf("CreateSession before rollback: %v", err)
	}

	// UpdateUserPassword inside an aborted transaction restores hash and sessions.
	err = st.WithTx(ctx, func(tx *Tx) error {
		if err := tx.UpdateUserPassword(ctx, userID, "tx-password"); err != nil {
			return err
		}
		inside, err := tx.GetUserByID(ctx, userID)
		if err != nil {
			return err
		}
		if ok, err := VerifyPassword(inside.PasswordHash, "tx-password"); err != nil || !ok {
			t.Fatalf("tx.GetUserByID after password update = %v, %v; want new password to verify", ok, err)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("UpdateUserPassword rollback error = %v, want %v", err, txErr)
	}
	afterRollback, err := st.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("Store.GetUserByID after rollback: %v", err)
	}
	if afterRollback.PasswordHash != seedUser.PasswordHash {
		t.Fatalf("password hash changed by rolled back update")
	}
	if ok, err := VerifyPassword(afterRollback.PasswordHash, "initial-password"); err != nil || !ok {
		t.Fatalf("original password after rollback = %v, %v; want true, nil", ok, err)
	}
	if _, err := st.GetSession(ctx, sessionToken); err != nil {
		t.Fatalf("session after rolled back password update = %v, want valid", err)
	}

	// Error sentinels and validation.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.UpdateUserPassword(ctx, "missing-user", "pw")
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.UpdateUserPassword missing user error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.UpdateUserPassword(ctx, userID, "")
	}); err == nil {
		t.Fatal("tx.UpdateUserPassword empty password: expected error")
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.UpdateUserPassword(ctx, " ", "pw")
	}); err == nil {
		t.Fatal("tx.UpdateUserPassword empty user id: expected error")
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetUserByID(ctx, "missing")
		return err
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.GetUserByID missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetUserByID(ctx, " ")
		return err
	}); err == nil {
		t.Fatal("tx.GetUserByID empty id: expected error")
	}

	// Commit via Tx updates the argon2id hash and deletes every session of the user.
	secondToken, _, err := st.CreateSession(ctx, userID)
	if err != nil {
		t.Fatalf("CreateSession before commit: %v", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.UpdateUserPassword(ctx, userID, "tx-new-password")
	}); err != nil {
		t.Fatalf("tx.UpdateUserPassword commit: %v", err)
	}
	updatedUser, err := st.GetUserByID(ctx, userID)
	if err != nil {
		t.Fatalf("Store.GetUserByID after commit: %v", err)
	}
	if !strings.HasPrefix(updatedUser.PasswordHash, "$argon2id$") {
		t.Fatalf("password hash = %q, want argon2id", updatedUser.PasswordHash)
	}
	if ok, err := VerifyPassword(updatedUser.PasswordHash, "tx-new-password"); err != nil || !ok {
		t.Fatalf("new password verifies = %v, %v; want true, nil", ok, err)
	}
	if ok, err := VerifyPassword(updatedUser.PasswordHash, "initial-password"); err != nil || ok {
		t.Fatalf("old password verifies = %v, %v; want false, nil", ok, err)
	}
	for _, token := range []string{sessionToken, secondToken} {
		if _, err := st.GetSession(ctx, token); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("session after tx password update error = %v, want ErrSessionInvalid", err)
		}
	}

	var nilTx *Tx
	if _, err := nilTx.GetUserByID(ctx, userID); err == nil {
		t.Fatal("nil tx.GetUserByID: expected error")
	}
	if err := nilTx.UpdateUserPassword(ctx, userID, "pw"); err == nil {
		t.Fatal("nil tx.UpdateUserPassword: expected error")
	}
}

func TestTxEnrollmentPrimitives(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	txErr := errors.New("abort")

	// CreateEnrollmentToken inside an aborted transaction leaves no stored token.
	var issued IssuedEnrollmentToken
	err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		issued, err = tx.CreateEnrollmentToken(ctx, "admin", 0)
		if err != nil {
			return err
		}
		if issued.ID == "" || issued.Token == "" || issued.Status != EnrollmentStatusActive {
			t.Fatalf("tx.CreateEnrollmentToken = %+v", issued)
		}
		if issued.ExpiresAt-issued.CreatedAt != DefaultEnrollmentTokenTTL.Milliseconds() {
			t.Fatalf("default ttl = %d ms, want %d", issued.ExpiresAt-issued.CreatedAt, DefaultEnrollmentTokenTTL.Milliseconds())
		}
		got, err := tx.GetEnrollmentToken(ctx, issued.ID)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(got, issued.EnrollmentToken) {
			t.Fatalf("tx.GetEnrollmentToken after create = %+v, want %+v", got, issued.EnrollmentToken)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("CreateEnrollmentToken rollback error = %v, want %v", err, txErr)
	}
	if _, err := st.GetEnrollmentToken(ctx, issued.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("enrollment token survived rollback: err = %v, want sql.ErrNoRows", err)
	}
	if tokens, err := st.ListEnrollmentTokens(ctx); err != nil || len(tokens) != 0 {
		t.Fatalf("enrollment tokens after rollback = %+v, %v; want none", tokens, err)
	}

	// Commit via Tx with default TTL; only the token hash is stored.
	var committed IssuedEnrollmentToken
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		committed, err = tx.CreateEnrollmentToken(ctx, "admin", 0)
		return err
	}); err != nil {
		t.Fatalf("tx.CreateEnrollmentToken commit: %v", err)
	}
	if committed.ID == "" || committed.Token == "" {
		t.Fatalf("tx.CreateEnrollmentToken = %+v, want id and token", committed)
	}
	var storedHash string
	if err := st.db.QueryRowContext(ctx, `SELECT token_hash FROM enrollment_tokens WHERE id = ?`, committed.ID).Scan(&storedHash); err != nil {
		t.Fatalf("query token_hash: %v", err)
	}
	if storedHash != HashToken(committed.Token) || strings.Contains(storedHash, committed.Token) {
		t.Fatal("database must store only the enrollment token hash")
	}
	var txTok EnrollmentToken
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		txTok, err = tx.GetEnrollmentToken(ctx, committed.ID)
		return err
	}); err != nil {
		t.Fatalf("tx.GetEnrollmentToken committed: %v", err)
	}
	storeTok, err := st.GetEnrollmentToken(ctx, committed.ID)
	if err != nil {
		t.Fatalf("Store.GetEnrollmentToken: %v", err)
	}
	if !reflect.DeepEqual(txTok, storeTok) {
		t.Fatalf("tx.GetEnrollmentToken = %+v, want Store.GetEnrollmentToken %+v", txTok, storeTok)
	}

	// Custom and never-expiring TTLs inside a committed transaction.
	var custom IssuedEnrollmentToken
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		custom, err = tx.CreateEnrollmentToken(ctx, "admin", 90*time.Minute)
		return err
	}); err != nil {
		t.Fatalf("tx.CreateEnrollmentToken custom ttl: %v", err)
	}
	if custom.ExpiresAt-custom.CreatedAt != (90 * time.Minute).Milliseconds() {
		t.Fatalf("custom ttl = %d ms, want %d", custom.ExpiresAt-custom.CreatedAt, (90 * time.Minute).Milliseconds())
	}
	var never IssuedEnrollmentToken
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		never, err = tx.CreateEnrollmentToken(ctx, "admin", NeverExpiresTokenTTL)
		return err
	}); err != nil {
		t.Fatalf("tx.CreateEnrollmentToken never expires: %v", err)
	}
	if never.ExpiresAt != 0 || never.Status != EnrollmentStatusActive {
		t.Fatalf("never-expiring token = %+v, want expires_at 0 active", never.EnrollmentToken)
	}

	// RevokeEnrollmentToken inside an aborted transaction restores active status.
	err = st.WithTx(ctx, func(tx *Tx) error {
		if err := tx.RevokeEnrollmentToken(ctx, committed.ID); err != nil {
			return err
		}
		revoked, err := tx.GetEnrollmentToken(ctx, committed.ID)
		if err != nil {
			return err
		}
		if revoked.Status != EnrollmentStatusRevoked || revoked.RevokedAt <= 0 {
			t.Fatalf("tx.GetEnrollmentToken after revoke = %+v, want revoked", revoked)
		}
		return txErr
	})
	if !errors.Is(err, txErr) {
		t.Fatalf("RevokeEnrollmentToken rollback error = %v, want %v", err, txErr)
	}
	afterRollback, err := st.GetEnrollmentToken(ctx, committed.ID)
	if err != nil {
		t.Fatalf("Store.GetEnrollmentToken after rollback: %v", err)
	}
	if afterRollback.Status != EnrollmentStatusActive || afterRollback.RevokedAt != 0 {
		t.Fatalf("token after rolled back revoke = %+v, want active unrevoked", afterRollback)
	}

	// Commit revoke via Tx; repeating it is an idempotent no-op.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.RevokeEnrollmentToken(ctx, committed.ID)
	}); err != nil {
		t.Fatalf("tx.RevokeEnrollmentToken commit: %v", err)
	}
	revokedTok, err := st.GetEnrollmentToken(ctx, committed.ID)
	if err != nil || revokedTok.Status != EnrollmentStatusRevoked || revokedTok.RevokedAt <= 0 {
		t.Fatalf("token after tx revoke = %+v, %v; want revoked", revokedTok, err)
	}
	firstRevokedAt := revokedTok.RevokedAt
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.RevokeEnrollmentToken(ctx, committed.ID)
	}); err != nil {
		t.Fatalf("tx.RevokeEnrollmentToken repeat: %v", err)
	}
	revokedAgain, err := st.GetEnrollmentToken(ctx, committed.ID)
	if err != nil || revokedAgain.RevokedAt != firstRevokedAt {
		t.Fatalf("repeated revoke changed revoked_at: %+v, %v; want %d", revokedAgain, err, firstRevokedAt)
	}

	// Validation, missing sentinel, and nil tx errors.
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.CreateEnrollmentToken(ctx, " ", 0)
		return err
	}); err == nil {
		t.Fatal("tx.CreateEnrollmentToken empty creator: expected error")
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetEnrollmentToken(ctx, "missing")
		return err
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.GetEnrollmentToken missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		_, err := tx.GetEnrollmentToken(ctx, " ")
		return err
	}); err == nil {
		t.Fatal("tx.GetEnrollmentToken empty id: expected error")
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.RevokeEnrollmentToken(ctx, "missing")
	}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tx.RevokeEnrollmentToken missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.WithTx(ctx, func(tx *Tx) error {
		return tx.RevokeEnrollmentToken(ctx, " ")
	}); err == nil {
		t.Fatal("tx.RevokeEnrollmentToken empty id: expected error")
	}

	var nilTx *Tx
	if _, err := nilTx.CreateEnrollmentToken(ctx, "admin", 0); err == nil {
		t.Fatal("nil tx.CreateEnrollmentToken: expected error")
	}
	if _, err := nilTx.GetEnrollmentToken(ctx, committed.ID); err == nil {
		t.Fatal("nil tx.GetEnrollmentToken: expected error")
	}
	if err := nilTx.RevokeEnrollmentToken(ctx, committed.ID); err == nil {
		t.Fatal("nil tx.RevokeEnrollmentToken: expected error")
	}
}
