package application

import (
	"context"
	"testing"

	"github.com/fugare/fugare/internal/store"
)

func TestDefaultRuleSeedTemplatesValidAndUnique(t *testing.T) {
	rules := DefaultRules()
	if len(rules) < 5 {
		t.Fatalf("DefaultRules len = %d, want at least 5 common rules", len(rules))
	}
	seen := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if err := rule.Validate(); err != nil {
			t.Fatalf("default rule %q invalid: %v", rule.ID, err)
		}
		if !rule.Enabled {
			t.Errorf("default rule %q is disabled, want enabled", rule.ID)
		}
		if seen[rule.ID] {
			t.Errorf("duplicate default rule id %q", rule.ID)
		}
		seen[rule.ID] = true
	}
	// Callers receive a copy and cannot mutate the package defaults.
	rules[0].Conditions[0].Value = "mutated"
	if DefaultRules()[0].Conditions[0].Value == "mutated" {
		t.Fatal("DefaultRules returned shared condition storage")
	}
}

func TestDefaultRuleSeed(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewDefaultRuleService(st, &recordingLogger{})

	created, err := svc.Seed(ctx, DefaultRulesActor)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if len(created) != len(DefaultRules()) {
		t.Fatalf("created = %d rules, want %d", len(created), len(DefaultRules()))
	}
	all, err := st.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if len(all) != len(DefaultRules()) {
		t.Fatalf("ListRules len = %d, want %d", len(all), len(DefaultRules()))
	}
	for _, rule := range all {
		if !rule.Enabled {
			t.Errorf("seeded rule %q Enabled = false, want true", rule.ID)
		}
	}
	versions, err := st.ListRuleVersions(ctx, all[0].ID)
	if err != nil {
		t.Fatalf("ListRuleVersions: %v", err)
	}
	if len(versions) != 1 || versions[0].CreatedBy != DefaultRulesActor {
		t.Fatalf("versions = %+v, want one version created by %s", versions, DefaultRulesActor)
	}

	// Disabled and deleted rules stay that way and a second startup creates
	// nothing.
	disabledID := all[0].ID
	deletedID := all[1].ID
	if _, err := st.SetRuleEnabled(ctx, disabledID, false, "admin"); err != nil {
		t.Fatalf("SetRuleEnabled: %v", err)
	}
	if err := st.WithTx(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, deletedID)
		return err
	}); err != nil {
		t.Fatalf("delete rule: %v", err)
	}
	created, err = svc.Seed(ctx, DefaultRulesActor)
	if err != nil {
		t.Fatalf("second Seed: %v", err)
	}
	if len(created) != 0 {
		t.Fatalf("second Seed created %d rules, want 0", len(created))
	}
	all, err = st.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules after second seed: %v", err)
	}
	if len(all) != len(DefaultRules())-1 {
		t.Fatalf("ListRules after second seed len = %d, want %d", len(all), len(DefaultRules())-1)
	}
	first, err := st.GetRule(ctx, disabledID)
	if err != nil {
		t.Fatalf("GetRule: %v", err)
	}
	if first.Enabled {
		t.Fatalf("disabled rule %q was re-enabled by seeding", first.ID)
	}
	if _, err := st.GetRule(ctx, deletedID); err == nil {
		t.Fatalf("deleted rule %q was restored by seeding", deletedID)
	}
}

func TestDefaultRuleSeedRequiresCreator(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	svc := NewDefaultRuleService(st, nil)
	if _, err := svc.Seed(context.Background(), " "); err == nil {
		t.Fatal("Seed with blank creator succeeded")
	}
}
