package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/fugare/fugare/internal/audit"
)

type auditActionsContract struct {
	AuditActions struct {
		Labels map[string]string `json:"labels"`
	} `json:"auditActions"`
}

func loadAuditActionsContract(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("../../contracts/go-js-contract.json")
	if err != nil {
		t.Fatalf("read shared contract: %v", err)
	}
	var contract auditActionsContract
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatalf("decode shared contract: %v", err)
	}
	if len(contract.AuditActions.Labels) == 0 {
		t.Fatal("shared contract has no audit action labels")
	}
	return contract.AuditActions.Labels
}

func TestAuditActionsContract(t *testing.T) {
	labels := loadAuditActionsContract(t)

	goActions := map[string]string{
		"api.AuditActionPasswordChange":         audit.AuditActionPasswordChange,
		"api.AuditActionLogin":                  audit.AuditActionLogin,
		"api.AuditActionLogout":                 audit.AuditActionLogout,
		"api.AuditActionEnrollmentTokenCreate":  audit.AuditActionEnrollmentTokenCreate,
		"api.AuditActionEnrollmentTokenRevoke":  audit.AuditActionEnrollmentTokenRevoke,
		"api.AuditActionSettingsUpdate":         audit.AuditActionSettingsUpdate,
		"api.AuditActionRuleCreate":             audit.AuditActionRuleCreate,
		"api.AuditActionRuleUpdate":             audit.AuditActionRuleUpdate,
		"api.AuditActionRuleEnable":             audit.AuditActionRuleEnable,
		"api.AuditActionRuleDisable":            audit.AuditActionRuleDisable,
		"api.AuditActionAgentUpdate":            audit.AuditActionAgentUpdate,
		"api.AuditActionLogSourcesUpdate":       audit.AuditActionLogSourcesUpdate,
		"api.AuditActionUpdateApply":            audit.AuditActionUpdateApply,
		"decision.AuditActionRuleMatchBan":      audit.AuditActionRuleMatchBan,
		"decision.AuditActionRuleMatchRejected": audit.AuditActionRuleMatchRejected,
		"decision.AuditActionRuleMatchExpired":  audit.AuditActionRuleMatchExpired,
		"decision.AuditActionBanCreate":         audit.AuditActionBanCreate,
		"decision.AuditActionUnban":             audit.AuditActionUnban,
		"decision.AuditActionDecisionReport":    audit.AuditActionDecisionReport,
		"decision.AuditActionDecisionRemoved":   audit.AuditActionDecisionRemoved,
		"decision.AuditActionDecisionExpired":   audit.AuditActionDecisionExpired,
		"decision.AuditActionDecisionRejected":  audit.AuditActionDecisionRejected,
		"ai.AuditActionDraftApprove":            audit.AuditActionDraftApprove,
		"ai.AuditActionDraftReject":             audit.AuditActionDraftReject,
		"cmd/app.AuditActionPasswordReset":      audit.AuditActionPasswordReset,
	}

	goSet := make(map[string]string, len(goActions))
	for name, action := range goActions {
		if _, dup := goSet[action]; dup {
			t.Errorf("duplicate Go audit action %q (from %s)", action, name)
		}
		goSet[action] = name
	}
	if len(goSet) != len(labels) {
		t.Fatalf("Go audit actions count = %d, shared contract labels count = %d", len(goSet), len(labels))
	}
	for action, name := range goSet {
		if _, ok := labels[action]; !ok {
			t.Errorf("Go audit action %q (from %s) missing from shared contract", action, name)
		}
	}
	for action, label := range labels {
		if _, ok := goSet[action]; !ok {
			t.Errorf("shared contract audit action %q has no Go constant", action)
		}
		if label == "" {
			t.Errorf("shared contract audit action %q has an empty label", action)
		}
	}
}
