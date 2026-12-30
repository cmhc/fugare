package audit

import "testing"

func TestAuditActions(t *testing.T) {
	actions := map[string]string{
		"AuditActionPasswordChange":        AuditActionPasswordChange,
		"AuditActionPasswordReset":         AuditActionPasswordReset,
		"AuditActionLogin":                 AuditActionLogin,
		"AuditActionLogout":                AuditActionLogout,
		"AuditActionEnrollmentTokenCreate": AuditActionEnrollmentTokenCreate,
		"AuditActionEnrollmentTokenRevoke": AuditActionEnrollmentTokenRevoke,
		"AuditActionSettingsUpdate":        AuditActionSettingsUpdate,
		"AuditActionRuleCreate":            AuditActionRuleCreate,
		"AuditActionRuleUpdate":            AuditActionRuleUpdate,
		"AuditActionRuleEnable":            AuditActionRuleEnable,
		"AuditActionRuleDisable":           AuditActionRuleDisable,
		"AuditActionAgentUpdate":           AuditActionAgentUpdate,
		"AuditActionLogSourcesUpdate":      AuditActionLogSourcesUpdate,
		"AuditActionUpdateApply":           AuditActionUpdateApply,
		"AuditActionRuleMatchBan":          AuditActionRuleMatchBan,
		"AuditActionRuleMatchRejected":     AuditActionRuleMatchRejected,
		"AuditActionRuleMatchExpired":      AuditActionRuleMatchExpired,
		"AuditActionBanCreate":             AuditActionBanCreate,
		"AuditActionUnban":                 AuditActionUnban,
		"AuditActionDecisionReport":        AuditActionDecisionReport,
		"AuditActionDecisionRemoved":       AuditActionDecisionRemoved,
		"AuditActionDecisionExpired":       AuditActionDecisionExpired,
		"AuditActionDecisionRejected":      AuditActionDecisionRejected,
		"AuditActionDraftApprove":          AuditActionDraftApprove,
		"AuditActionDraftReject":           AuditActionDraftReject,
	}
	want := map[string]string{
		"AuditActionPasswordChange":        "auth.password_change",
		"AuditActionPasswordReset":         "auth.password_reset",
		"AuditActionLogin":                 "login",
		"AuditActionLogout":                "logout",
		"AuditActionEnrollmentTokenCreate": "enrollment_token.create",
		"AuditActionEnrollmentTokenRevoke": "enrollment_token.revoke",
		"AuditActionSettingsUpdate":        "settings.update",
		"AuditActionRuleCreate":            "rule.create",
		"AuditActionRuleUpdate":            "rule.update",
		"AuditActionRuleEnable":            "rule.enable",
		"AuditActionRuleDisable":           "rule.disable",
		"AuditActionAgentUpdate":           "agent.update",
		"AuditActionLogSourcesUpdate":      "log_sources.update",
		"AuditActionUpdateApply":           "update.apply",
		"AuditActionRuleMatchBan":          "rule_match.ban",
		"AuditActionRuleMatchRejected":     "rule_match.rejected_whitelist",
		"AuditActionRuleMatchExpired":      "rule_match.expired",
		"AuditActionBanCreate":             "ban.create",
		"AuditActionUnban":                 "unban",
		"AuditActionDecisionReport":        "decision.report",
		"AuditActionDecisionRemoved":       "decision.removed",
		"AuditActionDecisionExpired":       "decision.expired",
		"AuditActionDecisionRejected":      "decision.rejected",
		"AuditActionDraftApprove":          "ai_draft.approve",
		"AuditActionDraftReject":           "ai_draft.reject",
	}
	if len(actions) != len(want) {
		t.Fatalf("audit action count = %d, want %d", len(actions), len(want))
	}
	for name, got := range actions {
		if got != want[name] {
			t.Errorf("%s = %q, want %q", name, got, want[name])
		}
	}
}

func TestAuditTargetsAndActors(t *testing.T) {
	targets := map[string]string{
		"AuditTargetUser":            AuditTargetUser,
		"AuditTargetEnrollmentToken": AuditTargetEnrollmentToken,
		"AuditTargetSettings":        AuditTargetSettings,
		"AuditTargetRule":            AuditTargetRule,
		"AuditTargetServer":          AuditTargetServer,
		"AuditTargetSystem":          AuditTargetSystem,
		"AuditTargetEvent":           AuditTargetEvent,
		"AuditTargetDecision":        AuditTargetDecision,
		"AuditTargetAIDraft":         AuditTargetAIDraft,
	}
	wantTargets := map[string]string{
		"AuditTargetUser":            "user",
		"AuditTargetEnrollmentToken": "enrollment_token",
		"AuditTargetSettings":        "settings",
		"AuditTargetRule":            "rule",
		"AuditTargetServer":          "server",
		"AuditTargetSystem":          "system",
		"AuditTargetEvent":           "event",
		"AuditTargetDecision":        "decision",
		"AuditTargetAIDraft":         "ai_draft",
	}
	if len(targets) != len(wantTargets) {
		t.Fatalf("audit target count = %d, want %d", len(targets), len(wantTargets))
	}
	for name, got := range targets {
		if got != wantTargets[name] {
			t.Errorf("%s = %q, want %q", name, got, wantTargets[name])
		}
	}
	if AuditActorCLI != "fugarectl" {
		t.Errorf("AuditActorCLI = %q, want %q", AuditActorCLI, "fugarectl")
	}
}

func TestRecordFields(t *testing.T) {
	record := Record{
		Actor:      "admin",
		RemoteIP:   "192.0.2.1",
		Action:     AuditActionRuleCreate,
		TargetType: AuditTargetRule,
		TargetID:   "rule-1",
		Detail:     "name=test version=1 enabled=true",
	}
	if record.Actor != "admin" {
		t.Errorf("Actor = %q, want %q", record.Actor, "admin")
	}
	if record.RemoteIP != "192.0.2.1" {
		t.Errorf("RemoteIP = %q, want %q", record.RemoteIP, "192.0.2.1")
	}
	if record.Action != AuditActionRuleCreate {
		t.Errorf("Action = %q, want %q", record.Action, AuditActionRuleCreate)
	}
	if record.TargetType != AuditTargetRule {
		t.Errorf("TargetType = %q, want %q", record.TargetType, AuditTargetRule)
	}
	if record.TargetID != "rule-1" {
		t.Errorf("TargetID = %q, want %q", record.TargetID, "rule-1")
	}
	if record.Detail != "name=test version=1 enabled=true" {
		t.Errorf("Detail = %q, want %q", record.Detail, "name=test version=1 enabled=true")
	}
}
