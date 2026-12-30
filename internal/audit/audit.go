// Package audit defines the shared audit action, target type, and actor
// constants written by the API, Hub, AI workflow, and fugarectl.
package audit

// Audit action names recorded across fugare-center and fugarectl.
const (
	// AuditActionPasswordChange is recorded when the administrator changes the
	// password. The audit entry never contains the password or its hash.
	AuditActionPasswordChange = "auth.password_change"
	// AuditActionPasswordReset is recorded when fugarectl resets the password.
	// The audit entry never contains the password or its hash.
	AuditActionPasswordReset = "auth.password_reset"
	// AuditActionLogin and AuditActionLogout are the fixed audit action names
	// for administrator session events shared with the panel action vocabulary.
	AuditActionLogin  = "login"
	AuditActionLogout = "logout"

	AuditActionEnrollmentTokenCreate = "enrollment_token.create"
	AuditActionEnrollmentTokenRevoke = "enrollment_token.revoke"
	AuditActionSettingsUpdate        = "settings.update"

	AuditActionRuleCreate  = "rule.create"
	AuditActionRuleUpdate  = "rule.update"
	AuditActionRuleEnable  = "rule.enable"
	AuditActionRuleDisable = "rule.disable"
	// AuditActionAgentUpdate records a panel-requested agent self-update.
	AuditActionAgentUpdate = "agent.update"
	// AuditActionLogSourcesUpdate records a successful save of a server's
	// desired log source list.
	AuditActionLogSourcesUpdate = "log_sources.update"
	// AuditActionUpdateApply records a panel-requested center update.
	AuditActionUpdateApply = "update.apply"

	AuditActionRuleMatchBan      = "rule_match.ban"
	AuditActionRuleMatchRejected = "rule_match.rejected_whitelist"
	AuditActionRuleMatchExpired  = "rule_match.expired"
	AuditActionBanCreate         = "ban.create"
	AuditActionUnban             = "unban"
	AuditActionDecisionReport    = "decision.report"
	AuditActionDecisionRemoved   = "decision.removed"
	AuditActionDecisionExpired   = "decision.expired"
	AuditActionDecisionRejected  = "decision.rejected"

	AuditActionDraftApprove = "ai_draft.approve"
	AuditActionDraftReject  = "ai_draft.reject"
)

// Audit target types.
const (
	// AuditTargetUser is the audit target type for administrator account
	// changes.
	AuditTargetUser            = "user"
	AuditTargetEnrollmentToken = "enrollment_token"
	AuditTargetSettings        = "settings"
	AuditTargetRule            = "rule"
	AuditTargetServer          = "server"
	AuditTargetSystem          = "system"
	AuditTargetEvent           = "event"
	AuditTargetDecision        = "decision"
	AuditTargetAIDraft         = "ai_draft"
)

// Audit actors.
const (
	// AuditActorCLI is the audit actor used by fugarectl.
	AuditActorCLI = "fugarectl"
)

// Record is one audit entry passed to application and decision audit writers.
type Record struct {
	Actor      string
	RemoteIP   string
	Action     string
	TargetType string
	TargetID   string
	Detail     string
}
