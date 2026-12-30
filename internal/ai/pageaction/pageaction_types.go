package pageaction

import (
	"encoding/json"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/rulewire"
)

// Fixed page action vocabulary and limits.
const (
	// ToolPageAction is the streaming-only front-end action tool name.
	ToolPageAction = "page_action"
	// PageActionNavigate navigates to another management page.
	PageActionNavigate = "navigate"
	// PageActionSetFilter updates the filter fields of the current page.
	PageActionSetFilter = "set_filter"
	// PageActionOpenEvent opens an event's evidence drawer.
	PageActionOpenEvent = "open_event"
	// PageActionPrefillBan fills the manual ban form without submitting it.
	PageActionPrefillBan = "prefill_ban"
	// PageActionOpenRuleEditor opens the rules page editor (create/edit) without saving.
	PageActionOpenRuleEditor = "open_rule_editor"
	// PageActionPrefillRule fills the rule editor form without saving.
	PageActionPrefillRule = "prefill_rule"
	// PageActionPrefillLLM fills the LLM settings form without saving or touching the API key.
	PageActionPrefillLLM = "prefill_llm"
	// MaxPageActionsPerReply is the maximum number of page actions accepted in
	// one assistant reply.
	MaxPageActionsPerReply = 5
	// MaxPageActionArgumentsBytes bounds the raw JSON arguments of one
	// page_action tool call.
	MaxPageActionArgumentsBytes = 16 * 1024
	// MaxPageActionQueryKeys bounds query/filter keys in one action.
	MaxPageActionQueryKeys = 16
	// MaxPageActionKeyBytes bounds one query/filter key.
	MaxPageActionKeyBytes = 64
	// MaxPageActionValueBytes bounds one query/filter value.
	MaxPageActionValueBytes = 512
	// MaxPageActionIDBytes bounds item_id, server_id, and event_id values.
	MaxPageActionIDBytes = 128
	// MaxPageActionReasonBytes bounds the prefill_ban reason.
	MaxPageActionReasonBytes = 500
)

var validPageActions = map[string]struct{}{
	PageActionNavigate:       {},
	PageActionSetFilter:      {},
	PageActionOpenEvent:      {},
	PageActionPrefillBan:     {},
	PageActionOpenRuleEditor: {},
	PageActionPrefillRule:    {},
	PageActionPrefillLLM:     {},
}

func IsValidPageAction(action string) bool {
	_, ok := validPageActions[action]
	return ok
}

var pageFilterWhitelists = map[string]map[string]struct{}{
	"decisions": {
		"server_id": {},
		"scope":     {},
		"status":    {},
		"ip":        {},
	},
	"events": {
		"server_id": {},
		"kind":      {},
		"ip":        {},
	},
	"audit": {
		"actor":  {},
		"action": {},
	},
}

var allPageFilterFields = map[string]struct{}{
	"server_id": {},
	"scope":     {},
	"status":    {},
	"ip":        {},
	"kind":      {},
	"actor":     {},
	"action":    {},
}

func stringSet(values ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, v := range values {
		out[v] = struct{}{}
	}
	return out
}

// pageFilterFieldValueEnums mirrors FILTER_VALUE_ENUMS in the web panel for
// enum-backed filter/query fields. An empty string clears the filter.
// pageActionCapabilities mirrors PAGE_ACTION_CAPABILITIES in the web panel:
// each page only accepts the non-navigate actions it declares. Pages absent
// from the inner sets (overview, servers, ai) accept navigate only.
var pageActionCapabilities = map[string]map[string]struct{}{
	"decisions": {
		PageActionSetFilter:  {},
		PageActionPrefillBan: {},
	},
	"events": {
		PageActionSetFilter: {},
		PageActionOpenEvent: {},
	},
	"audit": {
		PageActionSetFilter: {},
	},
	"rules": {
		PageActionOpenRuleEditor: {},
		PageActionPrefillRule:    {},
	},
	"settings": {
		PageActionPrefillLLM: {},
	},
}

// PageAllowsAction reports whether pageKey supports action in the panel. An
// empty page key means the current page is unknown and skips the check.
func PageAllowsAction(pageKey, action string) bool {
	if pageKey == "" {
		return true
	}
	if action == PageActionNavigate {
		return IsValidPageKey(pageKey)
	}
	allowed := pageActionCapabilities[pageKey]
	_, ok := allowed[action]
	return ok
}

var pageFilterFieldValueEnums = map[string]map[string]struct{}{
	"scope":  stringSet("", protocol.ScopeLocal, protocol.ScopeGlobal),
	"status": stringSet("", protocol.StatusActive, protocol.StatusExpired, protocol.StatusRemoved),
	"kind": stringSet("",
		protocol.KindRuleMatch,
		protocol.KindBanApplied,
		protocol.KindBanExpired,
		protocol.KindBanRemoved,
		protocol.KindBanRejectedWhitelist,
		protocol.KindCircuitBreaker,
	),
	"action": stringSet("",
		audit.AuditActionRuleCreate,
		audit.AuditActionRuleUpdate,
		audit.AuditActionRuleEnable,
		audit.AuditActionRuleDisable,
		audit.AuditActionBanCreate,
		audit.AuditActionUnban,
		audit.AuditActionRuleMatchBan,
		audit.AuditActionRuleMatchRejected,
		audit.AuditActionRuleMatchExpired,
		audit.AuditActionDecisionReport,
		audit.AuditActionDecisionRemoved,
		audit.AuditActionDecisionExpired,
		audit.AuditActionDecisionRejected,
		audit.AuditActionEnrollmentTokenCreate,
		audit.AuditActionEnrollmentTokenRevoke,
		audit.AuditActionSettingsUpdate,
		audit.AuditActionUpdateApply,
		audit.AuditActionAgentUpdate,
		audit.AuditActionLogSourcesUpdate,
		audit.AuditActionPasswordChange,
		audit.AuditActionPasswordReset,
		audit.AuditActionDraftApprove,
		audit.AuditActionDraftReject,
		audit.AuditActionLogin,
		audit.AuditActionLogout,
	),
}

var pageFilterFieldLabels = map[string]string{
	"server_id": "服务器",
	"scope":     "作用域",
	"status":    "状态",
	"ip":        "来源 IP",
	"kind":      "事件类型",
	"actor":     "操作者",
	"action":    "操作",
}

// PageAction is a validated front-end page action with a server-generated
// Chinese description, matching the streaming `action` event payload.
type PageAction struct {
	Action      string          `json:"action"`
	Params      json.RawMessage `json:"params"`
	Description string          `json:"description"`
}

type pageActionCallWire struct {
	Action *string         `json:"action"`
	Params json.RawMessage `json:"params"`
}

type navigateParamWire struct {
	Page   *string           `json:"page"`
	Query  map[string]string `json:"query"`
	ItemID *string           `json:"item_id"`
}

type setFilterParamWire struct {
	Fields *map[string]string `json:"fields"`
}

type openEventParamWire struct {
	EventID *string `json:"event_id"`
}

type prefillBanParamWire struct {
	IP              *string `json:"ip"`
	Scope           *string `json:"scope"`
	ServerID        *string `json:"server_id"`
	DurationSeconds *int    `json:"duration_seconds"`
	Reason          *string `json:"reason"`
}

type openRuleEditorParamWire struct {
	Mode   *string `json:"mode"`
	RuleID *string `json:"rule_id"`
}

type prefillRuleParamWire struct {
	rulewire.Fields
	Mode   *string `json:"mode"`
	RuleID *string `json:"rule_id"`
}

type prefillLLMParamWire struct {
	Provider       *string `json:"provider"`
	BaseURL        *string `json:"base_url"`
	Model          *string `json:"model"`
	TimeoutSeconds *int    `json:"timeout_seconds"`
}

type openRuleEditorParams struct {
	Mode   string `json:"mode"`
	RuleID string `json:"rule_id,omitempty"`
}

type ruleConditionParam struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}

type prefillRuleParams struct {
	Mode             string               `json:"mode"`
	RuleID           string               `json:"rule_id,omitempty"`
	Name             string               `json:"name"`
	Enabled          bool                 `json:"enabled"`
	Parser           string               `json:"parser"`
	Conditions       []ruleConditionParam `json:"conditions"`
	Threshold        int                  `json:"threshold"`
	WindowSeconds    int                  `json:"window_seconds"`
	BanSeconds       int                  `json:"ban_seconds"`
	Scope            string               `json:"scope"`
	MaxBansPerMinute int                  `json:"max_bans_per_minute"`
}

type prefillLLMParams struct {
	Provider       string `json:"provider"`
	BaseURL        string `json:"base_url,omitempty"`
	Model          string `json:"model"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

var validLLMProviders = map[string]struct{}{
	"openai":       {},
	"deepseek":     {},
	"openrouter":   {},
	"siliconflow":  {},
	"qwen":         {},
	"zhipu":        {},
	"moonshot":     {},
	"ollama":       {},
	"opencode-go":  {},
	"command-code": {},
	"custom":       {},
}

type navigateParams struct {
	Page   string            `json:"page"`
	Query  map[string]string `json:"query,omitempty"`
	ItemID string            `json:"item_id,omitempty"`
}

type setFilterParams struct {
	Fields map[string]string `json:"fields"`
}

type openEventParams struct {
	EventID string `json:"event_id"`
}

type prefillBanParams struct {
	IP              string `json:"ip"`
	Scope           string `json:"scope"`
	ServerID        string `json:"server_id,omitempty"`
	DurationSeconds int    `json:"duration_seconds"`
	Reason          string `json:"reason"`
}
