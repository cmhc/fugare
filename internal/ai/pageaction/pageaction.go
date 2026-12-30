package pageaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/rulewire"
)

func invalidPageAction(format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidToolCall, ToolPageAction, fmt.Sprintf(format, args...))
}

// ParsePageAction strictly decodes and validates the raw JSON arguments of a
// page_action tool call without binding set_filter fields to a specific page.
func ParsePageAction(rawArgs string) (PageAction, error) {
	return ParsePageActionForPage("", rawArgs)
}

// ParsePageActionForPage is ParsePageAction with the current page key used to
// enforce the same-page filter field whitelist for set_filter. pageKey may be
// empty when the current page is unknown, in which case any field from the
// fixed filter vocabulary is accepted.
func ParsePageActionForPage(pageKey, rawArgs string) (PageAction, error) {
	if pageKey != "" && !IsValidPageKey(pageKey) {
		return PageAction{}, invalidPageAction("unknown current page %q", pageKey)
	}
	trimmed := bytes.TrimSpace([]byte(rawArgs))
	if len(trimmed) == 0 {
		return PageAction{}, invalidPageAction("arguments are required")
	}
	if len(trimmed) > MaxPageActionArgumentsBytes {
		return PageAction{}, invalidPageAction("arguments are %d bytes, exceeding %d", len(trimmed), MaxPageActionArgumentsBytes)
	}
	var wire pageActionCallWire
	if err := decodeStrictObject(trimmed, &wire); err != nil {
		return PageAction{}, invalidPageAction("%v", err)
	}
	if wire.Action == nil {
		return PageAction{}, invalidPageAction("action is required")
	}
	if hasControlChars(*wire.Action) {
		return PageAction{}, invalidPageAction("action must not contain control characters")
	}
	action := strings.TrimSpace(*wire.Action)
	if action == "" {
		return PageAction{}, invalidPageAction("action is required")
	}
	params := bytes.TrimSpace(wire.Params)
	if len(params) == 0 {
		return PageAction{}, invalidPageAction("params is required")
	}
	return ValidatePageAction(pageKey, action, params)
}

// ValidatePageAction validates one action name and its raw JSON params,
// normalizes the params, and generates the server-side Chinese description.
// pageKey, when non-empty, is the current page key used for the set_filter
// whitelist. Navigation query keys are always checked against the target page.
func ValidatePageAction(pageKey, action string, params json.RawMessage) (PageAction, error) {
	if pageKey != "" && !IsValidPageKey(pageKey) {
		return PageAction{}, invalidPageAction("unknown current page %q", pageKey)
	}
	action = strings.TrimSpace(action)
	if !IsValidPageAction(action) {
		return PageAction{}, invalidPageAction("action %q is not allowed", action)
	}
	if !PageAllowsAction(pageKey, action) {
		return PageAction{}, invalidPageAction("action %q is not supported on page %q", action, pageKey)
	}
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		return PageAction{}, invalidPageAction("params is required")
	}
	if len(trimmed) > MaxPageActionArgumentsBytes {
		return PageAction{}, invalidPageAction("params are %d bytes, exceeding %d", len(trimmed), MaxPageActionArgumentsBytes)
	}
	if trimmed[0] != '{' {
		return PageAction{}, invalidPageAction("params must be a JSON object")
	}

	var normalized any
	var description string
	switch action {
	case PageActionNavigate:
		out, desc, err := validateNavigateParams(trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	case PageActionSetFilter:
		out, desc, err := validateSetFilterParams(pageKey, trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	case PageActionOpenEvent:
		out, desc, err := validateOpenEventParams(trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	case PageActionPrefillBan:
		out, desc, err := validatePrefillBanParams(trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	case PageActionOpenRuleEditor:
		out, desc, err := validateOpenRuleEditorParams(trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	case PageActionPrefillRule:
		out, desc, err := validatePrefillRuleParams(trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	case PageActionPrefillLLM:
		out, desc, err := validatePrefillLLMParams(trimmed)
		if err != nil {
			return PageAction{}, err
		}
		normalized, description = out, desc
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return PageAction{}, invalidPageAction("marshal params: %v", err)
	}
	return PageAction{
		Action:      action,
		Params:      json.RawMessage(encoded),
		Description: description,
	}, nil
}

func validateNavigateParams(raw []byte) (navigateParams, string, error) {
	var wire navigateParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return navigateParams{}, "", invalidPageAction("navigate: %v", err)
	}
	if wire.Page == nil {
		return navigateParams{}, "", invalidPageAction("navigate: page is required")
	}
	if hasControlChars(*wire.Page) {
		return navigateParams{}, "", invalidPageAction("navigate: page must not contain control characters")
	}
	page := strings.TrimSpace(*wire.Page)
	if !IsValidPageKey(page) {
		return navigateParams{}, "", invalidPageAction("navigate: unknown page %q", page)
	}
	out := navigateParams{Page: page}
	if len(wire.Query) > 0 {
		if len(wire.Query) > MaxPageActionQueryKeys {
			return navigateParams{}, "", invalidPageAction("navigate: query has %d keys, exceeding %d", len(wire.Query), MaxPageActionQueryKeys)
		}
		allowed := pageFilterWhitelists[page]
		if len(allowed) == 0 {
			return navigateParams{}, "", invalidPageAction("navigate: page %q does not accept query parameters", page)
		}
		out.Query = make(map[string]string, len(wire.Query))
		for key, value := range wire.Query {
			if err := validateFilterFieldAndValue(allowed, "navigate.query", key, &value); err != nil {
				return navigateParams{}, "", err
			}
			out.Query[key] = value
		}
	}
	if wire.ItemID != nil {
		if page != "servers" {
			return navigateParams{}, "", invalidPageAction("navigate: item_id is only allowed for page %q", "servers")
		}
		if hasControlChars(*wire.ItemID) {
			return navigateParams{}, "", invalidPageAction("navigate.item_id must not contain control characters")
		}
		itemID := strings.TrimSpace(*wire.ItemID)
		if err := validateActionText("navigate.item_id", itemID, MaxPageActionIDBytes); err != nil {
			return navigateParams{}, "", err
		}
		out.ItemID = itemID
	}
	return out, describePageActionNavigate(out), nil
}

func validateSetFilterParams(pageKey string, raw []byte) (setFilterParams, string, error) {
	var wire setFilterParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return setFilterParams{}, "", invalidPageAction("set_filter: %v", err)
	}
	if wire.Fields == nil {
		return setFilterParams{}, "", invalidPageAction("set_filter: fields is required")
	}
	fields := *wire.Fields
	if len(fields) == 0 {
		return setFilterParams{}, "", invalidPageAction("set_filter: fields must not be empty")
	}
	if len(fields) > MaxPageActionQueryKeys {
		return setFilterParams{}, "", invalidPageAction("set_filter: fields has %d keys, exceeding %d", len(fields), MaxPageActionQueryKeys)
	}
	allowed := allPageFilterFields
	if pageKey != "" {
		allowed = pageFilterWhitelists[pageKey]
		if allowed == nil {
			return setFilterParams{}, "", invalidPageAction("set_filter: page %q does not support filters", pageKey)
		}
	}
	out := setFilterParams{Fields: make(map[string]string, len(fields))}
	for key, value := range fields {
		if err := validateFilterFieldAndValue(allowed, "set_filter.fields", key, &value); err != nil {
			return setFilterParams{}, "", err
		}
		out.Fields[key] = value
	}
	return out, describePageActionSetFilter(pageKey, out.Fields), nil
}

func validateOpenEventParams(raw []byte) (openEventParams, string, error) {
	var wire openEventParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return openEventParams{}, "", invalidPageAction("open_event: %v", err)
	}
	if wire.EventID == nil {
		return openEventParams{}, "", invalidPageAction("open_event: event_id is required")
	}
	if hasControlChars(*wire.EventID) {
		return openEventParams{}, "", invalidPageAction("open_event.event_id must not contain control characters")
	}
	eventID := strings.TrimSpace(*wire.EventID)
	if err := validateActionText("open_event.event_id", eventID, MaxPageActionIDBytes); err != nil {
		return openEventParams{}, "", err
	}
	out := openEventParams{EventID: eventID}
	return out, fmt.Sprintf("打开事件 %s 的详情", out.EventID), nil
}

func validatePrefillBanParams(raw []byte) (prefillBanParams, string, error) {
	var wire prefillBanParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: %v", err)
	}
	if wire.IP == nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: ip is required")
	}
	if hasControlChars(*wire.IP) {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: invalid ip")
	}
	ip := strings.TrimSpace(*wire.IP)
	if len(ip) == 0 || len(ip) > MaxPageActionIDBytes {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: invalid ip")
	}
	addr, err := protocol.ParseIP(ip)
	if err != nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: %v", err)
	}
	if wire.Scope == nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: scope is required")
	}
	if hasControlChars(*wire.Scope) {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: invalid scope")
	}
	scope := strings.TrimSpace(*wire.Scope)
	if err := protocol.ValidateScope(scope); err != nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: %v", err)
	}
	serverID := ""
	if wire.ServerID != nil {
		if hasControlChars(*wire.ServerID) {
			return prefillBanParams{}, "", invalidPageAction("prefill_ban: server_id must not contain control characters")
		}
		serverID = strings.TrimSpace(*wire.ServerID)
		if len(serverID) > MaxPageActionIDBytes {
			return prefillBanParams{}, "", invalidPageAction("prefill_ban: server_id is %d bytes, exceeding %d", len(serverID), MaxPageActionIDBytes)
		}
	}
	if scope == protocol.ScopeLocal {
		if err := validateActionText("prefill_ban.server_id", serverID, MaxPageActionIDBytes); err != nil {
			return prefillBanParams{}, "", err
		}
	} else {
		// Global bans never carry a target server, matching validateManualBan.
		serverID = ""
	}
	if wire.DurationSeconds == nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: duration_seconds is required")
	}
	duration := protocol.NormalizeManualBanDuration(*wire.DurationSeconds)
	if err := protocol.ValidateManualBanDuration(duration); err != nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: %v", err)
	}
	if wire.Reason == nil {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban: reason is required")
	}
	if hasControlChars(*wire.Reason) {
		return prefillBanParams{}, "", invalidPageAction("prefill_ban.reason must not contain control characters")
	}
	reason := strings.TrimSpace(*wire.Reason)
	if err := validateActionText("prefill_ban.reason", reason, MaxPageActionReasonBytes); err != nil {
		return prefillBanParams{}, "", err
	}
	out := prefillBanParams{
		IP:              addr.String(),
		Scope:           scope,
		ServerID:        serverID,
		DurationSeconds: duration,
		Reason:          reason,
	}
	return out, describePageActionPrefillBan(out), nil
}

func validateRuleEditorTarget(label string, modePtr, rulePtr *string) (string, string, error) {
	mode := "create"
	if modePtr != nil {
		if hasControlChars(*modePtr) {
			return "", "", invalidPageAction("%s.mode must not contain control characters", label)
		}
		mode = strings.TrimSpace(*modePtr)
		if mode != "create" && mode != "edit" {
			return "", "", invalidPageAction("%s.mode must be create or edit", label)
		}
	}
	ruleID := ""
	if rulePtr != nil {
		if hasControlChars(*rulePtr) {
			return "", "", invalidPageAction("%s.rule_id must not contain control characters", label)
		}
		ruleID = strings.TrimSpace(*rulePtr)
		if len(ruleID) > MaxPageActionIDBytes {
			return "", "", invalidPageAction("%s.rule_id is %d bytes, exceeding %d", label, len(ruleID), MaxPageActionIDBytes)
		}
	}
	if mode == "edit" && ruleID == "" {
		return "", "", invalidPageAction("%s.rule_id is required in edit mode", label)
	}
	if mode == "create" && ruleID != "" {
		return "", "", invalidPageAction("%s.rule_id is only allowed in edit mode", label)
	}
	return mode, ruleID, nil
}

func validateOpenRuleEditorParams(raw []byte) (openRuleEditorParams, string, error) {
	var wire openRuleEditorParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return openRuleEditorParams{}, "", invalidPageAction("open_rule_editor: %v", err)
	}
	mode, ruleID, err := validateRuleEditorTarget("open_rule_editor", wire.Mode, wire.RuleID)
	if err != nil {
		return openRuleEditorParams{}, "", err
	}
	out := openRuleEditorParams{Mode: mode, RuleID: ruleID}
	return out, describePageActionOpenRuleEditor(out), nil
}

func validatePrefillRuleParams(raw []byte) (prefillRuleParams, string, error) {
	var wire prefillRuleParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule: %v", err)
	}
	mode, ruleID, err := validateRuleEditorTarget("prefill_rule", wire.Mode, wire.RuleID)
	if err != nil {
		return prefillRuleParams{}, "", err
	}
	if wire.Name == nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.name is required")
	}
	if hasControlChars(*wire.Name) {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.name must not contain control characters")
	}
	name := strings.TrimSpace(*wire.Name)
	if name == "" || len(name) > protocol.MaxRuleNameBytes {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.name is invalid")
	}
	enabled := true
	if wire.Enabled != nil {
		enabled = *wire.Enabled
	}
	if wire.Parser == nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.parser is required")
	}
	if hasControlChars(*wire.Parser) {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.parser must not contain control characters")
	}
	parser := strings.TrimSpace(*wire.Parser)
	if err := protocol.ValidateParser(parser); err != nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule: %v", err)
	}
	if wire.Conditions == nil || len(*wire.Conditions) == 0 {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions must not be empty")
	}
	if len(*wire.Conditions) > protocol.MaxRuleConditions {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions has %d entries, exceeding %d", len(*wire.Conditions), protocol.MaxRuleConditions)
	}
	conditions := make([]ruleConditionParam, 0, len(*wire.Conditions))
	ruleConditions := make([]protocol.Condition, 0, len(*wire.Conditions))
	for i, c := range *wire.Conditions {
		if c.Field == nil || c.Operator == nil || c.Value == nil {
			return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d] requires field, operator, and value", i)
		}
		if hasControlChars(*c.Field) || hasControlChars(*c.Operator) || hasControlChars(*c.Value) {
			return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d] must not contain control characters", i)
		}
		field := strings.TrimSpace(*c.Field)
		rawValue := strings.TrimSpace(*c.Value)
		if field == "" || len(field) > protocol.MaxConditionFieldBytes {
			return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d].field is invalid", i)
		}
		if rawValue == "" || len(rawValue) > protocol.MaxConditionValueBytes {
			return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d].value is invalid", i)
		}
		cond, err := rulewire.NormalizeCondition(c, rulewire.ConditionPolicy{
			TrimField:    true,
			TrimOperator: true,
			TrimValue:    true,
			NormalizeIn:  true,
		})
		if err != nil {
			if errors.Is(err, rulewire.ErrEmptyInListItem) {
				return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d].value has empty items", i)
			}
			return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d]: %v", i, err)
		}
		if err := rulewire.ValidateCondition(cond); err != nil {
			return prefillRuleParams{}, "", invalidPageAction("prefill_rule.conditions[%d]: %v", i, err)
		}
		ruleConditions = append(ruleConditions, cond)
		conditions = append(conditions, ruleConditionParam{Field: cond.Field, Operator: cond.Operator, Value: cond.Value})
	}
	if wire.Threshold == nil || wire.WindowSeconds == nil || wire.BanSeconds == nil || wire.MaxBansPerMinute == nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule requires threshold, window_seconds, ban_seconds, and max_bans_per_minute")
	}
	if wire.Scope == nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.scope is required")
	}
	if hasControlChars(*wire.Scope) {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule.scope must not contain control characters")
	}
	scope := strings.TrimSpace(*wire.Scope)
	if err := protocol.ValidateScope(scope); err != nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule: %v", err)
	}
	out := prefillRuleParams{
		Mode:             mode,
		RuleID:           ruleID,
		Name:             name,
		Enabled:          enabled,
		Parser:           parser,
		Conditions:       conditions,
		Threshold:        *wire.Threshold,
		WindowSeconds:    *wire.WindowSeconds,
		BanSeconds:       *wire.BanSeconds,
		Scope:            scope,
		MaxBansPerMinute: *wire.MaxBansPerMinute,
	}
	rule := protocol.Rule{
		ID:               "prefill",
		Name:             out.Name,
		Enabled:          out.Enabled,
		Version:          0,
		Parser:           out.Parser,
		Conditions:       ruleConditions,
		Threshold:        out.Threshold,
		WindowSeconds:    out.WindowSeconds,
		BanSeconds:       out.BanSeconds,
		Scope:            out.Scope,
		MaxBansPerMinute: out.MaxBansPerMinute,
	}
	if err := rulewire.ValidateRule(rule); err != nil {
		return prefillRuleParams{}, "", invalidPageAction("prefill_rule: %v", err)
	}
	return out, describePageActionPrefillRule(out), nil
}

func validatePrefillLLMParams(raw []byte) (prefillLLMParams, string, error) {
	var wire prefillLLMParamWire
	if err := decodeStrictObject(raw, &wire); err != nil {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm: %v", err)
	}
	if wire.Provider == nil {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.provider is required")
	}
	if hasControlChars(*wire.Provider) {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.provider must not contain control characters")
	}
	provider := strings.TrimSpace(*wire.Provider)
	if _, ok := validLLMProviders[provider]; !ok {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.provider %q is not allowed", provider)
	}
	if wire.Model == nil {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.model is required")
	}
	if hasControlChars(*wire.Model) {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.model must not contain control characters")
	}
	model := strings.TrimSpace(*wire.Model)
	if model == "" || len(model) > 200 {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.model is invalid")
	}
	if wire.TimeoutSeconds == nil {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.timeout_seconds is required")
	}
	timeout := *wire.TimeoutSeconds
	if timeout < 1 || timeout > 600 {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.timeout_seconds must be between 1 and 600")
	}
	baseURL := ""
	if wire.BaseURL != nil {
		if hasControlChars(*wire.BaseURL) {
			return prefillLLMParams{}, "", invalidPageAction("prefill_llm.base_url must not contain control characters")
		}
		baseURL = strings.TrimSpace(*wire.BaseURL)
		if len(baseURL) > MaxPageActionValueBytes {
			return prefillLLMParams{}, "", invalidPageAction("prefill_llm.base_url exceeds %d bytes", MaxPageActionValueBytes)
		}
	}
	if provider != "custom" {
		// Built-in providers use their fixed Base URL; ignore any supplied value.
		baseURL = ""
	} else if err := protocol.ValidateHTTPBaseURL(baseURL); err != nil {
		return prefillLLMParams{}, "", invalidPageAction("prefill_llm.base_url must be an http(s) URL with a host")
	}
	out := prefillLLMParams{Provider: provider, BaseURL: baseURL, Model: model, TimeoutSeconds: timeout}
	return out, describePageActionPrefillLLM(out), nil
}

func validateFilterFieldAndValue(allowed map[string]struct{}, fieldName, key string, value *string) error {
	if key == "" || key != strings.TrimSpace(key) {
		return invalidPageAction("%s key must be a non-empty string without surrounding whitespace", fieldName)
	}
	if len(key) > MaxPageActionKeyBytes {
		return invalidPageAction("%s key %q exceeds %d bytes", fieldName, key, MaxPageActionKeyBytes)
	}
	if hasControlChars(key) {
		return invalidPageAction("%s key must not contain control characters", fieldName)
	}
	if _, ok := allowed[key]; !ok {
		return invalidPageAction("%s field %q is not allowed", fieldName, key)
	}
	if hasControlChars(*value) {
		return invalidPageAction("%s value for %q must not contain control characters", fieldName, key)
	}
	trimmed := strings.TrimSpace(*value)
	if len(trimmed) > MaxPageActionValueBytes {
		return invalidPageAction("%s value for %q is %d bytes, exceeding %d", fieldName, key, len(trimmed), MaxPageActionValueBytes)
	}
	if allowedValues := pageFilterFieldValueEnums[key]; allowedValues != nil {
		if _, ok := allowedValues[trimmed]; !ok {
			return invalidPageAction("%s value for %q is not allowed", fieldName, key)
		}
	}
	*value = trimmed
	return nil
}

func validateActionText(fieldName, value string, maxBytes int) error {
	if value == "" {
		return invalidPageAction("%s is required", fieldName)
	}
	if len(value) > maxBytes {
		return invalidPageAction("%s is %d bytes, exceeding %d", fieldName, len(value), maxBytes)
	}
	if hasControlChars(value) {
		return invalidPageAction("%s must not contain control characters", fieldName)
	}
	return nil
}
