package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/rulewire"
)

// FinalOutput is the strict schema of the model's final assistant message.
type FinalOutput struct {
	Reply string `json:"reply"`
}

// validateJSONShape and decodeStrictObject keep the strict JSON helpers in
// the pageaction package shared with page actions and page contexts.
func validateJSONShape(raw []byte) error {
	return protocol.ValidateJSONShape(raw)
}

func decodeStrictObject(raw []byte, dst any) error {
	return protocol.DecodeStrictObject(raw, dst, MaxToolArgumentsBytes)
}

// ParseFinalOutput validates the model's final message against the strict
// output schema {"reply": "..."}.
func ParseFinalOutput(content string) (FinalOutput, error) {
	trimmed := bytes.TrimSpace([]byte(content))
	if len(trimmed) == 0 {
		return FinalOutput{}, fmt.Errorf("%w: final output is empty", ErrInvalidOutput)
	}
	if len(trimmed) > MaxReplyBytes+1024 {
		return FinalOutput{}, fmt.Errorf("%w: final output is too large", ErrInvalidOutput)
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return FinalOutput{}, fmt.Errorf("%w: final output must be a JSON object", ErrInvalidOutput)
	}
	if err := validateJSONShape(trimmed); err != nil {
		return FinalOutput{}, fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	var wire struct {
		Reply *string `json:"reply"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&wire); err != nil {
		return FinalOutput{}, fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return FinalOutput{}, fmt.Errorf("%w: unexpected trailing data", ErrInvalidOutput)
	}
	if wire.Reply == nil {
		return FinalOutput{}, fmt.Errorf("%w: reply is required", ErrInvalidOutput)
	}
	if strings.TrimSpace(*wire.Reply) == "" {
		return FinalOutput{}, fmt.Errorf("%w: reply must not be empty", ErrInvalidOutput)
	}
	if len(*wire.Reply) > MaxReplyBytes {
		return FinalOutput{}, fmt.Errorf("%w: reply is %d bytes, exceeding %d", ErrInvalidOutput, len(*wire.Reply), MaxReplyBytes)
	}
	return FinalOutput{Reply: *wire.Reply}, nil
}

// Rule wire schemas use pointers so every contract field must be present.

const (
	maxDraftSummaryBytes = 2000
	maxRuleIDArgBytes    = 128
	maxFilterIDBytes     = 128
)

type ruleInput struct {
	rulewire.Fields
	ID      *string `json:"id"`
	Version *int    `json:"version"`
}

func parseRuleInput(raw []byte) (protocol.Rule, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return protocol.Rule{}, errors.New("rule is required")
	}
	var in ruleInput
	if err := decodeStrictObject(raw, &in); err != nil {
		return protocol.Rule{}, fmt.Errorf("rule: %w", err)
	}
	if in.ID == nil || strings.TrimSpace(*in.ID) == "" {
		return protocol.Rule{}, errors.New("rule.id is required")
	}
	if len(*in.ID) > protocol.MaxRuleIDBytes {
		return protocol.Rule{}, fmt.Errorf("rule.id exceeds %d bytes", protocol.MaxRuleIDBytes)
	}
	if in.Name == nil || strings.TrimSpace(*in.Name) == "" {
		return protocol.Rule{}, errors.New("rule.name is required")
	}
	if len(*in.Name) > protocol.MaxRuleNameBytes {
		return protocol.Rule{}, fmt.Errorf("rule.name exceeds %d bytes", protocol.MaxRuleNameBytes)
	}
	if in.Enabled == nil {
		return protocol.Rule{}, errors.New("rule.enabled is required")
	}
	if in.Version == nil {
		return protocol.Rule{}, errors.New("rule.version is required")
	}
	if *in.Version < 0 {
		return protocol.Rule{}, errors.New("rule.version must not be negative")
	}
	if in.Parser == nil {
		return protocol.Rule{}, errors.New("rule.parser is required")
	}
	if in.Conditions == nil || len(*in.Conditions) == 0 {
		return protocol.Rule{}, errors.New("rule.conditions must not be empty")
	}
	if len(*in.Conditions) > protocol.MaxRuleConditions {
		return protocol.Rule{}, fmt.Errorf("rule.conditions exceeds %d entries", protocol.MaxRuleConditions)
	}
	conditions := make([]protocol.Condition, 0, len(*in.Conditions))
	for i, c := range *in.Conditions {
		if c.Field == nil || c.Operator == nil || c.Value == nil {
			return protocol.Rule{}, fmt.Errorf("rule.conditions[%d] requires field, operator, and value", i)
		}
		if len(*c.Field) > protocol.MaxConditionFieldBytes {
			return protocol.Rule{}, fmt.Errorf("rule.conditions[%d].field exceeds %d bytes", i, protocol.MaxConditionFieldBytes)
		}
		if len(*c.Value) > protocol.MaxConditionValueBytes {
			return protocol.Rule{}, fmt.Errorf("rule.conditions[%d].value exceeds %d bytes", i, protocol.MaxConditionValueBytes)
		}
		cond, err := rulewire.NormalizeCondition(c, rulewire.ConditionPolicy{})
		if err != nil {
			return protocol.Rule{}, fmt.Errorf("rule.conditions[%d]: %v", i, err)
		}
		if err := rulewire.ValidateCondition(cond); err != nil {
			return protocol.Rule{}, fmt.Errorf("rule.conditions[%d]: %v", i, err)
		}
		conditions = append(conditions, cond)
	}
	if in.Threshold == nil {
		return protocol.Rule{}, errors.New("rule.threshold is required")
	}
	if in.WindowSeconds == nil {
		return protocol.Rule{}, errors.New("rule.window_seconds is required")
	}
	if in.BanSeconds == nil {
		return protocol.Rule{}, errors.New("rule.ban_seconds is required")
	}
	if in.Scope == nil {
		return protocol.Rule{}, errors.New("rule.scope is required")
	}
	if in.MaxBansPerMinute == nil {
		return protocol.Rule{}, errors.New("rule.max_bans_per_minute is required")
	}
	rule := protocol.Rule{
		ID:               *in.ID,
		Name:             *in.Name,
		Enabled:          *in.Enabled,
		Version:          *in.Version,
		Parser:           *in.Parser,
		Conditions:       conditions,
		Threshold:        *in.Threshold,
		WindowSeconds:    *in.WindowSeconds,
		BanSeconds:       *in.BanSeconds,
		Scope:            *in.Scope,
		MaxBansPerMinute: *in.MaxBansPerMinute,
	}
	if err := rulewire.ValidateRule(rule); err != nil {
		return protocol.Rule{}, err
	}
	return rule, nil
}
