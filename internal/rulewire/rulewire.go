// Package rulewire holds the shared rule and condition wire fields plus the
// normalization and validation helpers reused by the API, application, AI,
// and page-action layers. It depends only on the standard library and
// internal/protocol so callers keep their own error wording and strictness.
package rulewire

import (
	"errors"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// ConditionFields is one rule condition in wire form. Pointer fields keep
// missing or null values distinguishable from empty strings.
type ConditionFields struct {
	Field    *string `json:"field"`
	Operator *string `json:"operator"`
	Value    *string `json:"value"`
}

// Fields is the shared wire shape for rule create and update payloads.
// Fields outside create/update bodies (ID, Version, ExpectedVersion) stay on
// the caller's outer struct.
type Fields struct {
	Name             *string            `json:"name"`
	Enabled          *bool              `json:"enabled"`
	Parser           *string            `json:"parser"`
	Conditions       *[]ConditionFields `json:"conditions"`
	Threshold        *int               `json:"threshold"`
	WindowSeconds    *int               `json:"window_seconds"`
	BanSeconds       *int               `json:"ban_seconds"`
	Scope            *string            `json:"scope"`
	MaxBansPerMinute *int               `json:"max_bans_per_minute"`
}

// ConditionPolicy controls the per-caller normalization applied to a wire
// condition.
type ConditionPolicy struct {
	TrimField    bool
	TrimOperator bool
	TrimValue    bool
	NormalizeIn  bool
}

// ErrEmptyInListItem is returned by NormalizeCondition when NormalizeIn is
// enabled for an "in" condition and one comma-separated item is empty after
// trimming. Callers map it to their own error wording.
var ErrEmptyInListItem = errors.New("rulewire: empty in list item")

// StringOrEmpty returns the pointed-to string, or "" when p is nil.
func StringOrEmpty(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// NormalizeCondition converts a wire condition to a protocol condition. Nil
// pointers become empty strings, then the policy trims the requested parts
// and optionally normalizes comma-separated "in" values.
func NormalizeCondition(c ConditionFields, policy ConditionPolicy) (protocol.Condition, error) {
	field := StringOrEmpty(c.Field)
	operator := StringOrEmpty(c.Operator)
	value := StringOrEmpty(c.Value)
	if policy.TrimField {
		field = strings.TrimSpace(field)
	}
	if policy.TrimOperator {
		operator = strings.TrimSpace(operator)
	}
	if policy.TrimValue {
		value = strings.TrimSpace(value)
	}
	if policy.NormalizeIn && operator == protocol.OperatorIn {
		parts := strings.Split(value, ",")
		cleaned := make([]string, 0, len(parts))
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				return protocol.Condition{}, ErrEmptyInListItem
			}
			cleaned = append(cleaned, trimmed)
		}
		value = strings.Join(cleaned, ",")
	}
	return protocol.Condition{Field: field, Operator: operator, Value: value}, nil
}

// NormalizeConditions converts a list of wire conditions. A nil input returns
// a nil slice; a non-nil empty input returns a non-nil empty slice so callers
// keep the existing "conditions: []" validation path.
func NormalizeConditions(cs []ConditionFields, policy ConditionPolicy) ([]protocol.Condition, error) {
	if cs == nil {
		return nil, nil
	}
	out := make([]protocol.Condition, 0, len(cs))
	for _, c := range cs {
		cond, err := NormalizeCondition(c, policy)
		if err != nil {
			return nil, err
		}
		out = append(out, cond)
	}
	return out, nil
}

// ValidateCondition delegates to protocol condition validation.
func ValidateCondition(c protocol.Condition) error {
	return c.Validate()
}

// ValidateRule delegates to protocol rule validation.
func ValidateRule(r protocol.Rule) error {
	return r.Validate()
}
