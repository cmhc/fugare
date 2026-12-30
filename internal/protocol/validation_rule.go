package protocol

import "strings"

func ValidateParser(parser string) error {
	switch parser {
	case ParserSSHD, ParserNginx:
		return nil
	default:
		return validationErrorf("invalid parser %q", parser)
	}
}

func ValidateOperator(operator string) error {
	switch operator {
	case OperatorEq, OperatorNe, OperatorIn, OperatorGte, OperatorLte:
		return nil
	default:
		return validationErrorf("invalid condition operator %q", operator)
	}
}

func ValidateScope(scope string) error {
	switch scope {
	case ScopeLocal, ScopeGlobal:
		return nil
	default:
		return validationErrorf("invalid scope %q", scope)
	}
}

func ValidateKind(kind string) error {
	switch kind {
	case KindRuleMatch, KindBanApplied, KindBanExpired, KindBanRemoved,
		KindBanRejectedWhitelist, KindCircuitBreaker:
		return nil
	default:
		return validationErrorf("invalid event kind %q", kind)
	}
}

func ValidateEnforcerMode(mode string) error {
	switch mode {
	case EnforcerNftables, EnforcerNftJSON, EnforcerMemory:
		return nil
	default:
		return validationErrorf("invalid enforcer_mode %q", mode)
	}
}

func (c Condition) Validate() error {
	if strings.TrimSpace(c.Field) == "" {
		return validationErrorf("condition field is required")
	}
	if err := ValidateOperator(c.Operator); err != nil {
		return err
	}
	if c.Value == "" {
		return validationErrorf("condition value is required for field %q", c.Field)
	}
	if c.Operator == OperatorIn {
		for _, item := range strings.Split(c.Value, ",") {
			if strings.TrimSpace(item) == "" {
				return validationErrorf("condition value for operator \"in\" must be non-empty comma-separated items")
			}
		}
	}
	return nil
}

// Validate checks all rule fields.
// Rule schema bounds shared by center validation and AI rule drafting tools.
const (
	MaxRuleIDBytes         = 128
	MaxRuleNameBytes       = 200
	MaxRuleConditions      = 32
	MaxConditionFieldBytes = 64
	MaxConditionValueBytes = 1024
)

func (r Rule) Validate() error {
	if strings.TrimSpace(r.ID) == "" {
		return validationErrorf("rule id is required")
	}
	if strings.TrimSpace(r.Name) == "" {
		return validationErrorf("rule name is required")
	}
	if r.Version < 0 {
		return validationErrorf("rule version must not be negative")
	}
	if err := ValidateParser(r.Parser); err != nil {
		return err
	}
	if len(r.Conditions) == 0 {
		return validationErrorf("rule conditions must not be empty")
	}
	for i, c := range r.Conditions {
		if err := c.Validate(); err != nil {
			return validationErrorf("rule condition %d: %v", i, err)
		}
	}
	if r.Threshold <= 0 {
		return validationErrorf("rule threshold must be greater than 0")
	}
	if r.WindowSeconds <= 0 {
		return validationErrorf("rule window_seconds must be greater than 0")
	}
	if r.BanSeconds <= 0 {
		return validationErrorf("rule ban_seconds must be greater than 0")
	}
	if err := ValidateScope(r.Scope); err != nil {
		return err
	}
	if r.MaxBansPerMinute <= 0 {
		return validationErrorf("rule max_bans_per_minute must be greater than 0")
	}
	return nil
}
