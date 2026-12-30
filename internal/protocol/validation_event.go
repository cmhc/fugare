package protocol

import "strings"

// Validate checks one evidence sample. Evidence lines are measured in bytes.
func (ev Evidence) Validate() error {
	if ev.TS < 0 {
		return validationErrorf("evidence ts must not be negative")
	}
	if len(ev.Line) > MaxEvidenceLineBytes {
		return validationErrorf("evidence line is %d bytes, exceeding %d bytes", len(ev.Line), MaxEvidenceLineBytes)
	}
	return nil
}

// Validate checks all event fields, including rule_match specific requirements.
func (e Event) Validate() error {
	if strings.TrimSpace(e.ID) == "" {
		return validationErrorf("event id is required")
	}
	if strings.TrimSpace(e.ServerID) == "" {
		return validationErrorf("event server_id is required")
	}
	if e.TS <= 0 {
		return validationErrorf("event ts must be a positive Unix millisecond timestamp")
	}
	if err := ValidateKind(e.Kind); err != nil {
		return err
	}
	if err := ValidateIP(e.IP); err != nil {
		return validationErrorf("event ip: %v", err)
	}
	if err := ValidateScope(e.Scope); err != nil {
		return err
	}
	if err := ValidateAction(e.Action); err != nil {
		return err
	}
	if strings.TrimSpace(e.Reason) == "" {
		return validationErrorf("event reason is required")
	}
	if e.BanSeconds < 0 {
		return validationErrorf("event ban_seconds must not be negative")
	}
	if e.ExpiresAt < 0 {
		return validationErrorf("event expires_at must not be negative")
	}
	if len(e.Evidence) > MaxEvidenceCount {
		return validationErrorf("event evidence has %d entries, exceeding %d", len(e.Evidence), MaxEvidenceCount)
	}
	for i, ev := range e.Evidence {
		if err := ev.Validate(); err != nil {
			return validationErrorf("event evidence %d: %v", i, err)
		}
	}
	if e.Kind == KindRuleMatch && e.Action == ActionBan {
		if strings.TrimSpace(e.DecisionID) == "" {
			return validationErrorf("rule_match ban event decision_id is required")
		}
		if e.BanSeconds <= 0 {
			return validationErrorf("rule_match ban event ban_seconds must be greater than 0")
		}
		if e.ExpiresAt <= 0 {
			return validationErrorf("rule_match ban event expires_at is required")
		}
		expected := e.TS + int64(e.BanSeconds)*1000
		if e.ExpiresAt != expected {
			return validationErrorf("rule_match ban event expires_at %d must equal ts + ban_seconds*1000 (%d)", e.ExpiresAt, expected)
		}
	}
	return nil
}

func ValidateAction(action string) error {
	switch action {
	case ActionBan, ActionUnban, ActionPause:
		return nil
	default:
		return validationErrorf("invalid action %q", action)
	}
}
