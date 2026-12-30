package protocol

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func (s SyncDone) Validate() error {
	if s.QueueDepth < 0 {
		return validationErrorf("sync_done queue_depth must not be negative")
	}
	return nil
}

func (r AgentUpdateRequest) Validate() error {
	id := strings.TrimSpace(r.RequestID)
	if id == "" {
		return validationErrorf("agent_update request_id is required")
	}
	if len(id) > 128 {
		return validationErrorf("agent_update request_id exceeds 128 bytes")
	}
	for _, c := range id {
		if unicode.IsControl(c) {
			return validationErrorf("agent_update request_id must not contain control characters")
		}
	}
	return nil
}

func (r AgentUpdateResult) Validate() error {
	id := strings.TrimSpace(r.RequestID)
	if id == "" {
		return validationErrorf("agent_update_result request_id is required")
	}
	if len(id) > 128 {
		return validationErrorf("agent_update_result request_id exceeds 128 bytes")
	}
	for _, c := range id {
		if unicode.IsControl(c) {
			return validationErrorf("agent_update_result request_id must not contain control characters")
		}
	}
	switch r.Status {
	case AgentUpdateStatusUpdated, AgentUpdateStatusUpToDate, AgentUpdateStatusFailed:
	default:
		return validationErrorf("invalid agent_update_result status %q", r.Status)
	}
	if len(r.Message) > MaxAgentUpdateMessageBytes {
		return validationErrorf("agent_update_result message exceeds %d bytes", MaxAgentUpdateMessageBytes)
	}
	if !utf8.ValidString(r.Message) {
		return validationErrorf("agent_update_result message must be valid UTF-8")
	}
	for _, c := range r.Message {
		if unicode.IsControl(c) {
			return validationErrorf("agent_update_result message must not contain control characters")
		}
	}
	return nil
}

func (d DryrunRequest) Validate() error {
	if strings.TrimSpace(d.RequestID) == "" {
		return validationErrorf("dryrun request_id is required")
	}
	if strings.TrimSpace(d.DraftID) == "" {
		return validationErrorf("dryrun draft_id is required")
	}
	if err := d.Rule.Validate(); err != nil {
		return validationErrorf("dryrun rule: %v", err)
	}
	if d.MaxLines <= 0 || d.MaxLines > MaxDryrunLines {
		return validationErrorf("dryrun max_lines must be between 1 and %d", MaxDryrunLines)
	}
	return nil
}

func (d DryrunResult) Validate() error {
	if strings.TrimSpace(d.RequestID) == "" {
		return validationErrorf("dryrun_result request_id is required")
	}
	if strings.TrimSpace(d.DraftID) == "" {
		return validationErrorf("dryrun_result draft_id is required")
	}
	if d.ScannedLines < 0 {
		return validationErrorf("dryrun_result scanned_lines must not be negative")
	}
	if d.MatchCount < 0 {
		return validationErrorf("dryrun_result match_count must not be negative")
	}
	for _, ip := range d.SampleIPs {
		if err := ValidateIP(ip); err != nil {
			return validationErrorf("dryrun_result sample_ips: %v", err)
		}
	}
	for i, sample := range d.Samples {
		if err := sample.Validate(); err != nil {
			return validationErrorf("dryrun_result sample %d: %v", i, err)
		}
	}
	if d.ErrorCode != "" && !IsValidErrorCode(d.ErrorCode) {
		return validationErrorf("dryrun_result error_code %q is not a fixed error code", d.ErrorCode)
	}
	return nil
}

func (h AgentHello) Validate() error {
	if strings.TrimSpace(h.Hostname) == "" {
		return validationErrorf("hello hostname is required")
	}
	if strings.TrimSpace(h.Version) == "" {
		return validationErrorf("hello version is required")
	}
	if strings.TrimSpace(h.OS) == "" {
		return validationErrorf("hello os is required")
	}
	if strings.TrimSpace(h.Arch) == "" {
		return validationErrorf("hello arch is required")
	}
	return ValidateEnforcerMode(h.EnforcerMode)
}

func (h CenterHello) Validate() error {
	if strings.TrimSpace(h.ServerID) == "" {
		return validationErrorf("center hello server_id is required")
	}
	if h.CenterTime <= 0 {
		return validationErrorf("center hello center_time must be a positive Unix millisecond timestamp")
	}
	if h.HeartbeatIntervalSeconds <= 0 {
		return validationErrorf("center hello heartbeat_interval_seconds must be greater than 0")
	}
	return nil
}

func (p PolicySnapshot) Validate() error {
	if p.Revision < 0 {
		return validationErrorf("policy_snapshot revision must not be negative")
	}
	if p.GeneratedAt <= 0 {
		return validationErrorf("policy_snapshot generated_at must be a positive Unix millisecond timestamp")
	}
	seenRules := make(map[string]struct{}, len(p.Rules))
	for i, rule := range p.Rules {
		if err := rule.Validate(); err != nil {
			return validationErrorf("policy_snapshot rule %d: %v", i, err)
		}
		if _, dup := seenRules[rule.ID]; dup {
			return validationErrorf("policy_snapshot contains duplicate rule id %q", rule.ID)
		}
		seenRules[rule.ID] = struct{}{}
	}
	if err := ValidateWhitelist(p.GlobalWhitelist); err != nil {
		return validationErrorf("policy_snapshot global_whitelist: %v", err)
	}
	seenDecisions := make(map[string]struct{}, len(p.ActiveCenterDecisionIDs))
	for _, id := range p.ActiveCenterDecisionIDs {
		if strings.TrimSpace(id) == "" {
			return validationErrorf("policy_snapshot active_center_decision_ids must not contain empty ids")
		}
		if _, dup := seenDecisions[id]; dup {
			return validationErrorf("policy_snapshot contains duplicate active center decision id %q", id)
		}
		seenDecisions[id] = struct{}{}
	}
	return nil
}
