package protocol

import "strings"

// Validate checks a persisted decision. Every decision carries a positive
// duration and an explicit Unix millisecond expiry.
func (d Decision) Validate() error {
	if strings.TrimSpace(d.ID) == "" {
		return validationErrorf("decision id is required")
	}
	if err := ValidateScope(d.Scope); err != nil {
		return err
	}
	if err := ValidateIP(d.IP); err != nil {
		return validationErrorf("decision ip: %v", err)
	}
	if d.Action != ActionBan && d.Action != ActionUnban {
		return validationErrorf("invalid decision action %q", d.Action)
	}
	if strings.TrimSpace(d.Reason) == "" {
		return validationErrorf("decision reason is required")
	}
	if d.DurationSeconds <= 0 {
		return validationErrorf("decision duration_seconds must be greater than 0")
	}
	if d.ExpiresAt <= 0 {
		return validationErrorf("decision expires_at is required")
	}
	if d.CreatedAt <= 0 {
		return validationErrorf("decision created_at is required")
	}
	if d.ExpiresAt <= d.CreatedAt {
		return validationErrorf("decision expires_at must be after created_at")
	}
	switch d.Status {
	case StatusActive, StatusExpired, StatusRemoved:
	default:
		return validationErrorf("invalid decision status %q", d.Status)
	}
	switch d.Source {
	case SourceAgentRule, SourceCenter:
	default:
		return validationErrorf("invalid decision source %q", d.Source)
	}
	if strings.TrimSpace(d.CreatedBy) == "" {
		return validationErrorf("decision created_by is required")
	}
	return nil
}

func ValidateManualBanDuration(seconds int) error {
	if seconds < MinManualBanSeconds || seconds > MaxManualBanSeconds {
		return validationErrorf("manual ban duration_seconds must be between %d and %d", MinManualBanSeconds, MaxManualBanSeconds)
	}
	return nil
}

// NormalizeManualBanDuration applies the default manual ban duration when
// seconds is 0. Other out-of-range values are returned unchanged for
// ValidateManualBanDuration to reject.
func NormalizeManualBanDuration(seconds int) int {
	if seconds == 0 {
		return DefaultManualBanSeconds
	}
	return seconds
}

func (b Ban) Validate() error {
	if strings.TrimSpace(b.DecisionID) == "" {
		return validationErrorf("ban decision_id is required")
	}
	if err := ValidateIP(b.IP); err != nil {
		return validationErrorf("ban ip: %v", err)
	}
	if err := ValidateScope(b.Scope); err != nil {
		return err
	}
	if strings.TrimSpace(b.Reason) == "" {
		return validationErrorf("ban reason is required")
	}
	if b.DurationSeconds <= 0 {
		return validationErrorf("ban duration_seconds must be greater than 0")
	}
	if b.ExpiresAt <= 0 {
		return validationErrorf("ban expires_at is required")
	}
	return nil
}

func (u Unban) Validate() error {
	if strings.TrimSpace(u.DecisionID) == "" {
		return validationErrorf("unban decision_id is required")
	}
	if err := ValidateIP(u.IP); err != nil {
		return validationErrorf("unban ip: %v", err)
	}
	if strings.TrimSpace(u.Reason) == "" {
		return validationErrorf("unban reason is required")
	}
	return nil
}

func (d DecisionReport) Validate() error {
	if strings.TrimSpace(d.DecisionID) == "" {
		return validationErrorf("decision report decision_id is required")
	}
	if err := ValidateIP(d.IP); err != nil {
		return validationErrorf("decision report ip: %v", err)
	}
	if d.Action != ActionBan && d.Action != ActionUnban {
		return validationErrorf("invalid decision report action %q", d.Action)
	}
	switch d.State {
	case StateApplied, StateRejectedWhitelist, StateExpired, StateRemoved:
	default:
		return validationErrorf("invalid decision report state %q", d.State)
	}
	if strings.TrimSpace(d.Reason) == "" {
		return validationErrorf("decision report reason is required")
	}
	if d.TS <= 0 {
		return validationErrorf("decision report ts must be a positive Unix millisecond timestamp")
	}
	return nil
}

func (r ReportState) Validate() error {
	if strings.TrimSpace(r.Version) == "" {
		return validationErrorf("report_state version is required")
	}
	if strings.TrimSpace(r.Hostname) == "" {
		return validationErrorf("report_state hostname is required")
	}
	if err := ValidateEnforcerMode(r.EnforcerMode); err != nil {
		return err
	}
	for _, ip := range r.ActiveBans {
		if err := ValidateIP(ip); err != nil {
			return validationErrorf("report_state active_bans: %v", err)
		}
	}
	for _, id := range r.PausedRules {
		if strings.TrimSpace(id) == "" {
			return validationErrorf("report_state paused_rules must not contain empty ids")
		}
	}
	if r.QueueDepth < 0 {
		return validationErrorf("report_state queue_depth must not be negative")
	}
	if h := r.NginxLogsHash; h != "" {
		if len(h) != 64 {
			return validationErrorf("report_state nginx_logs_hash must be 64 lowercase hex characters")
		}
		for _, c := range h {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return validationErrorf("report_state nginx_logs_hash must be 64 lowercase hex characters")
			}
		}
	}
	if len(r.NginxLogs) > MaxReportedNginxLogs {
		return validationErrorf("report_state nginx_logs has %d entries, max %d", len(r.NginxLogs), MaxReportedNginxLogs)
	}
	seen := make(map[string]struct{}, len(r.NginxLogs))
	for i, item := range r.NginxLogs {
		if err := item.Validate(); err != nil {
			return validationErrorf("report_state nginx_logs[%d]: %v", i, err)
		}
		if _, dup := seen[item.Path]; dup {
			return validationErrorf("report_state nginx_logs[%d]: duplicate path %q", i, item.Path)
		}
		seen[item.Path] = struct{}{}
	}
	if r.LogSourcesSupported && r.LogSources == nil {
		return validationErrorf("report_state log_sources is required when log_sources_supported is true")
	}
	if !r.LogSourcesSupported && r.LogSources != nil {
		return validationErrorf("report_state log_sources requires log_sources_supported=true")
	}
	if r.LogSources != nil {
		if err := r.LogSources.Validate(); err != nil {
			return validationErrorf("report_state log_sources: %v", err)
		}
	}
	return nil
}
