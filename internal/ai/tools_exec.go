package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
)

func invalidToolCall(tool, format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidToolCall, tool, fmt.Sprintf(format, args...))
}

func invalidToolOutput(tool, format string, args ...any) error {
	return fmt.Errorf("%w: %s output: %s", ErrInvalidOutput, tool, fmt.Sprintf(format, args...))
}

// Execute strictly validates and executes one registered read-only tool.
func (r *ToolRegistry) Execute(ctx context.Context, backend Backend, name, rawArgs string, opts ExecuteOptions) (ToolExecution, error) {
	if r == nil || !r.Has(name) {
		return ToolExecution{}, fmt.Errorf("%w: %w %q", ErrInvalidToolCall, ErrToolNotAllowed, name)
	}
	args := strings.TrimSpace(rawArgs)
	if args == "" {
		args = "{}"
	}
	if len(args) > MaxToolArgumentsBytes {
		return ToolExecution{}, invalidToolCall(name, "arguments are %d bytes, exceeding %d", len(args), MaxToolArgumentsBytes)
	}
	if isnil.IsNil(backend) {
		return ToolExecution{}, fmt.Errorf("ai: tool %s: backend is not configured", name)
	}
	switch name {
	case ToolListServers:
		return executeListServers(ctx, backend, name, args)
	case ToolListDecisions:
		return executeListDecisions(ctx, backend, name, args)
	case ToolQueryEvents:
		return executeQueryEvents(ctx, backend, name, args)
	case ToolExplainDecision:
		return executeExplainDecision(ctx, backend, name, args)
	case ToolDraftRule:
		return executeDraftRule(ctx, backend, name, args, opts)
	case ToolDryrunRule:
		return executeDryrunRule(ctx, backend, name, args)
	default:
		return ToolExecution{}, fmt.Errorf("%w: %w %q", ErrInvalidToolCall, ErrToolNotAllowed, name)
	}
}

func executeListServers(ctx context.Context, backend Backend, name, args string) (ToolExecution, error) {
	var in ListServersArgs
	if err := decodeStrictObject([]byte(args), &in); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	servers, err := backend.ListServers(ctx, in)
	if err != nil {
		return ToolExecution{}, fmt.Errorf("ai: tool %s failed: %w", name, err)
	}
	truncated := false
	if len(servers) > MaxUntrustedItems {
		servers = servers[:MaxUntrustedItems]
		truncated = true
	}
	type serverSummary struct {
		ID           string   `json:"id"`
		Hostname     string   `json:"hostname"`
		Version      string   `json:"version"`
		OS           string   `json:"os"`
		Arch         string   `json:"arch"`
		EnforcerMode string   `json:"enforcer_mode"`
		Online       bool     `json:"online"`
		LastSeenAt   int64    `json:"last_seen_at"`
		QueueDepth   int      `json:"queue_depth"`
		ActiveBans   []string `json:"active_bans"`
		PausedRules  []string `json:"paused_rules"`
		CreatedAt    int64    `json:"created_at"`
	}
	out := make([]serverSummary, 0, len(servers))
	for _, srv := range servers {
		if strings.TrimSpace(srv.ID) == "" {
			return ToolExecution{}, invalidToolOutput(name, "server id is required")
		}
		out = append(out, serverSummary{
			ID:           protocol.TruncateUTF8(srv.ID, 500),
			Hostname:     protocol.TruncateUTF8(srv.Hostname, 500),
			Version:      protocol.TruncateUTF8(srv.Version, 500),
			OS:           protocol.TruncateUTF8(srv.OS, 500),
			Arch:         protocol.TruncateUTF8(srv.Arch, 500),
			EnforcerMode: protocol.TruncateUTF8(srv.EnforcerMode, 500),
			Online:       srv.Online,
			LastSeenAt:   srv.LastSeenAt,
			QueueDepth:   srv.QueueDepth,
			ActiveBans:   truncateStrings(srv.ActiveBans, MaxUntrustedItems, 500),
			PausedRules:  truncateStrings(srv.PausedRules, MaxUntrustedItems, 500),
			CreatedAt:    srv.CreatedAt,
		})
	}
	result := mustJSONString(map[string]any{"servers": out, "truncated": truncated})
	return ToolExecution{
		Name:          name,
		Arguments:     args,
		ResultJSON:    result,
		ResultSummary: protocol.TruncateUTF8(fmt.Sprintf("returned %d servers (truncated=%t)", len(out), truncated), 500),
	}, nil
}

func validateListDecisionsArgs(a *ListDecisionsArgs) error {
	a.ServerID = strings.TrimSpace(a.ServerID)
	a.RuleID = strings.TrimSpace(a.RuleID)
	a.IP = strings.TrimSpace(a.IP)
	if len(a.ServerID) > maxFilterIDBytes {
		return fmt.Errorf("server_id exceeds %d bytes", maxFilterIDBytes)
	}
	if len(a.RuleID) > maxFilterIDBytes {
		return fmt.Errorf("rule_id exceeds %d bytes", maxFilterIDBytes)
	}
	if a.Scope != "" {
		if err := protocol.ValidateScope(a.Scope); err != nil {
			return err
		}
	}
	switch a.Status {
	case "", protocol.StatusActive, protocol.StatusExpired, protocol.StatusRemoved:
	default:
		return fmt.Errorf("invalid status %q", a.Status)
	}
	switch a.Source {
	case "", protocol.SourceAgentRule, protocol.SourceCenter:
	default:
		return fmt.Errorf("invalid source %q", a.Source)
	}
	switch a.Action {
	case "", protocol.ActionBan, protocol.ActionUnban:
	default:
		return fmt.Errorf("invalid action %q", a.Action)
	}
	if a.IP != "" {
		if err := protocol.ValidateIP(a.IP); err != nil {
			return err
		}
	}
	if a.SinceMS < 0 || a.UntilMS < 0 {
		return fmt.Errorf("since_ms and until_ms must not be negative")
	}
	if a.SinceMS > 0 && a.UntilMS > 0 && a.SinceMS > a.UntilMS {
		return fmt.Errorf("since_ms must not be greater than until_ms")
	}
	if a.Limit < 0 || a.Limit > protocol.MaxDecisionLimit {
		return fmt.Errorf("limit must be between 1 and %d", protocol.MaxDecisionLimit)
	}
	if a.Offset < 0 {
		return fmt.Errorf("offset must not be negative")
	}
	return nil
}

func executeListDecisions(ctx context.Context, backend Backend, name, args string) (ToolExecution, error) {
	var in ListDecisionsArgs
	if err := decodeStrictObject([]byte(args), &in); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	if err := validateListDecisionsArgs(&in); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	decisions, err := backend.ListDecisions(ctx, in)
	if err != nil {
		return ToolExecution{}, fmt.Errorf("ai: tool %s failed: %w", name, err)
	}
	truncated := false
	if len(decisions) > MaxUntrustedItems {
		decisions = decisions[:MaxUntrustedItems]
		truncated = true
	}
	out := make([]protocol.Decision, 0, len(decisions))
	for _, d := range decisions {
		if err := d.Validate(); err != nil {
			return ToolExecution{}, invalidToolOutput(name, "decision: %v", err)
		}
		out = append(out, sanitizeDecision(d))
	}
	result := mustJSONString(map[string]any{"decisions": out, "truncated": truncated})
	return ToolExecution{
		Name:          name,
		Arguments:     args,
		ResultJSON:    result,
		ResultSummary: protocol.TruncateUTF8(fmt.Sprintf("returned %d decisions (truncated=%t)", len(out), truncated), 500),
	}, nil
}

func validateQueryEventsArgs(a *QueryEventsArgs) error {
	a.ServerID = strings.TrimSpace(a.ServerID)
	a.RuleID = strings.TrimSpace(a.RuleID)
	a.IP = strings.TrimSpace(a.IP)
	if len(a.ServerID) > maxFilterIDBytes {
		return fmt.Errorf("server_id exceeds %d bytes", maxFilterIDBytes)
	}
	if len(a.RuleID) > maxFilterIDBytes {
		return fmt.Errorf("rule_id exceeds %d bytes", maxFilterIDBytes)
	}
	if a.Kind != "" {
		if err := protocol.ValidateKind(a.Kind); err != nil {
			return err
		}
	}
	if a.IP != "" {
		if err := protocol.ValidateIP(a.IP); err != nil {
			return err
		}
	}
	if a.SinceMS < 0 || a.UntilMS < 0 {
		return fmt.Errorf("since_ms and until_ms must not be negative")
	}
	if a.SinceMS > 0 && a.UntilMS > 0 && a.SinceMS > a.UntilMS {
		return fmt.Errorf("since_ms must not be greater than until_ms")
	}
	if a.Limit < 0 || a.Limit > protocol.MaxEventLimit {
		return fmt.Errorf("limit must be between 1 and %d", protocol.MaxEventLimit)
	}
	if a.Offset < 0 {
		return fmt.Errorf("offset must not be negative")
	}
	return nil
}

func executeQueryEvents(ctx context.Context, backend Backend, name, args string) (ToolExecution, error) {
	var in QueryEventsArgs
	if err := decodeStrictObject([]byte(args), &in); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	if err := validateQueryEventsArgs(&in); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	events, err := backend.QueryEvents(ctx, in)
	if err != nil {
		return ToolExecution{}, fmt.Errorf("ai: tool %s failed: %w", name, err)
	}
	records := make([]string, 0, len(events))
	for _, ev := range events {
		if err := ev.Validate(); err != nil {
			return ToolExecution{}, invalidToolOutput(name, "event: %v", err)
		}
		records = append(records, untrustedEventJSON(ev))
	}
	wrapped, truncated := WrapUntrusted(records)
	return ToolExecution{
		Name:          name,
		Arguments:     args,
		ResultJSON:    wrapped,
		ResultSummary: protocol.TruncateUTF8(fmt.Sprintf("returned %d events (untrusted, truncated=%t)", len(events), truncated || len(events) > MaxUntrustedItems), 500),
	}, nil
}

func executeExplainDecision(ctx context.Context, backend Backend, name, args string) (ToolExecution, error) {
	var in struct {
		DecisionID string `json:"decision_id"`
	}
	if err := decodeStrictObject([]byte(args), &in); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	in.DecisionID = strings.TrimSpace(in.DecisionID)
	if in.DecisionID == "" {
		return ToolExecution{}, invalidToolCall(name, "decision_id is required")
	}
	if len(in.DecisionID) > maxRuleIDArgBytes {
		return ToolExecution{}, invalidToolCall(name, "decision_id exceeds %d bytes", maxRuleIDArgBytes)
	}
	explain, err := backend.ExplainDecision(ctx, in.DecisionID)
	if err != nil {
		return ToolExecution{}, fmt.Errorf("ai: tool %s failed: %w", name, err)
	}
	if err := explain.Decision.Validate(); err != nil {
		return ToolExecution{}, invalidToolOutput(name, "decision: %v", err)
	}
	if explain.Rule != nil {
		if err := explain.Rule.Validate(); err != nil {
			return ToolExecution{}, invalidToolOutput(name, "rule: %v", err)
		}
	}
	records := make([]string, 0, len(explain.Events))
	for _, ev := range explain.Events {
		if err := ev.Validate(); err != nil {
			return ToolExecution{}, invalidToolOutput(name, "event: %v", err)
		}
		records = append(records, untrustedEventJSON(ev))
	}
	wrapped, _ := WrapUntrusted(records)
	result := map[string]any{
		"decision":         sanitizeDecision(explain.Decision),
		"untrusted_events": json.RawMessage(wrapped),
	}
	if explain.Rule != nil {
		result["rule"] = sanitizeRule(*explain.Rule)
	}
	return ToolExecution{
		Name:          name,
		Arguments:     args,
		ResultJSON:    mustJSONString(result),
		ResultSummary: protocol.TruncateUTF8(fmt.Sprintf("decision %s with %d related events (untrusted)", explain.Decision.ID, len(explain.Events)), 500),
	}, nil
}

func executeDraftRule(ctx context.Context, backend Backend, name, args string, opts ExecuteOptions) (ToolExecution, error) {
	var wire struct {
		Rule    json.RawMessage `json:"rule"`
		Summary *string         `json:"summary"`
	}
	if err := decodeStrictObject([]byte(args), &wire); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	if len(wire.Rule) == 0 {
		return ToolExecution{}, invalidToolCall(name, "rule is required")
	}
	rule, err := parseRuleInput(wire.Rule)
	if err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	summary := ""
	if wire.Summary != nil {
		summary = *wire.Summary
	}
	if len(summary) > maxDraftSummaryBytes {
		return ToolExecution{}, invalidToolCall(name, "summary exceeds %d bytes", maxDraftSummaryBytes)
	}
	createdBy := strings.TrimSpace(opts.CreatedBy)
	if createdBy == "" {
		createdBy = DefaultDraftCreatedBy
	}
	created, err := backend.CreateDraft(ctx, DraftRequest{
		Rule:      rule,
		Summary:   summary,
		CreatedBy: createdBy,
	})
	if err != nil {
		return ToolExecution{}, fmt.Errorf("ai: tool %s failed: %w", name, err)
	}
	if strings.TrimSpace(created.ID) == "" {
		return ToolExecution{}, invalidToolOutput(name, "draft id is required")
	}
	if created.Status != DraftStatusPending {
		return ToolExecution{}, invalidToolOutput(name, "draft status must be %q, got %q", DraftStatusPending, created.Status)
	}
	if err := created.Rule.Validate(); err != nil {
		return ToolExecution{}, invalidToolOutput(name, "draft rule: %v", err)
	}
	payload := map[string]any{
		"draft_id": created.ID,
		"status":   created.Status,
		"rule":     sanitizeRule(created.Rule),
		"summary":  protocol.TruncateUTF8(created.Summary, 500),
	}
	return ToolExecution{
		Name:          name,
		Arguments:     args,
		ResultJSON:    mustJSONString(payload),
		ResultSummary: protocol.TruncateUTF8(fmt.Sprintf("created pending draft %s", created.ID), 500),
		DraftID:       created.ID,
	}, nil
}

func executeDryrunRule(ctx context.Context, backend Backend, name, args string) (ToolExecution, error) {
	var wire struct {
		Rule       json.RawMessage `json:"rule"`
		ServerID   *string         `json:"server_id"`
		SampleLogs *[]string       `json:"sample_logs"`
		MaxLines   *int            `json:"max_lines"`
	}
	if err := decodeStrictObject([]byte(args), &wire); err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	if len(wire.Rule) == 0 {
		return ToolExecution{}, invalidToolCall(name, "rule is required")
	}
	rule, err := parseRuleInput(wire.Rule)
	if err != nil {
		return ToolExecution{}, invalidToolCall(name, "%v", err)
	}
	serverID := ""
	if wire.ServerID != nil {
		serverID = strings.TrimSpace(*wire.ServerID)
		if len(serverID) > maxFilterIDBytes {
			return ToolExecution{}, invalidToolCall(name, "server_id exceeds %d bytes", maxFilterIDBytes)
		}
	}
	var logs []string
	if wire.SampleLogs != nil {
		logs = append([]string(nil), (*wire.SampleLogs)...)
	}
	if len(logs) > protocol.MaxDryrunLines {
		return ToolExecution{}, invalidToolCall(name, "sample_logs has %d lines, exceeding %d", len(logs), protocol.MaxDryrunLines)
	}
	for i, line := range logs {
		if len(line) > parser.MaxLineBytes {
			return ToolExecution{}, invalidToolCall(name, "sample_logs[%d] is %d bytes, exceeding %d", i, len(line), parser.MaxLineBytes)
		}
	}
	if serverID != "" && len(logs) > 0 {
		return ToolExecution{}, invalidToolCall(name, "provide exactly one of server_id or sample_logs")
	}
	if serverID == "" && len(logs) == 0 {
		return ToolExecution{}, invalidToolCall(name, "server_id or non-empty sample_logs is required")
	}
	maxLines := protocol.MaxDryrunLines
	if wire.MaxLines != nil {
		if *wire.MaxLines < 1 || *wire.MaxLines > protocol.MaxDryrunLines {
			return ToolExecution{}, invalidToolCall(name, "max_lines must be between 1 and %d", protocol.MaxDryrunLines)
		}
		maxLines = *wire.MaxLines
	}
	if len(logs) > maxLines {
		logs = logs[:maxLines]
	}

	res, err := backend.DryrunRule(ctx, DryrunRequest{
		Rule:       rule,
		ServerID:   serverID,
		SampleLogs: logs,
		MaxLines:   maxLines,
	})
	if err != nil {
		return ToolExecution{}, fmt.Errorf("ai: tool %s failed: %w", name, err)
	}
	if res.ScannedLines < 0 || res.MatchCount < 0 {
		return ToolExecution{}, invalidToolOutput(name, "scanned_lines and match_count must not be negative")
	}
	if res.MatchCount > res.ScannedLines {
		return ToolExecution{}, invalidToolOutput(name, "match_count exceeds scanned_lines")
	}
	for _, ip := range res.SampleIPs {
		if err := protocol.ValidateIP(ip); err != nil {
			return ToolExecution{}, invalidToolOutput(name, "sample_ips: %v", err)
		}
	}
	records := make([]string, 0, len(res.Samples))
	for _, sample := range res.Samples {
		if err := sample.Validate(); err != nil {
			return ToolExecution{}, invalidToolOutput(name, "sample: %v", err)
		}
		records = append(records, evidenceUntrustedRecord(sample))
	}
	wrapped, samplesTruncated := WrapUntrusted(records)
	sampleIPs := make([]string, 0, len(res.SampleIPs))
	ipsTruncated := false
	for i, ip := range res.SampleIPs {
		if i >= MaxUntrustedItems {
			ipsTruncated = true
			break
		}
		sampleIPs = append(sampleIPs, ip)
	}
	payload := map[string]any{
		"scanned_lines":     res.ScannedLines,
		"match_count":       res.MatchCount,
		"sample_ips":        sampleIPs,
		"samples":           json.RawMessage(wrapped),
		"ip_list_truncated": ipsTruncated,
		"samples_truncated": samplesTruncated,
	}
	return ToolExecution{
		Name:          name,
		Arguments:     args,
		ResultJSON:    mustJSONString(payload),
		ResultSummary: protocol.TruncateUTF8(fmt.Sprintf("scanned %d lines, %d matches, %d sample IPs", res.ScannedLines, res.MatchCount, len(sampleIPs)), 500),
	}, nil
}

func mustJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func truncateStrings(in []string, maxItems, maxBytes int) []string {
	if in == nil {
		return []string{}
	}
	if len(in) > maxItems {
		in = in[:maxItems]
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = protocol.TruncateUTF8(s, maxBytes)
	}
	return out
}

func sanitizeDecision(d protocol.Decision) protocol.Decision {
	d.Reason = protocol.TruncateUTF8(d.Reason, 500)
	d.RuleID = protocol.TruncateUTF8(d.RuleID, 128)
	d.CreatedBy = protocol.TruncateUTF8(d.CreatedBy, 200)
	d.ServerID = protocol.TruncateUTF8(d.ServerID, 128)
	return d
}

func sanitizeRule(r protocol.Rule) protocol.Rule {
	out := r
	out.ID = protocol.TruncateUTF8(out.ID, 128)
	out.Name = protocol.TruncateUTF8(out.Name, 200)
	conditions := make([]protocol.Condition, len(r.Conditions))
	for i, c := range r.Conditions {
		conditions[i] = protocol.Condition{
			Field:    protocol.TruncateUTF8(c.Field, 64),
			Operator: c.Operator,
			Value:    protocol.TruncateUTF8(c.Value, 500),
		}
	}
	out.Conditions = conditions
	return out
}

// untrustedEventJSON returns one compact event record bounded to
// MaxUntrustedItemBytes. Evidence lines are pre-truncated so long injected
// lines never reach the model in full.
func untrustedEventJSON(ev protocol.Event) string {
	rec := untrustedEventRecord{
		ID:       ev.ID,
		ServerID: ev.ServerID,
		TS:       ev.TS,
		Kind:     ev.Kind,
		RuleID:   ev.RuleID,
		IP:       ev.IP,
		Scope:    ev.Scope,
		Action:   ev.Action,
		Reason:   ev.Reason,
	}
	if len(ev.Evidence) > 0 {
		rec.Evidence = make([]untrustedEvidence, 0, len(ev.Evidence))
		for _, item := range ev.Evidence {
			e := untrustedEvidence{
				TS:   item.TS,
				Line: protocol.TruncateUTF8(item.Line, MaxUntrustedItemBytes),
			}
			if len(item.Fields) > 0 {
				e.Fields = make(map[string]string, len(item.Fields))
				for k, v := range item.Fields {
					e.Fields[protocol.TruncateUTF8(k, 100)] = protocol.TruncateUTF8(v, MaxUntrustedItemBytes)
				}
			}
			rec.Evidence = append(rec.Evidence, e)
		}
	}
	return UntrustedRecord(rec)
}

func evidenceUntrustedRecord(sample protocol.Evidence) string {
	rec := untrustedEvidence{
		TS:   sample.TS,
		Line: protocol.TruncateUTF8(sample.Line, MaxUntrustedItemBytes),
	}
	if len(sample.Fields) > 0 {
		rec.Fields = make(map[string]string, len(sample.Fields))
		for k, v := range sample.Fields {
			rec.Fields[protocol.TruncateUTF8(k, 100)] = protocol.TruncateUTF8(v, MaxUntrustedItemBytes)
		}
	}
	return UntrustedRecord(rec)
}
