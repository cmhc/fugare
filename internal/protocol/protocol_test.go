package protocol

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func validRule() Rule {
	return Rule{
		ID:      "rule-ssh-bruteforce",
		Name:    "SSH brute force",
		Enabled: true,
		Version: 3,
		Parser:  ParserSSHD,
		Conditions: []Condition{
			{Field: "event", Operator: OperatorEq, Value: "Failed password"},
			{Field: "user", Operator: OperatorIn, Value: "root,admin"},
			{Field: "attempts", Operator: OperatorGte, Value: "5"},
		},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            ScopeLocal,
		MaxBansPerMinute: 3,
	}
}

func validEnvelope(t *testing.T, typ string, payload any) Envelope {
	t.Helper()
	env, err := NewEnvelope(typ, "msg-1", "srv-1", 1_700_000_000_000, payload)
	if err != nil {
		t.Fatalf("NewEnvelope(%s): %v", typ, err)
	}
	return env
}

func TestEnvelopeSerializationAndValidation(t *testing.T) {
	hello := AgentHello{
		Hostname:     "web-01",
		Version:      "1.2.3",
		OS:           "linux",
		Arch:         "amd64",
		EnforcerMode: EnforcerNftables,
	}
	env := validEnvelope(t, TypeHello, hello)
	if err := env.Validate(); err != nil {
		t.Fatalf("envelope validate: %v", err)
	}

	data, err := env.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal raw: %v", err)
	}
	for _, key := range []string{"type", "id", "server_id", "ts", "payload"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("serialized envelope missing key %q", key)
		}
	}

	parsed, err := ParseEnvelope(data)
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	if parsed.Type != TypeHello || parsed.ID != "msg-1" || parsed.ServerID != "srv-1" || parsed.TS != 1_700_000_000_000 {
		t.Fatalf("parsed envelope mismatch: %+v", parsed)
	}
	var decoded AgentHello
	if err := parsed.DecodePayload(&decoded); err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if decoded != hello {
		t.Fatalf("decoded payload = %+v, want %+v", decoded, hello)
	}

	// server_id is optional and omitted when empty.
	noServer, err := NewEnvelope(TypePing, "msg-2", "", 1_700_000_000_001, Ping{})
	if err != nil {
		t.Fatalf("NewEnvelope ping: %v", err)
	}
	noServerData, err := noServer.Marshal()
	if err != nil {
		t.Fatalf("marshal ping: %v", err)
	}
	if bytes.Contains(noServerData, []byte("server_id")) {
		t.Errorf("empty server_id should be omitted: %s", noServerData)
	}

	// Invalid envelopes.
	if _, err := NewEnvelope("bogus", "msg", "", 1, Ping{}); err == nil {
		t.Error("expected unknown message type to fail")
	}
	invalidCases := []Envelope{
		{Type: "", ID: "id", TS: 1, Payload: json.RawMessage(`{}`)},
		{Type: TypePing, ID: "", TS: 1, Payload: json.RawMessage(`{}`)},
		{Type: TypePing, ID: "id", TS: 0, Payload: json.RawMessage(`{}`)},
		{Type: TypePing, ID: "id", TS: -1, Payload: json.RawMessage(`{}`)},
		{Type: TypePing, ID: "id", TS: 1, Payload: nil},
		{Type: TypePing, ID: "id", TS: 1, Payload: json.RawMessage(`[]`)},
		{Type: TypePing, ID: "id", TS: 1, Payload: json.RawMessage(`null`)},
		{Type: TypePing, ID: "id", TS: 1, Payload: json.RawMessage(`{bad`)},
	}
	for i, env := range invalidCases {
		if err := env.Validate(); err == nil {
			t.Errorf("invalid envelope case %d should fail: %+v", i, env)
		}
	}

	if _, err := ParseEnvelope([]byte(`not json`)); err == nil {
		t.Error("expected malformed envelope JSON to fail")
	}
	if _, err := ParseEnvelope([]byte(`{"type":"ping","id":"x","ts":1,"payload":{}}`)); err != nil {
		t.Errorf("valid ping envelope rejected: %v", err)
	}

	// Enforce the 1 MiB message limit.
	big := Envelope{
		Type:    TypeEvent,
		ID:      "big",
		TS:      1,
		Payload: json.RawMessage(`{"line":"` + strings.Repeat("a", MaxMessageSize) + `"}`),
	}
	if _, err := big.Marshal(); err == nil {
		t.Error("expected oversize envelope marshal to fail")
	}
	oversize := append([]byte(`{"type":"ping","id":"x","ts":1,"payload":{}}`), bytes.Repeat([]byte(" "), MaxMessageSize)...)
	if _, err := ParseEnvelope(oversize); err == nil {
		t.Error("expected oversize envelope parse to fail")
	}

	// Message type direction sets include every contract type.
	centerTypes := []string{TypeHello, TypePolicySnapshot, TypeBan, TypeUnban, TypeAck, TypeDryrun, TypePing, TypeAgentUpdate, TypeLogSources}
	for _, typ := range centerTypes {
		if !IsCenterToAgentType(typ) {
			t.Errorf("center->agent type %q not registered", typ)
		}
	}
	agentTypes := []string{TypeHello, TypeEvent, TypeDecision, TypeReportState, TypeSyncDone, TypeAck, TypeDryrunResult}
	for _, typ := range agentTypes {
		if !IsAgentToCenterType(typ) {
			t.Errorf("agent->center type %q not registered", typ)
		}
	}
	if IsAgentToCenterType(TypeBan) || IsCenterToAgentType(TypeSyncDone) || IsAgentToCenterType(TypeLogSources) {
		t.Error("direction-specific types misclassified")
	}
}

func TestEnvelopeAckBidirectional(t *testing.T) {
	// agent -> center ack, success.
	ack := Ack{MessageID: "m-100", OK: true}
	if err := ack.Validate(); err != nil {
		t.Fatalf("valid success ack: %v", err)
	}
	data, err := json.Marshal(ack)
	if err != nil {
		t.Fatalf("marshal ack: %v", err)
	}
	if bytes.Contains(data, []byte("error_code")) {
		t.Errorf("success ack should omit error_code: %s", data)
	}
	agentEnv := validEnvelope(t, TypeAck, ack)
	if err := agentEnv.Validate(); err != nil {
		t.Fatalf("agent ack envelope: %v", err)
	}
	if !IsAgentToCenterType(agentEnv.Type) || !IsCenterToAgentType(agentEnv.Type) {
		t.Error("ack type must be valid in both directions")
	}

	// center -> agent ack, failure with fixed error code.
	failAck := Ack{MessageID: "m-101", OK: false, ErrorCode: ErrCodeValidationError}
	if err := failAck.Validate(); err != nil {
		t.Fatalf("valid failure ack: %v", err)
	}
	centerEnv, err := NewEnvelope(TypeAck, "m-102", "srv-9", 1_700_000_000_100, failAck)
	if err != nil {
		t.Fatalf("center ack envelope: %v", err)
	}
	var roundTrip Ack
	if err := centerEnv.DecodePayload(&roundTrip); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	if roundTrip != failAck {
		t.Fatalf("ack round trip = %+v, want %+v", roundTrip, failAck)
	}

	// Retryable ack error codes are accepted.
	for _, code := range []string{ErrCodeInternal, ErrCodeSQLiteBusy, ErrCodeForbidden, ErrCodeConflict} {
		if err := (Ack{MessageID: "m", OK: false, ErrorCode: code}).Validate(); err != nil {
			t.Errorf("ack error code %s should be valid: %v", code, err)
		}
	}

	invalidAcks := []Ack{
		{MessageID: "", OK: true},
		{MessageID: "m", OK: false},
		{MessageID: "m", OK: false, ErrorCode: "NOT_A_CODE"},
		{MessageID: "m", OK: true, ErrorCode: ErrCodeInternal},
	}
	for i, ack := range invalidAcks {
		if err := ack.Validate(); err == nil {
			t.Errorf("invalid ack case %d should fail: %+v", i, ack)
		}
	}
}

func TestEnvelopeErrorCodes(t *testing.T) {
	valid := []string{
		ErrCodeUnauthenticated,
		ErrCodeCSRFInvalid,
		ErrCodeCaptchaInvalid,
		ErrCodeCurrentPasswordInvalid,
		ErrCodeForbidden,
		ErrCodeValidationError,
		ErrCodeNotFound,
		ErrCodeConflict,
		ErrCodeWhitelistProtected,
		ErrCodeLLMNotConfigured,
		ErrCodeLLMError,
		ErrCodeAgentOffline,
		ErrCodeEnrollTokenInvalid,
		ErrCodeEnrollTokenExpired,
		ErrCodeEnrollTokenUsed,
		ErrCodeAgentAuthFailed,
		ErrCodeDownloadNotBuilt,
		ErrCodeUpdateNotAvailable,
		ErrCodeUpdateInProgress,
		ErrCodeUpdateFailed,
		ErrCodeLogSourcesUnsupported,
		ErrCodeInternal,
		ErrCodeSQLiteBusy,
	}
	for _, code := range valid {
		if !IsValidErrorCode(code) {
			t.Errorf("error code %q should be valid", code)
		}
	}
	for _, code := range []string{"", "UNKNOWN", "unauthenticated"} {
		if IsValidErrorCode(code) {
			t.Errorf("error code %q should be invalid", code)
		}
	}
	resp := ErrorResponse{Error: ErrorDetail{Code: ErrCodeValidationError, Message: "bad input"}}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal error response: %v", err)
	}
	want := `{"error":{"code":"VALIDATION_ERROR","message":"bad input"}}`
	if string(data) != want {
		t.Errorf("error response JSON = %s, want %s", data, want)
	}
}

func TestEnvelopeRandomID(t *testing.T) {
	seen := make(map[string]struct{}, 100)
	for i := 0; i < 100; i++ {
		id := NewID()
		if len(id) != 32 {
			t.Fatalf("NewID length = %d, want 32", len(id))
		}
		for _, r := range id {
			if !strings.ContainsRune("0123456789abcdef", r) {
				t.Fatalf("NewID %q contains non-hex character %q", id, r)
			}
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("NewID produced duplicate %q", id)
		}
		seen[id] = struct{}{}
	}
	if NowMS() <= 0 {
		t.Error("NowMS should return a positive timestamp")
	}
}

func TestRuleValidation(t *testing.T) {
	rule := validRule()
	if err := rule.Validate(); err != nil {
		t.Fatalf("valid rule: %v", err)
	}
	data, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("marshal rule: %v", err)
	}
	for _, field := range []string{`"window_seconds"`, `"ban_seconds"`, `"max_bans_per_minute"`, `"conditions"`} {
		if !bytes.Contains(data, []byte(field)) {
			t.Errorf("rule JSON missing %s: %s", field, data)
		}
	}
	var roundTrip Rule
	if err := json.Unmarshal(data, &roundTrip); err != nil {
		t.Fatalf("unmarshal rule: %v", err)
	}
	if err := roundTrip.Validate(); err != nil {
		t.Fatalf("round-tripped rule invalid: %v", err)
	}

	// All operators are accepted.
	for _, op := range []string{OperatorEq, OperatorNe, OperatorIn, OperatorGte, OperatorLte} {
		r := validRule()
		r.Conditions = []Condition{{Field: "f", Operator: op, Value: "a,b"}}
		if err := r.Validate(); err != nil {
			t.Errorf("operator %q should be valid: %v", op, err)
		}
	}

	// Scope validation is accepted on local/global and rejected elsewhere.
	for _, scope := range []string{ScopeLocal, ScopeGlobal} {
		r := validRule()
		r.Scope = scope
		if err := r.Validate(); err != nil {
			t.Errorf("scope %q should be valid: %v", scope, err)
		}
	}
	if err := ValidateScope("tenant"); err == nil {
		t.Error("invalid scope should fail")
	}

	invalid := []struct {
		name string
		mod  func(*Rule)
	}{
		{"empty id", func(r *Rule) { r.ID = "" }},
		{"empty name", func(r *Rule) { r.Name = "" }},
		{"negative version", func(r *Rule) { r.Version = -1 }},
		{"bad parser", func(r *Rule) { r.Parser = "apache" }},
		{"empty conditions", func(r *Rule) { r.Conditions = nil }},
		{"empty condition field", func(r *Rule) { r.Conditions[0].Field = "" }},
		{"bad operator", func(r *Rule) { r.Conditions[0].Operator = "contains" }},
		{"empty condition value", func(r *Rule) { r.Conditions[0].Value = "" }},
		{"bad in list", func(r *Rule) { r.Conditions[1].Value = "root,,admin" }},
		{"trailing comma in list", func(r *Rule) { r.Conditions[1].Value = "root," }},
		{"zero threshold", func(r *Rule) { r.Threshold = 0 }},
		{"negative threshold", func(r *Rule) { r.Threshold = -2 }},
		{"zero window", func(r *Rule) { r.WindowSeconds = 0 }},
		{"zero ban seconds", func(r *Rule) { r.BanSeconds = 0 }},
		{"bad scope", func(r *Rule) { r.Scope = "cluster" }},
		{"zero max bans", func(r *Rule) { r.MaxBansPerMinute = 0 }},
	}
	for _, tc := range invalid {
		r := validRule()
		tc.mod(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("rule with %s should be invalid", tc.name)
		}
	}

	// Decision validation and manual ban bounds.
	now := int64(1_700_000_000_000)
	decision := Decision{
		ID:              "dec-1",
		Scope:           ScopeGlobal,
		IP:              "203.0.113.9",
		Action:          ActionBan,
		Reason:          "manual ban",
		DurationSeconds: DefaultManualBanSeconds,
		ExpiresAt:       now + DefaultManualBanSeconds*1000,
		Status:          StatusActive,
		Source:          SourceCenter,
		CreatedBy:       "admin",
		CreatedAt:       now,
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("valid decision: %v", err)
	}
	if decision.Source != SourceCenter {
		t.Fatal("unexpected source")
	}
	agentDecision := decision
	agentDecision.Source = SourceAgentRule
	agentDecision.CreatedBy = "agent"
	if err := agentDecision.Validate(); err != nil {
		t.Fatalf("agent_rule decision should be valid: %v", err)
	}
	badDecisions := []Decision{
		func() Decision { d := decision; d.Source = "human"; return d }(),
		func() Decision { d := decision; d.Status = "pending"; return d }(),
		func() Decision { d := decision; d.DurationSeconds = 0; return d }(),
		func() Decision { d := decision; d.ExpiresAt = 0; return d }(),
		func() Decision { d := decision; d.ExpiresAt = d.CreatedAt; return d }(),
		func() Decision { d := decision; d.CreatedAt = 0; return d }(),
		func() Decision { d := decision; d.Action = ActionPause; return d }(),
		func() Decision { d := decision; d.CreatedBy = ""; return d }(),
		func() Decision { d := decision; d.IP = "not-an-ip"; return d }(),
	}
	for i, d := range badDecisions {
		if err := d.Validate(); err == nil {
			t.Errorf("invalid decision case %d should fail: %+v", i, d)
		}
	}

	if err := ValidateManualBanDuration(MinManualBanSeconds); err != nil {
		t.Errorf("min manual ban duration rejected: %v", err)
	}
	if err := ValidateManualBanDuration(MaxManualBanSeconds); err != nil {
		t.Errorf("max manual ban duration rejected: %v", err)
	}
	if err := ValidateManualBanDuration(MinManualBanSeconds - 1); err == nil {
		t.Error("duration below minimum should fail")
	}
	if err := ValidateManualBanDuration(MaxManualBanSeconds + 1); err == nil {
		t.Error("duration above maximum should fail")
	}
	if got := NormalizeManualBanDuration(0); got != DefaultManualBanSeconds {
		t.Errorf("NormalizeManualBanDuration(0) = %d, want %d", got, DefaultManualBanSeconds)
	}
	if got := NormalizeManualBanDuration(120); got != 120 {
		t.Errorf("NormalizeManualBanDuration(120) = %d, want 120", got)
	}

	// Other payload validation.
	ban := Ban{
		DecisionID:      "dec-1",
		IP:              "203.0.113.9",
		Scope:           ScopeGlobal,
		Reason:          "manual ban",
		DurationSeconds: 3600,
		ExpiresAt:       now + 3600*1000,
	}
	if err := ban.Validate(); err != nil {
		t.Fatalf("valid ban: %v", err)
	}
	badBan := ban
	badBan.ExpiresAt = 0
	if err := badBan.Validate(); err == nil {
		t.Error("ban without expires_at should fail")
	}
	unban := Unban{DecisionID: "dec-1", IP: "203.0.113.9", Reason: "manual unban"}
	if err := unban.Validate(); err != nil {
		t.Fatalf("valid unban: %v", err)
	}
	report := DecisionReport{
		DecisionID: "dec-1",
		IP:         "203.0.113.9",
		Action:     ActionBan,
		State:      StateApplied,
		Reason:     "rule matched",
		TS:         now,
	}
	if err := report.Validate(); err != nil {
		t.Fatalf("valid decision report: %v", err)
	}
	for _, state := range []string{StateApplied, StateRejectedWhitelist, StateExpired, StateRemoved} {
		r := report
		r.State = state
		if err := r.Validate(); err != nil {
			t.Errorf("decision state %q should be valid: %v", state, err)
		}
	}
	badReport := report
	badReport.State = "bogus"
	if err := badReport.Validate(); err == nil {
		t.Error("invalid decision report state should fail")
	}
	state := ReportState{
		Online:       true,
		Version:      "1.0.0",
		Hostname:     "web-01",
		EnforcerMode: EnforcerNftables,
		ActiveBans:   []string{"203.0.113.9", "2001:db8::1"},
		PausedRules:  []string{"rule-1"},
		QueueDepth:   2,
	}
	if err := state.Validate(); err != nil {
		t.Fatalf("valid report_state: %v", err)
	}
	for _, mode := range []string{EnforcerNftables, EnforcerNftJSON, EnforcerMemory} {
		s := state
		s.EnforcerMode = mode
		if err := s.Validate(); err != nil {
			t.Errorf("enforcer mode %q should be valid: %v", mode, err)
		}
	}
	badState := state
	badState.EnforcerMode = "iptables"
	if err := badState.Validate(); err == nil {
		t.Error("invalid enforcer mode should fail")
	}
	badState = state
	badState.ActiveBans = []string{"bad-ip"}
	if err := badState.Validate(); err == nil {
		t.Error("invalid active ban IP should fail")
	}
	if err := (SyncDone{QueueDepth: 0}).Validate(); err != nil {
		t.Fatalf("valid sync_done: %v", err)
	}
	if err := (SyncDone{QueueDepth: -1}).Validate(); err == nil {
		t.Error("negative sync_done queue_depth should fail")
	}

	agentHello := AgentHello{Hostname: "web-01", Version: "1.0.0", OS: "linux", Arch: "amd64", EnforcerMode: EnforcerMemory}
	if err := agentHello.Validate(); err != nil {
		t.Fatalf("valid agent hello: %v", err)
	}
	if err := (CenterHello{ServerID: "srv-1", CenterTime: now, HeartbeatIntervalSeconds: HeartbeatIntervalSeconds}).Validate(); err != nil {
		t.Fatalf("valid center hello: %v", err)
	}
	if err := (CenterHello{ServerID: "", CenterTime: now, HeartbeatIntervalSeconds: 15}).Validate(); err == nil {
		t.Error("center hello without server_id should fail")
	}

	snapshot := PolicySnapshot{
		Revision:                7,
		GeneratedAt:             now,
		Rules:                   []Rule{rule},
		GlobalWhitelist:         []string{"192.0.2.10", "2001:db8::/32"},
		ActiveCenterDecisionIDs: []string{"dec-1", "dec-2"},
	}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("valid policy snapshot: %v", err)
	}
	badSnapshot := snapshot
	badSnapshot.Rules = []Rule{rule, rule}
	if err := badSnapshot.Validate(); err == nil {
		t.Error("duplicate rule ids in snapshot should fail")
	}
	badSnapshot = snapshot
	badSnapshot.ActiveCenterDecisionIDs = []string{"dec-1", "dec-1"}
	if err := badSnapshot.Validate(); err == nil {
		t.Error("duplicate active decision ids should fail")
	}
	badSnapshot = snapshot
	badSnapshot.GlobalWhitelist = []string{"not-a-cidr"}
	if err := badSnapshot.Validate(); err == nil {
		t.Error("invalid whitelist entry should fail")
	}

	dryrun := DryrunRequest{RequestID: "req-1", DraftID: "draft-1", Rule: rule, MaxLines: MaxDryrunLines}
	if err := dryrun.Validate(); err != nil {
		t.Fatalf("valid dryrun: %v", err)
	}
	badDryrun := dryrun
	badDryrun.MaxLines = MaxDryrunLines + 1
	if err := badDryrun.Validate(); err == nil {
		t.Error("dryrun max_lines over limit should fail")
	}
	badDryrun.MaxLines = 0
	if err := badDryrun.Validate(); err == nil {
		t.Error("dryrun max_lines zero should fail")
	}
	result := DryrunResult{
		RequestID:    "req-1",
		DraftID:      "draft-1",
		ScannedLines: 100,
		MatchCount:   2,
		SampleIPs:    []string{"203.0.113.9"},
		Samples:      []Evidence{{TS: now, Line: "Failed password for root", Fields: map[string]string{"user": "root"}}},
	}
	if err := result.Validate(); err != nil {
		t.Fatalf("valid dryrun_result: %v", err)
	}
	badResult := result
	badResult.SampleIPs = []string{"nope"}
	if err := badResult.Validate(); err == nil {
		t.Error("dryrun_result with invalid sample IP should fail")
	}
}

func TestRuleValidationRuleMatchEvent(t *testing.T) {
	ts := int64(1_700_000_000_000)
	event := Event{
		ID:         "evt-1",
		ServerID:   "srv-1",
		TS:         ts,
		Kind:       KindRuleMatch,
		RuleID:     "rule-1",
		IP:         "203.0.113.9",
		Scope:      ScopeGlobal,
		Action:     ActionBan,
		Reason:     "ssh bruteforce",
		DecisionID: "dec-1",
		BanSeconds: 600,
		ExpiresAt:  ts + 600*1000,
		Evidence: []Evidence{
			{TS: ts, Line: "Failed password for root from 203.0.113.9", Fields: map[string]string{"user": "root"}},
		},
	}
	if err := event.Validate(); err != nil {
		t.Fatalf("valid rule_match event: %v", err)
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	for _, field := range []string{`"decision_id"`, `"ban_seconds"`, `"expires_at"`, `"kind":"rule_match"`} {
		if !bytes.Contains(data, []byte(field)) {
			t.Errorf("event JSON missing %s: %s", field, data)
		}
	}

	invalid := []struct {
		name string
		mod  func(*Event)
	}{
		{"missing decision_id", func(e *Event) { e.DecisionID = "" }},
		{"zero ban_seconds", func(e *Event) { e.BanSeconds = 0 }},
		{"negative ban_seconds", func(e *Event) { e.BanSeconds = -1 }},
		{"missing expires_at", func(e *Event) { e.ExpiresAt = 0 }},
		{"expires_at mismatch", func(e *Event) { e.ExpiresAt += 1 }},
		{"expires_at does not include ts", func(e *Event) { e.ExpiresAt = int64(e.BanSeconds) * 1000 }},
	}
	for _, tc := range invalid {
		e := event
		tc.mod(&e)
		if err := e.Validate(); err == nil {
			t.Errorf("rule_match event with %s should be invalid", tc.name)
		}
	}

	// rule_match only requires extra fields when action is ban.
	unbanMatch := event
	unbanMatch.Action = ActionUnban
	unbanMatch.DecisionID = ""
	unbanMatch.BanSeconds = 0
	unbanMatch.ExpiresAt = 0
	if err := unbanMatch.Validate(); err != nil {
		t.Errorf("rule_match unban should not require ban fields: %v", err)
	}

	// Every fixed event kind is accepted, including ban_removed.
	for _, kind := range []string{
		KindRuleMatch, KindBanApplied, KindBanExpired, KindBanRemoved,
		KindBanRejectedWhitelist, KindCircuitBreaker,
	} {
		e := event
		e.Kind = kind
		e.Action = ActionBan
		if kind == KindCircuitBreaker {
			e.Action = ActionPause
		}
		if err := e.Validate(); err != nil {
			t.Errorf("event kind %q should be valid: %v", kind, err)
		}
	}
	pauseEvent := event
	pauseEvent.Kind = KindCircuitBreaker
	pauseEvent.Action = ActionPause
	pauseEvent.DecisionID = ""
	pauseEvent.BanSeconds = 0
	pauseEvent.ExpiresAt = 0
	if err := pauseEvent.Validate(); err != nil {
		t.Fatalf("circuit_breaker pause event: %v", err)
	}

	badCases := []struct {
		name string
		mod  func(*Event)
	}{
		{"bad kind", func(e *Event) { e.Kind = "ban_unknown" }},
		{"bad ip", func(e *Event) { e.IP = "999.1.1.1" }},
		{"bad scope", func(e *Event) { e.Scope = "tenant" }},
		{"bad action", func(e *Event) { e.Action = "drop" }},
		{"missing id", func(e *Event) { e.ID = "" }},
		{"missing server_id", func(e *Event) { e.ServerID = "" }},
		{"zero ts", func(e *Event) { e.TS = 0 }},
		{"empty reason", func(e *Event) { e.Reason = "" }},
		{"too many evidence", func(e *Event) {
			e.Evidence = []Evidence{{Line: "a"}, {Line: "b"}, {Line: "c"}, {Line: "d"}}
		}},
		{"oversize evidence line", func(e *Event) {
			e.Evidence = []Evidence{{Line: strings.Repeat("x", MaxEvidenceLineBytes+1)}}
		}},
	}
	for _, tc := range badCases {
		e := event
		tc.mod(&e)
		if err := e.Validate(); err == nil {
			t.Errorf("event with %s should be invalid", tc.name)
		}
	}
}

func TestWhitelistMatch(t *testing.T) {
	validIPs := []string{"127.0.0.1", "0.0.0.0", "192.168.1.20", "203.0.113.9", "::1", "2001:db8::1", "::ffff:192.168.1.5"}
	for _, ip := range validIPs {
		if err := ValidateIP(ip); err != nil {
			t.Errorf("ValidateIP(%q) failed: %v", ip, err)
		}
	}
	invalidIPs := []string{"", "localhost", "192.168.1", "256.1.1.1", "192.168.1.1/24", " 192.168.1.1", "192.168.1.1 ", "fe80::1%eth0", "not-an-ip"}
	for _, ip := range invalidIPs {
		if err := ValidateIP(ip); err == nil {
			t.Errorf("ValidateIP(%q) should fail", ip)
		}
		if _, err := ParseIP(ip); err == nil {
			t.Errorf("ParseIP(%q) should fail", ip)
		}
	}

	validCIDRs := []string{"10.0.0.0/8", "192.168.1.0/24", "192.168.1.5/24", "203.0.113.9/32", "2001:db8::/32", "::1/128", "0.0.0.0/0"}
	for _, cidr := range validCIDRs {
		if err := ValidateCIDR(cidr); err != nil {
			t.Errorf("ValidateCIDR(%q) failed: %v", cidr, err)
		}
		if err := ValidateIPOrCIDR(cidr); err != nil {
			t.Errorf("ValidateIPOrCIDR(%q) failed: %v", cidr, err)
		}
	}
	invalidCIDRs := []string{"", "10.0.0.256/24", "10.0.0.0/33", "192.168.1.1/-1", "2001:db8::/129", "10.0.0.0/", "bad/24"}
	for _, cidr := range invalidCIDRs {
		if err := ValidateCIDR(cidr); err == nil {
			t.Errorf("ValidateCIDR(%q) should fail", cidr)
		}
		if err := ValidateIPOrCIDR(cidr); err == nil {
			t.Errorf("ValidateIPOrCIDR(%q) should fail", cidr)
		}
	}
	if err := ValidateWhitelist([]string{"127.0.0.1", "10.0.0.0/8", "2001:db8::/32"}); err != nil {
		t.Errorf("valid whitelist failed: %v", err)
	}
	if err := ValidateWhitelist([]string{"10.0.0.0/8", "bogus"}); err == nil {
		t.Error("invalid whitelist entry should fail")
	}

	entries := []string{"127.0.0.1", "10.0.0.0/8", "192.168.1.5/24", "2001:db8::/32", "198.51.100.7"}
	matchCases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.2", false},
		{"10.1.2.3", true},
		{"10.255.255.255", true},
		{"11.0.0.1", false},
		{"192.168.1.99", true},
		{"192.168.2.1", false},
		{"2001:db8::abcd", true},
		{"2001:db9::1", false},
		{"198.51.100.7", true},
		{"198.51.100.8", false},
		{"::ffff:10.1.2.3", true},
	}
	for _, tc := range matchCases {
		got, err := WhitelistMatch(tc.ip, entries)
		if err != nil {
			t.Errorf("WhitelistMatch(%q): %v", tc.ip, err)
			continue
		}
		if got != tc.want {
			t.Errorf("WhitelistMatch(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if ok, err := WhitelistMatch("203.0.113.1", nil); err != nil || ok {
		t.Errorf("empty whitelist should not match: ok=%v err=%v", ok, err)
	}
	if _, err := WhitelistMatch("not-an-ip", entries); err == nil {
		t.Error("WhitelistMatch with invalid ip should fail")
	}
	if _, err := WhitelistMatch("10.0.0.1", []string{"bad-entry"}); err == nil {
		t.Error("WhitelistMatch with malformed entry should fail")
	}
	if _, err := WhitelistMatch("10.0.0.1", []string{"10.0.0.0/99"}); err == nil {
		t.Error("WhitelistMatch with malformed CIDR entry should fail")
	}

	// Loopback is always protected in IsProtectedIP.
	for _, ip := range []string{"127.0.0.1", "127.9.9.9", "::1"} {
		if !IsLoopbackIP(ip) {
			t.Errorf("IsLoopbackIP(%q) = false, want true", ip)
		}
		ok, err := IsProtectedIP(ip, nil)
		if err != nil || !ok {
			t.Errorf("IsProtectedIP(%q, nil) = %v, %v; want true", ip, ok, err)
		}
	}
	if IsLoopbackIP("8.8.8.8") || IsLoopbackIP("bad") {
		t.Error("non-loopback or invalid IP misreported as loopback")
	}
	if ok, err := IsProtectedIP("8.8.8.8", nil); err != nil || ok {
		t.Errorf("public IP without whitelist should not be protected: %v, %v", ok, err)
	}
	if ok, err := IsProtectedIP("8.8.8.8", []string{"8.8.8.0/24"}); err != nil || !ok {
		t.Errorf("whitelisted IP should be protected: %v, %v", ok, err)
	}
	if _, err := IsProtectedIP("bad", entries); err == nil {
		t.Error("IsProtectedIP with invalid ip should fail")
	}
}

func TestEvidenceTruncate(t *testing.T) {
	short := "Failed password for root"
	if got := TruncateEvidenceLine(short); got != short {
		t.Errorf("short line changed: %q", got)
	}

	exact := strings.Repeat("a", MaxEvidenceLineBytes)
	if got := TruncateEvidenceLine(exact); got != exact {
		t.Errorf("exactly max line changed length %d", len(got))
	}

	long := strings.Repeat("b", MaxEvidenceLineBytes+100)
	got := TruncateEvidenceLine(long)
	if len(got) != MaxEvidenceLineBytes {
		t.Errorf("truncated ASCII length = %d, want %d", len(got), MaxEvidenceLineBytes)
	}
	if got != long[:MaxEvidenceLineBytes] {
		t.Error("truncated ASCII content mismatch")
	}

	// Multi-byte rune crossing the 512-byte boundary must not be split.
	utf8Line := strings.Repeat("a", MaxEvidenceLineBytes-1) + "中文"
	got = TruncateEvidenceLine(utf8Line)
	if len(got) > MaxEvidenceLineBytes {
		t.Errorf("UTF-8 truncated length = %d, exceeds %d", len(got), MaxEvidenceLineBytes)
	}
	if !utf8.ValidString(got) {
		t.Errorf("UTF-8 truncated line is not valid UTF-8: %q", got)
	}
	if len(got) != MaxEvidenceLineBytes-1 {
		t.Errorf("UTF-8 truncated length = %d, want %d", len(got), MaxEvidenceLineBytes-1)
	}

	// Invalid UTF-8 input is sanitized.
	invalid := "ok\xff" + strings.Repeat("z", MaxEvidenceLineBytes)
	got = TruncateEvidenceLine(invalid)
	if !utf8.ValidString(got) {
		t.Error("sanitized line is not valid UTF-8")
	}
	if len(got) > MaxEvidenceLineBytes {
		t.Errorf("sanitized length = %d, exceeds %d", len(got), MaxEvidenceLineBytes)
	}

	fields := map[string]string{"user": "root"}
	input := []Evidence{
		{TS: 1, Line: strings.Repeat("1", 600), Fields: fields},
		{TS: 2, Line: "two"},
		{TS: 3, Line: "three"},
		{TS: 4, Line: "four"},
	}
	out := TruncateEvidence(input)
	if len(out) != MaxEvidenceCount {
		t.Fatalf("TruncateEvidence length = %d, want %d", len(out), MaxEvidenceCount)
	}
	for i, ev := range out {
		if len(ev.Line) > MaxEvidenceLineBytes {
			t.Errorf("evidence %d line length = %d, exceeds %d", i, len(ev.Line), MaxEvidenceLineBytes)
		}
	}
	if len(input[0].Line) != 600 {
		t.Error("TruncateEvidence modified input line")
	}
	out[0].Fields["user"] = "changed"
	if input[0].Fields["user"] != "root" {
		t.Error("TruncateEvidence did not copy fields map")
	}
	if TruncateEvidence(nil) != nil {
		t.Error("TruncateEvidence(nil) should return nil")
	}

	// Evidence validation enforces both limits.
	ev := Evidence{TS: 1, Line: strings.Repeat("x", MaxEvidenceLineBytes)}
	if err := ev.Validate(); err != nil {
		t.Errorf("evidence at limit should be valid: %v", err)
	}
	ev.Line += "x"
	if err := ev.Validate(); err == nil {
		t.Error("evidence over limit should be invalid")
	}
}

func TestValidateHTTPBaseURL(t *testing.T) {
	valid := []string{
		"http://example.com",
		"https://api.example.com/v1",
		"http://127.0.0.1:11434/v1",
		"http://user@example.com/v1",
	}
	for _, raw := range valid {
		if err := ValidateHTTPBaseURL(raw); err != nil {
			t.Errorf("ValidateHTTPBaseURL(%q) = %v, want nil", raw, err)
		}
	}
	invalid := []string{
		"", "ftp://example.com/v1", "https://", "https:///example.com/v1",
		"http:example.com", "http:/example.com", "http://user@:80",
		"http://example.com:99999", "https://bad url/v1",
	}
	for _, raw := range invalid {
		if err := ValidateHTTPBaseURL(raw); err == nil {
			t.Errorf("ValidateHTTPBaseURL(%q) = nil, want error", raw)
		}
	}
}

func TestValidateHTTPBaseURLEdgeAuthorities(t *testing.T) {
	invalid := []string{
		"http://example.com:0/v1",
		"http://999.999.999.999/v1",
		`https://api.example.com\@evil.com/v1`,
	}
	for _, raw := range invalid {
		if err := ValidateHTTPBaseURL(raw); err == nil {
			t.Errorf("ValidateHTTPBaseURL(%q) = nil, want error", raw)
		}
	}
}

func TestValidateHTTPBaseURLExtraEdgeCases(t *testing.T) {
	invalid := []string{
		"https://api.example.com/\u0085v1",
		"https://api.example.com/%zz",
		"https://api.example.com/%",
		"http://127.0.0.1./v1",
		"http://[fe80::1%25eth0]/v1",
		"https://api.example.com:00000000001/v1",
	}
	for _, raw := range invalid {
		if err := ValidateHTTPBaseURL(raw); err == nil {
			t.Errorf("ValidateHTTPBaseURL(%q) = nil, want error", raw)
		}
	}
}

func TestValidateHTTPBaseURLRejectsQueryFragmentAndEmptyPort(t *testing.T) {
	for _, raw := range []string{
		"https://api.example.com/v1?api-version=1",
		"https://api.example.com/v1#frag",
		"http://example.com:/",
		"http://[::1]:/",
	} {
		if err := ValidateHTTPBaseURL(raw); err == nil {
			t.Errorf("ValidateHTTPBaseURL(%q) = nil, want error", raw)
		}
	}
}
