// Package protocol defines the shared wire types, constants, and validation
// helpers used by fugare-center and fugare-agent.
package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	// MaxMessageSize is the maximum size of a single WebSocket message (1 MiB).
	MaxMessageSize = 1 << 20
	// MaxEvidenceCount is the maximum number of evidence entries on an event.
	MaxEvidenceCount = 3
	// MaxEvidenceLineBytes is the maximum length in bytes of one evidence line.
	MaxEvidenceLineBytes = 512
	// MaxDryrunLines is the maximum number of log lines a dryrun may scan.
	MaxDryrunLines = 5000

	// DefaultManualBanSeconds is the default duration for a manual ban (1 hour).
	DefaultManualBanSeconds = 3600
	// MinManualBanSeconds is the minimum duration for a manual ban.
	MinManualBanSeconds = 60
	// MaxManualBanSeconds is the maximum duration for a manual ban (30 days).
	MaxManualBanSeconds = 2592000

	// DefaultDryrunTimeout bounds a dryrun request when the caller passes a
	// non-positive timeout.
	DefaultDryrunTimeout = 30 * time.Second

	// HeartbeatIntervalSeconds is the default agent heartbeat interval.
	HeartbeatIntervalSeconds = 15
)

// Message types carried in Envelope.Type.
const (
	TypeHello             = "hello"
	TypePolicySnapshot    = "policy_snapshot"
	TypeBan               = "ban"
	TypeUnban             = "unban"
	TypeAck               = "ack"
	TypeDryrun            = "dryrun"
	TypePing              = "ping"
	TypeEvent             = "event"
	TypeDecision          = "decision"
	TypeReportState       = "report_state"
	TypeSyncDone          = "sync_done"
	TypeDryrunResult      = "dryrun_result"
	TypeAgentUpdate       = "agent_update"
	TypeAgentUpdateResult = "agent_update_result"
	TypeLogSources        = "log_sources"
)

var centerToAgentTypes = map[string]struct{}{
	TypeHello:          {},
	TypePolicySnapshot: {},
	TypeBan:            {},
	TypeUnban:          {},
	TypeAck:            {},
	TypeDryrun:         {},
	TypePing:           {},
	TypeAgentUpdate:    {},
	TypeLogSources:     {},
}

var agentToCenterTypes = map[string]struct{}{
	TypeHello:             {},
	TypeEvent:             {},
	TypeDecision:          {},
	TypeReportState:       {},
	TypeSyncDone:          {},
	TypeAck:               {},
	TypeDryrunResult:      {},
	TypeAgentUpdateResult: {},
}

func IsCenterToAgentType(t string) bool {
	_, ok := centerToAgentTypes[t]
	return ok
}

func IsAgentToCenterType(t string) bool {
	_, ok := agentToCenterTypes[t]
	return ok
}

func IsKnownMessageType(t string) bool {
	return IsCenterToAgentType(t) || IsAgentToCenterType(t)
}

// Fixed error codes used by HTTP responses and ack payloads.
const (
	ErrCodeUnauthenticated        = "UNAUTHENTICATED"
	ErrCodeCSRFInvalid            = "CSRF_INVALID"
	ErrCodeCaptchaInvalid         = "CAPTCHA_INVALID"
	ErrCodeCurrentPasswordInvalid = "CURRENT_PASSWORD_INVALID"
	ErrCodeForbidden              = "FORBIDDEN"
	ErrCodeValidationError        = "VALIDATION_ERROR"
	ErrCodeNotFound               = "NOT_FOUND"
	ErrCodeConflict               = "CONFLICT"
	ErrCodeWhitelistProtected     = "WHITELIST_PROTECTED"
	ErrCodeLLMNotConfigured       = "LLM_NOT_CONFIGURED"
	ErrCodeLLMError               = "LLM_ERROR"
	ErrCodeAgentOffline           = "AGENT_OFFLINE"
	ErrCodeEnrollTokenInvalid     = "ENROLL_TOKEN_INVALID"
	ErrCodeEnrollTokenExpired     = "ENROLL_TOKEN_EXPIRED"
	ErrCodeEnrollTokenUsed        = "ENROLL_TOKEN_USED"
	ErrCodeAgentAuthFailed        = "AGENT_AUTH_FAILED"
	ErrCodeDownloadNotBuilt       = "DOWNLOAD_NOT_BUILT"
	ErrCodeUpdateNotAvailable     = "UPDATE_NOT_AVAILABLE"
	ErrCodeUpdateInProgress       = "UPDATE_IN_PROGRESS"
	ErrCodeUpdateFailed           = "UPDATE_FAILED"
	ErrCodeLogSourcesUnsupported  = "LOG_SOURCES_UNSUPPORTED"
	ErrCodeMethodNotAllowed       = "METHOD_NOT_ALLOWED"

	// Retryable/internal ack error codes.
	ErrCodeInternal   = "INTERNAL"
	ErrCodeSQLiteBusy = "SQLITE_BUSY"
)

var validErrorCodes = map[string]struct{}{
	ErrCodeUnauthenticated:        {},
	ErrCodeCSRFInvalid:            {},
	ErrCodeCaptchaInvalid:         {},
	ErrCodeCurrentPasswordInvalid: {},
	ErrCodeForbidden:              {},
	ErrCodeValidationError:        {},
	ErrCodeNotFound:               {},
	ErrCodeConflict:               {},
	ErrCodeWhitelistProtected:     {},
	ErrCodeLLMNotConfigured:       {},
	ErrCodeLLMError:               {},
	ErrCodeAgentOffline:           {},
	ErrCodeEnrollTokenInvalid:     {},
	ErrCodeEnrollTokenExpired:     {},
	ErrCodeEnrollTokenUsed:        {},
	ErrCodeAgentAuthFailed:        {},
	ErrCodeDownloadNotBuilt:       {},
	ErrCodeUpdateNotAvailable:     {},
	ErrCodeUpdateInProgress:       {},
	ErrCodeUpdateFailed:           {},
	ErrCodeLogSourcesUnsupported:  {},
	ErrCodeMethodNotAllowed:       {},
	ErrCodeInternal:               {},
	ErrCodeSQLiteBusy:             {},
}

func IsValidErrorCode(code string) bool {
	_, ok := validErrorCodes[code]
	return ok
}

// ErrorDetail is the inner object of the HTTP JSON error format.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse is the HTTP JSON error format:
// {"error":{"code":"...","message":"..."}}.
type ErrorResponse struct {
	Error ErrorDetail `json:"error"`
}

// Envelope is the outer framing of every WebSocket message. All timestamps are
// Unix milliseconds.
type Envelope struct {
	Type     string          `json:"type"`
	ID       string          `json:"id"`
	ServerID string          `json:"server_id,omitempty"`
	TS       int64           `json:"ts"`
	Payload  json.RawMessage `json:"payload"`
}

// NewEnvelope marshals payload into an Envelope and validates it.
func NewEnvelope(typ, id, serverID string, ts int64, payload any) (Envelope, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Envelope{}, err
	}
	env := Envelope{
		Type:     typ,
		ID:       id,
		ServerID: serverID,
		TS:       ts,
		Payload:  raw,
	}
	if err := env.Validate(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// Marshal encodes the envelope as JSON and enforces MaxMessageSize.
func (e Envelope) Marshal() ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxMessageSize {
		return nil, validationErrorf("message size %d exceeds %d bytes", len(data), MaxMessageSize)
	}
	return data, nil
}

// ParseEnvelope decodes and validates a wire envelope.
func ParseEnvelope(data []byte) (Envelope, error) {
	if len(data) > MaxMessageSize {
		return Envelope{}, validationErrorf("message size %d exceeds %d bytes", len(data), MaxMessageSize)
	}
	var env Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return Envelope{}, validationErrorf("invalid envelope JSON: %v", err)
	}
	if err := env.Validate(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// DecodePayload unmarshals the envelope payload into dst.
func (e Envelope) DecodePayload(dst any) error {
	if len(e.Payload) == 0 {
		return validationErrorf("envelope payload is empty")
	}
	if err := json.Unmarshal(e.Payload, dst); err != nil {
		return validationErrorf("invalid payload JSON: %v", err)
	}
	return nil
}

// Ack is the bidirectional acknowledgement payload.
type Ack struct {
	MessageID string `json:"message_id"`
	OK        bool   `json:"ok"`
	ErrorCode string `json:"error_code,omitempty"`
}

// AgentHello is the agent to center hello payload.
type AgentHello struct {
	Hostname     string `json:"hostname"`
	Version      string `json:"version"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	EnforcerMode string `json:"enforcer_mode"`
}

// CenterHello is the center to agent hello payload.
type CenterHello struct {
	ServerID                 string `json:"server_id"`
	CenterTime               int64  `json:"center_time"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

// PolicySnapshot is the center to agent policy payload.
type PolicySnapshot struct {
	Revision                int64    `json:"revision"`
	GeneratedAt             int64    `json:"generated_at"`
	Rules                   []Rule   `json:"rules"`
	GlobalWhitelist         []string `json:"global_whitelist"`
	ActiveCenterDecisionIDs []string `json:"active_center_decision_ids"`
}

// Rule parsers.
const (
	ParserSSHD  = "sshd"
	ParserNginx = "nginx"
)

// Rule condition operators.
const (
	OperatorEq  = "eq"
	OperatorNe  = "ne"
	OperatorIn  = "in"
	OperatorGte = "gte"
	OperatorLte = "lte"
)

// Scopes shared by rules, events, decisions, and bans.
const (
	ScopeLocal  = "local"
	ScopeGlobal = "global"
)

// Condition is one predicate of a Rule.
type Condition struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}

// Rule describes a deterministic detection and ban rule.
type Rule struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	Enabled          bool        `json:"enabled"`
	Version          int         `json:"version"`
	Parser           string      `json:"parser"`
	Conditions       []Condition `json:"conditions"`
	Threshold        int         `json:"threshold"`
	WindowSeconds    int         `json:"window_seconds"`
	BanSeconds       int         `json:"ban_seconds"`
	Scope            string      `json:"scope"`
	MaxBansPerMinute int         `json:"max_bans_per_minute"`
}

// Event kinds.
const (
	KindRuleMatch            = "rule_match"
	KindBanApplied           = "ban_applied"
	KindBanExpired           = "ban_expired"
	KindBanRemoved           = "ban_removed"
	KindBanRejectedWhitelist = "ban_rejected_whitelist"
	KindCircuitBreaker       = "circuit_breaker"
)

// Actions used by events, decisions, and decision reports.
const (
	ActionBan   = "ban"
	ActionUnban = "unban"
	ActionPause = "pause"
)

// Evidence is one log sample attached to an event or dryrun result.
type Evidence struct {
	TS     int64             `json:"ts"`
	Line   string            `json:"line"`
	Fields map[string]string `json:"fields"`
}

// Event is the agent to center event payload. All timestamps are Unix ms.
type Event struct {
	ID         string     `json:"id"`
	ServerID   string     `json:"server_id"`
	TS         int64      `json:"ts"`
	Kind       string     `json:"kind"`
	RuleID     string     `json:"rule_id,omitempty"`
	IP         string     `json:"ip"`
	Scope      string     `json:"scope"`
	Action     string     `json:"action"`
	Reason     string     `json:"reason"`
	DecisionID string     `json:"decision_id,omitempty"`
	BanSeconds int        `json:"ban_seconds,omitempty"`
	ExpiresAt  int64      `json:"expires_at,omitempty"`
	Evidence   []Evidence `json:"evidence,omitempty"`
}

// Decision statuses.
const (
	StatusActive  = "active"
	StatusExpired = "expired"
	StatusRemoved = "removed"
)

// Decision sources.
const (
	SourceAgentRule = "agent_rule"
	SourceCenter    = "center"
)

// Decision is a persisted ban or unban decision.
type Decision struct {
	ID              string `json:"id"`
	Scope           string `json:"scope"`
	ServerID        string `json:"server_id,omitempty"`
	IP              string `json:"ip"`
	Action          string `json:"action"`
	RuleID          string `json:"rule_id,omitempty"`
	Reason          string `json:"reason"`
	DurationSeconds int    `json:"duration_seconds"`
	ExpiresAt       int64  `json:"expires_at"`
	Status          string `json:"status"`
	Source          string `json:"source"`
	CreatedBy       string `json:"created_by"`
	CreatedAt       int64  `json:"created_at"`
}

// Ban is the center to agent ban payload.
type Ban struct {
	DecisionID      string `json:"decision_id"`
	IP              string `json:"ip"`
	Scope           string `json:"scope"`
	RuleID          string `json:"rule_id,omitempty"`
	Reason          string `json:"reason"`
	DurationSeconds int    `json:"duration_seconds"`
	ExpiresAt       int64  `json:"expires_at"`
}

// Unban is the center to agent unban payload.
type Unban struct {
	DecisionID string `json:"decision_id"`
	IP         string `json:"ip"`
	Reason     string `json:"reason"`
}

// Decision report states sent from agent to center.
const (
	StateApplied           = "applied"
	StateRejectedWhitelist = "rejected_whitelist"
	StateExpired           = "expired"
	StateRemoved           = "removed"
)

// DecisionReport is the agent to center decision payload.
type DecisionReport struct {
	DecisionID string `json:"decision_id"`
	IP         string `json:"ip"`
	Action     string `json:"action"`
	State      string `json:"state"`
	Reason     string `json:"reason"`
	TS         int64  `json:"ts"`
}

// Enforcer modes reported by agents.
const (
	EnforcerNftables = "nftables"
	EnforcerNftJSON  = "nft-json"
	EnforcerMemory   = "memory"
)

// Nginx log discovery origins reported by agents.
const (
	NginxLogOriginConfigured = "configured"
	NginxLogOriginConfigFile = "nginx_config"
	NginxLogOriginCommon     = "common"
	NginxLogOriginContainer  = "container"
)

const (
	// MaxReportedNginxLogs bounds the nginx log paths in one report_state.
	MaxReportedNginxLogs = 64
	// MaxNginxLogPathBytes bounds one reported nginx log path.
	MaxNginxLogPathBytes = 1024
)

// NginxLogInfo describes one nginx access log path discovered by an agent.
type NginxLogInfo struct {
	Path          string `json:"path"`
	Format        string `json:"format,omitempty"`
	Origin        string `json:"origin"`
	Tailed        bool   `json:"tailed"`
	Verified      bool   `json:"verified"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
	ModifiedAt    int64  `json:"modified_at,omitempty"`
	SampleMatches int    `json:"sample_matches,omitempty"`
}

// Log source types. Glob patterns use TypeFile with a path containing glob
// metacharacters rather than a separate "glob" type.
const (
	LogSourceTypeFile     = "file"
	LogSourceTypeJournald = "journald"
)

// Log source application statuses reported by agents.
const (
	LogSourcesStatusApplied = "applied"
	LogSourcesStatusFailed  = "failed"
)

const (
	// MaxLogSources bounds the number of sources in one config or status.
	MaxLogSources = 64
	// MaxLogSourceExcludes bounds the exclude entries of one glob source.
	MaxLogSourceExcludes = 64
	// MaxLogSourcePathBytes bounds one source path or exclude pattern.
	MaxLogSourcePathBytes = 1024
	// MaxLogSourceErrorBytes bounds one reported log source error text.
	MaxLogSourceErrorBytes = 512
)

// LogSource describes one file, glob, or journald log source.
type LogSource struct {
	Type    string   `json:"type"`
	Path    string   `json:"path,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
	Unit    string   `json:"unit,omitempty"`
	Format  string   `json:"format,omitempty"`
}

// LogSourcesConfig is the center to agent log source config payload.
type LogSourcesConfig struct {
	Revision int64       `json:"revision"`
	Sources  []LogSource `json:"sources"`
}

// LogSourcesStatus reports the currently effective log sources and the last
// attempted config revision. Managed indicates whether the effective sources
// are controlled by the center; Revision is the last attempted revision
// (0 for local, never-managed sources); Status is applied or failed.
type LogSourcesStatus struct {
	Managed   bool        `json:"managed"`
	Revision  int64       `json:"revision"`
	Status    string      `json:"status"`
	ErrorCode string      `json:"error_code,omitempty"`
	Error     string      `json:"error,omitempty"`
	Sources   []LogSource `json:"sources"`
}

// ReportState is the agent to center periodic state payload.
type ReportState struct {
	Online               bool              `json:"online"`
	Version              string            `json:"version"`
	Hostname             string            `json:"hostname"`
	EnforcerMode         string            `json:"enforcer_mode"`
	ActiveBans           []string          `json:"active_bans"`
	PausedRules          []string          `json:"paused_rules"`
	QueueDepth           int               `json:"queue_depth"`
	NginxLogs            []NginxLogInfo    `json:"nginx_logs"`
	NginxLogsHash        string            `json:"nginx_logs_hash,omitempty"`
	AgentUpdateSupported bool              `json:"agent_update_supported,omitempty"`
	LogSourcesSupported  bool              `json:"log_sources_supported,omitempty"`
	LogSources           *LogSourcesStatus `json:"log_sources,omitempty"`
}

// SyncDone is the agent to center payload sent after queued events are acked.
type SyncDone struct {
	QueueDepth int `json:"queue_depth"`
}

// DryrunRequest is the center to agent dryrun payload.
type DryrunRequest struct {
	RequestID string `json:"request_id"`
	DraftID   string `json:"draft_id"`
	Rule      Rule   `json:"rule"`
	MaxLines  int    `json:"max_lines"`
}

// DryrunResult is the agent to center dryrun result payload.
type DryrunResult struct {
	RequestID    string     `json:"request_id"`
	DraftID      string     `json:"draft_id"`
	ScannedLines int        `json:"scanned_lines"`
	MatchCount   int        `json:"match_count"`
	SampleIPs    []string   `json:"sample_ips"`
	Samples      []Evidence `json:"samples"`
	ErrorCode    string     `json:"error_code,omitempty"`
}

// Agent update statuses reported by agents.
const (
	AgentUpdateStatusUpdated  = "updated"
	AgentUpdateStatusUpToDate = "up_to_date"
	AgentUpdateStatusFailed   = "failed"

	// MaxAgentUpdateMessageBytes bounds the human-readable result message.
	MaxAgentUpdateMessageBytes = 512
)

// AgentUpdateRequest is the center to agent self-update command.
type AgentUpdateRequest struct {
	RequestID string `json:"request_id"`
}

// AgentUpdateResult is the agent to center self-update outcome.
type AgentUpdateResult struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
	Message   string `json:"message,omitempty"`
}

// Ping is the center to agent heartbeat payload.
type Ping struct{}

func NowMS() int64 {
	return time.Now().UnixMilli()
}

// NewID returns a random 128-bit identifier encoded as 32 hex characters.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("protocol: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}
