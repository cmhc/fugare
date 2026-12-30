package application

import (
	"strings"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// Server is the application read model for an enrolled agent host and its
// latest reported state. Its JSON shape matches the existing store view.
type Server struct {
	ID                   string                  `json:"id"`
	Hostname             string                  `json:"hostname"`
	Version              string                  `json:"version"`
	OS                   string                  `json:"os"`
	Arch                 string                  `json:"arch"`
	EnforcerMode         string                  `json:"enforcer_mode"`
	AgentTokenHash       string                  `json:"-"`
	Online               bool                    `json:"online"`
	LastSeenAt           int64                   `json:"last_seen_at"`
	QueueDepth           int                     `json:"queue_depth"`
	ActiveBans           []string                `json:"active_bans"`
	PausedRules          []string                `json:"paused_rules"`
	NginxLogs            []protocol.NginxLogInfo `json:"nginx_logs"`
	NginxLogsHash        string                  `json:"nginx_logs_hash"`
	AgentUpdateSupported bool                    `json:"agent_update_supported"`

	LogSourcesSupported         bool                 `json:"log_sources_supported"`
	LogSourcesDesiredRevision   int64                `json:"log_sources_desired_revision"`
	LogSourcesDesired           []protocol.LogSource `json:"log_sources_desired"`
	LogSourcesReportedManaged   bool                 `json:"log_sources_reported_managed"`
	LogSourcesReportedRevision  int64                `json:"log_sources_reported_revision"`
	LogSourcesReportedStatus    string               `json:"log_sources_reported_status"`
	LogSourcesReportedErrorCode string               `json:"log_sources_reported_error_code"`
	LogSourcesReportedError     string               `json:"log_sources_reported_error"`
	LogSourcesReportedSources   []protocol.LogSource `json:"log_sources_reported_sources"`

	CreatedAt int64 `json:"created_at"`
}

// User is the application identity model for the center administrator. The
// password hash carries the same semantics as the store field but is never
// serialized into API responses.
type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	CreatedAt    int64  `json:"created_at"`
}

// Session is the application identity model for a stored login session. ID is
// the SHA-256 hash of the bearer token and is never exposed. CSRFToken is sent
// to the client and required in the X-CSRF-Token header for mutating requests.
type Session struct {
	ID        string `json:"-"`
	UserID    string `json:"user_id"`
	CSRFToken string `json:"csrf_token"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

func toUser(u store.User) User {
	return User{
		ID:           u.ID,
		Username:     u.Username,
		PasswordHash: u.PasswordHash,
		CreatedAt:    u.CreatedAt,
	}
}

func toSession(s store.Session) Session {
	return Session{
		ID:        s.ID,
		UserID:    s.UserID,
		CSRFToken: s.CSRFToken,
		CreatedAt: s.CreatedAt,
		ExpiresAt: s.ExpiresAt,
	}
}

// Settings is the application read model for center settings. PolicyRevision
// is managed separately and is not modified by settings updates.
type Settings struct {
	RetentionDays     int      `json:"retention_days"`
	GlobalWhitelist   []string `json:"global_whitelist"`
	PolicyRevision    int64    `json:"policy_revision"`
	LLMBaseURL        string   `json:"llm_base_url"`
	LLMAPIKey         string   `json:"llm_api_key"`
	LLMModel          string   `json:"llm_model"`
	LLMTimeoutSeconds int      `json:"llm_timeout_seconds"`
}

// LLMConfigured reports whether enough valid LLM settings are present to
// attempt calls. The API key is optional (for example when using local Ollama).
func (s Settings) LLMConfigured() bool {
	return protocol.ValidateHTTPBaseURL(s.LLMBaseURL) == nil && strings.TrimSpace(s.LLMModel) != ""
}

// EnrollmentToken is the application read model for enrollment token metadata.
// The plaintext token and its hash are never included; only
// IssuedEnrollmentToken carries the one-time plaintext.
type EnrollmentToken struct {
	ID             string `json:"id"`
	CreatedBy      string `json:"created_by"`
	CreatedAt      int64  `json:"created_at"`
	ExpiresAt      int64  `json:"expires_at"`
	UsedAt         int64  `json:"used_at,omitempty"`
	UsedByServerID string `json:"used_by_server_id,omitempty"`
	RevokedAt      int64  `json:"revoked_at,omitempty"`
	Status         string `json:"status"`
}

// IssuedEnrollmentToken is returned once when an enrollment token is created
// and includes the plaintext token.
type IssuedEnrollmentToken struct {
	EnrollmentToken
	Token string `json:"token"`
}

// OverviewHours is the number of ascending hourly buckets in the overview event
// series.
const OverviewHours = 24

// HourlyEventCount is one hourly bucket of the overview's 24-hour event
// series. Hour is the Unix millisecond timestamp of the start of the hour
// (UTC-aligned).
type HourlyEventCount struct {
	Hour  int64 `json:"hour"`
	Count int64 `json:"count"`
}

// TopSource is one entry in the overview's most active source IP ranking.
type TopSource struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

// Overview is the application read model for the dashboard overview. It
// matches the GET /api/overview response shape without leaking the store model.
type Overview struct {
	ServersTotal  int64              `json:"servers_total"`
	ServersOnline int64              `json:"servers_online"`
	ActiveBans    int64              `json:"active_bans"`
	Events24h     []HourlyEventCount `json:"events_24h"`
	TopSources    []TopSource        `json:"top_sources"`
}

func toOverview(in store.Overview) Overview {
	out := Overview{
		ServersTotal:  in.ServersTotal,
		ServersOnline: in.ServersOnline,
		ActiveBans:    in.ActiveBans,
	}
	if in.Events24h != nil {
		out.Events24h = make([]HourlyEventCount, len(in.Events24h))
		for i, bucket := range in.Events24h {
			out.Events24h[i] = HourlyEventCount{Hour: bucket.Hour, Count: bucket.Count}
		}
	}
	if in.TopSources != nil {
		out.TopSources = make([]TopSource, len(in.TopSources))
		for i, src := range in.TopSources {
			out.TopSources[i] = TopSource{IP: src.IP, Count: src.Count}
		}
	}
	return out
}

// PurgeResult reports how many rows one retention purge removed.
type PurgeResult struct {
	EventsDeleted    int64
	AuditDeleted     int64
	DecisionsDeleted int64
}

func toPurgeResult(in store.PurgeResult) PurgeResult {
	return PurgeResult{
		EventsDeleted:    in.EventsDeleted,
		AuditDeleted:     in.AuditDeleted,
		DecisionsDeleted: in.DecisionsDeleted,
	}
}

// RuleVersion is the application read model for one immutable rule snapshot.
type RuleVersion struct {
	RuleID    string        `json:"rule_id"`
	Version   int           `json:"version"`
	Rule      protocol.Rule `json:"rule"`
	CreatedBy string        `json:"created_by"`
	CreatedAt int64         `json:"created_at"`
}

func toServer(srv store.Server) Server {
	return Server{
		ID:                   srv.ID,
		Hostname:             srv.Hostname,
		Version:              srv.Version,
		OS:                   srv.OS,
		Arch:                 srv.Arch,
		EnforcerMode:         srv.EnforcerMode,
		AgentTokenHash:       srv.AgentTokenHash,
		Online:               srv.Online,
		LastSeenAt:           srv.LastSeenAt,
		QueueDepth:           srv.QueueDepth,
		ActiveBans:           srv.ActiveBans,
		PausedRules:          srv.PausedRules,
		NginxLogs:            srv.NginxLogs,
		NginxLogsHash:        srv.NginxLogsHash,
		AgentUpdateSupported: srv.AgentUpdateSupported,

		LogSourcesSupported:         srv.LogSourcesSupported,
		LogSourcesDesiredRevision:   srv.LogSourcesDesiredRevision,
		LogSourcesDesired:           srv.LogSourcesDesired,
		LogSourcesReportedManaged:   srv.LogSourcesReportedManaged,
		LogSourcesReportedRevision:  srv.LogSourcesReportedRevision,
		LogSourcesReportedStatus:    srv.LogSourcesReportedStatus,
		LogSourcesReportedErrorCode: srv.LogSourcesReportedErrorCode,
		LogSourcesReportedError:     srv.LogSourcesReportedError,
		LogSourcesReportedSources:   srv.LogSourcesReportedSources,

		CreatedAt: srv.CreatedAt,
	}
}

func toServers(in []store.Server) []Server {
	if in == nil {
		return nil
	}
	out := make([]Server, len(in))
	for i, srv := range in {
		out[i] = toServer(srv)
	}
	return out
}

func toSettings(settings store.Settings) Settings {
	return Settings{
		RetentionDays:     settings.RetentionDays,
		GlobalWhitelist:   settings.GlobalWhitelist,
		PolicyRevision:    settings.PolicyRevision,
		LLMBaseURL:        settings.LLMBaseURL,
		LLMAPIKey:         settings.LLMAPIKey,
		LLMModel:          settings.LLMModel,
		LLMTimeoutSeconds: settings.LLMTimeoutSeconds,
	}
}

func toEnrollmentToken(tok store.EnrollmentToken) EnrollmentToken {
	return EnrollmentToken{
		ID:             tok.ID,
		CreatedBy:      tok.CreatedBy,
		CreatedAt:      tok.CreatedAt,
		ExpiresAt:      tok.ExpiresAt,
		UsedAt:         tok.UsedAt,
		UsedByServerID: tok.UsedByServerID,
		RevokedAt:      tok.RevokedAt,
		Status:         tok.Status,
	}
}

func toEnrollmentTokens(in []store.EnrollmentToken) []EnrollmentToken {
	if in == nil {
		return nil
	}
	out := make([]EnrollmentToken, len(in))
	for i, tok := range in {
		out[i] = toEnrollmentToken(tok)
	}
	return out
}

func toIssuedEnrollmentToken(tok store.IssuedEnrollmentToken) IssuedEnrollmentToken {
	return IssuedEnrollmentToken{
		EnrollmentToken: toEnrollmentToken(tok.EnrollmentToken),
		Token:           tok.Token,
	}
}

func toRuleVersion(v store.RuleVersion) RuleVersion {
	return RuleVersion{
		RuleID:    v.RuleID,
		Version:   v.Version,
		Rule:      v.Rule,
		CreatedBy: v.CreatedBy,
		CreatedAt: v.CreatedAt,
	}
}

func toRuleVersions(in []store.RuleVersion) []RuleVersion {
	if in == nil {
		return nil
	}
	out := make([]RuleVersion, len(in))
	for i, v := range in {
		out[i] = toRuleVersion(v)
	}
	return out
}
