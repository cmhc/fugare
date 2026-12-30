package api

import (
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// API response views decouple the HTTP JSON contract from persistence structs
// in internal/store. Store schema changes no longer silently change the API.

type userView struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	CreatedAt int64  `json:"created_at"`
}

func newUserView(u application.User) userView {
	return userView{ID: u.ID, Username: u.Username, CreatedAt: u.CreatedAt}
}

type serverView struct {
	ID                   string                  `json:"id"`
	Hostname             string                  `json:"hostname"`
	Version              string                  `json:"version"`
	OS                   string                  `json:"os"`
	Arch                 string                  `json:"arch"`
	EnforcerMode         string                  `json:"enforcer_mode"`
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

func newServerView(s application.Server) serverView {
	return serverView{
		ID: s.ID, Hostname: s.Hostname, Version: s.Version, OS: s.OS, Arch: s.Arch,
		EnforcerMode: s.EnforcerMode, Online: s.Online, LastSeenAt: s.LastSeenAt,
		QueueDepth: s.QueueDepth, ActiveBans: s.ActiveBans, PausedRules: s.PausedRules,
		NginxLogs: s.NginxLogs, NginxLogsHash: s.NginxLogsHash,
		AgentUpdateSupported:        s.AgentUpdateSupported,
		LogSourcesSupported:         s.LogSourcesSupported,
		LogSourcesDesiredRevision:   s.LogSourcesDesiredRevision,
		LogSourcesDesired:           s.LogSourcesDesired,
		LogSourcesReportedManaged:   s.LogSourcesReportedManaged,
		LogSourcesReportedRevision:  s.LogSourcesReportedRevision,
		LogSourcesReportedStatus:    s.LogSourcesReportedStatus,
		LogSourcesReportedErrorCode: s.LogSourcesReportedErrorCode,
		LogSourcesReportedError:     s.LogSourcesReportedError,
		LogSourcesReportedSources:   s.LogSourcesReportedSources,
		CreatedAt:                   s.CreatedAt,
	}
}

func newServerViews(in []application.Server) []serverView {
	out := make([]serverView, 0, len(in))
	for _, s := range in {
		out = append(out, newServerView(s))
	}
	return out
}

type enrollmentTokenView struct {
	ID             string `json:"id"`
	CreatedBy      string `json:"created_by"`
	CreatedAt      int64  `json:"created_at"`
	ExpiresAt      int64  `json:"expires_at"`
	UsedAt         int64  `json:"used_at,omitempty"`
	UsedByServerID string `json:"used_by_server_id,omitempty"`
	RevokedAt      int64  `json:"revoked_at,omitempty"`
	Status         string `json:"status"`
}

func newEnrollmentTokenView(t application.EnrollmentToken) enrollmentTokenView {
	return enrollmentTokenView{
		ID: t.ID, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt,
		UsedAt: t.UsedAt, UsedByServerID: t.UsedByServerID, RevokedAt: t.RevokedAt, Status: t.Status,
	}
}

func newEnrollmentTokenViews(in []application.EnrollmentToken) []enrollmentTokenView {
	out := make([]enrollmentTokenView, 0, len(in))
	for _, t := range in {
		out = append(out, newEnrollmentTokenView(t))
	}
	return out
}

type issuedEnrollmentTokenView struct {
	enrollmentTokenView
	Token string `json:"token"`
}

func newIssuedEnrollmentTokenView(t application.IssuedEnrollmentToken) issuedEnrollmentTokenView {
	return issuedEnrollmentTokenView{
		enrollmentTokenView: newEnrollmentTokenView(t.EnrollmentToken),
		Token:               t.Token,
	}
}

type ruleVersionView struct {
	RuleID    string        `json:"rule_id"`
	Version   int           `json:"version"`
	Rule      protocol.Rule `json:"rule"`
	CreatedBy string        `json:"created_by"`
	CreatedAt int64         `json:"created_at"`
}

func newRuleVersionViews(in []application.RuleVersion) []ruleVersionView {
	out := make([]ruleVersionView, 0, len(in))
	for _, v := range in {
		out = append(out, ruleVersionView{
			RuleID: v.RuleID, Version: v.Version, Rule: v.Rule,
			CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt,
		})
	}
	return out
}

type auditEntryView struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	TargetType string `json:"target_type,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Detail     string `json:"detail,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
}

func newAuditEntryViews(in []application.AuditEntry) []auditEntryView {
	out := make([]auditEntryView, 0, len(in))
	for _, e := range in {
		out = append(out, auditEntryView{
			ID: e.ID, TS: e.TS, Actor: e.Actor, Action: e.Action,
			TargetType: e.TargetType, TargetID: e.TargetID,
			Detail: e.Detail, RemoteIP: e.RemoteIP,
		})
	}
	return out
}

type draftReplayView struct {
	ScannedLines int                 `json:"scanned_lines"`
	MatchCount   int                 `json:"match_count"`
	SampleIPs    []string            `json:"sample_ips"`
	Samples      []protocol.Evidence `json:"samples"`
	ReplayedAt   int64               `json:"replayed_at,omitempty"`
}

func newDraftReplayView(r application.DraftReplay) draftReplayView {
	return draftReplayView{
		ScannedLines: r.ScannedLines, MatchCount: r.MatchCount,
		SampleIPs: r.SampleIPs, Samples: r.Samples, ReplayedAt: r.ReplayedAt,
	}
}

type aiDraftView struct {
	ID         string           `json:"id"`
	Status     string           `json:"status"`
	Rule       protocol.Rule    `json:"rule"`
	Summary    string           `json:"summary"`
	CreatedBy  string           `json:"created_by"`
	CreatedAt  int64            `json:"created_at"`
	ReviewedBy string           `json:"reviewed_by,omitempty"`
	ReviewedAt int64            `json:"reviewed_at,omitempty"`
	RuleID     string           `json:"rule_id,omitempty"`
	Replay     *draftReplayView `json:"replay,omitempty"`
}

func newAIDraftView(d application.AIDraft) aiDraftView {
	v := aiDraftView{
		ID: d.ID, Status: d.Status, Rule: d.Rule, Summary: d.Summary,
		CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt,
		ReviewedBy: d.ReviewedBy, ReviewedAt: d.ReviewedAt, RuleID: d.RuleID,
	}
	if d.Replay != nil {
		r := newDraftReplayView(*d.Replay)
		v.Replay = &r
	}
	return v
}

func newAIDraftViews(in []application.AIDraft) []aiDraftView {
	out := make([]aiDraftView, 0, len(in))
	for _, d := range in {
		out = append(out, newAIDraftView(d))
	}
	return out
}

type overviewView struct {
	ServersTotal  int64                  `json:"servers_total"`
	ServersOnline int64                  `json:"servers_online"`
	ActiveBans    int64                  `json:"active_bans"`
	Events24h     []overviewHourlyBucket `json:"events_24h"`
	TopSources    []overviewTopSource    `json:"top_sources"`
}

type overviewHourlyBucket struct {
	Hour  int64 `json:"hour"`
	Count int64 `json:"count"`
}

type overviewTopSource struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

func newOverviewView(o application.Overview) overviewView {
	v := overviewView{
		ServersTotal:  o.ServersTotal,
		ServersOnline: o.ServersOnline,
		ActiveBans:    o.ActiveBans,
		Events24h:     make([]overviewHourlyBucket, len(o.Events24h)),
		TopSources:    make([]overviewTopSource, len(o.TopSources)),
	}
	for i, bucket := range o.Events24h {
		v.Events24h[i] = overviewHourlyBucket{Hour: bucket.Hour, Count: bucket.Count}
	}
	for i, src := range o.TopSources {
		v.TopSources[i] = overviewTopSource{IP: src.IP, Count: src.Count}
	}
	return v
}
