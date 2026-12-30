package application

import "github.com/fugare/fugare/internal/protocol"

// Log source control states returned to the API.
const (
	LogSourceStateUnsupported = "unsupported"
	LogSourceStateUnmanaged   = "unmanaged"
	LogSourceStatePending     = "pending"
	LogSourceStateApplied     = "applied"
	LogSourceStateFailed      = "failed"
)

// LogSourceView is the GET/PUT response for one server's log source control
// state. EffectiveManaged and EffectiveSources mirror the agent's latest
// reported effective configuration.
type LogSourceView struct {
	ServerID         string               `json:"server_id"`
	Supported        bool                 `json:"supported"`
	Online           bool                 `json:"online"`
	State            string               `json:"state"`
	DesiredRevision  int64                `json:"desired_revision"`
	DesiredSources   []protocol.LogSource `json:"desired_sources"`
	ReportedRevision int64                `json:"reported_revision"`
	ReportedStatus   string               `json:"reported_status"`
	ErrorCode        string               `json:"error_code"`
	Error            string               `json:"error"`
	EffectiveManaged bool                 `json:"effective_managed"`
	EffectiveSources []protocol.LogSource `json:"effective_sources"`
}

// BuildLogSourceView computes the log source control state and response view
// for a server. The state priority is unsupported, unmanaged, failed, applied,
// then pending.
func BuildLogSourceView(srv Server) LogSourceView {
	desired := srv.LogSourcesDesired
	if desired == nil {
		desired = []protocol.LogSource{}
	}
	effective := srv.LogSourcesReportedSources
	if effective == nil {
		effective = []protocol.LogSource{}
	}
	state := LogSourceStatePending
	switch {
	case !srv.LogSourcesSupported:
		state = LogSourceStateUnsupported
	case srv.LogSourcesDesiredRevision == 0:
		state = LogSourceStateUnmanaged
	case srv.LogSourcesReportedRevision == srv.LogSourcesDesiredRevision &&
		srv.LogSourcesReportedStatus == protocol.LogSourcesStatusFailed:
		state = LogSourceStateFailed
	case srv.LogSourcesReportedRevision == srv.LogSourcesDesiredRevision &&
		srv.LogSourcesReportedStatus == protocol.LogSourcesStatusApplied &&
		srv.LogSourcesReportedManaged:
		state = LogSourceStateApplied
	}
	return LogSourceView{
		ServerID:         srv.ID,
		Supported:        srv.LogSourcesSupported,
		Online:           srv.Online,
		State:            state,
		DesiredRevision:  srv.LogSourcesDesiredRevision,
		DesiredSources:   desired,
		ReportedRevision: srv.LogSourcesReportedRevision,
		ReportedStatus:   srv.LogSourcesReportedStatus,
		ErrorCode:        srv.LogSourcesReportedErrorCode,
		Error:            srv.LogSourcesReportedError,
		EffectiveManaged: srv.LogSourcesReportedManaged,
		EffectiveSources: effective,
	}
}
