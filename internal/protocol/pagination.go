package protocol

// Pagination defaults and upper bounds shared by the HTTP API, application
// query services, and AI read tools.
const (
	DefaultAuditLimit = 50
	MaxAuditLimit     = 200

	DefaultEventLimit = 50
	MaxEventLimit     = 200

	DefaultDecisionLimit = 50
	MaxDecisionLimit     = 200

	DefaultDraftLimit = 50
	MaxDraftLimit     = 200
)
