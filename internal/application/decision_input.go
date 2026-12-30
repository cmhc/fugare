package application

// ManualBanInput describes a manual center ban issued from the API. It is kept
// in the application layer so the HTTP layer does not depend on the hub
// package's request type.
type ManualBanInput struct {
	IP              string `json:"ip"`
	Scope           string `json:"scope"`
	ServerID        string `json:"server_id,omitempty"`
	DurationSeconds int    `json:"duration_seconds"`
	Reason          string `json:"reason"`
	RuleID          string `json:"rule_id,omitempty"`
	Actor           string `json:"-"`
}
