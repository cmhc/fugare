package application

// EnrollRequest is the agent enrollment request body accepted by the center.
type EnrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

// EnrollResponse is the agent enrollment response body. AgentToken is the
// one-time plaintext per-server bearer token; only its hash is stored.
type EnrollResponse struct {
	ServerID   string `json:"server_id"`
	AgentToken string `json:"agent_token"`
}
