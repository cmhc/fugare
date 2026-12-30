package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/protocol"
)

const enrollTimeout = 15 * time.Second

// EnrollOptions configures registering this agent with fugare-center.
type EnrollOptions struct {
	CenterURL string
	Token     string
	TokenFile string
	Hostname  string
	Version   string
	OS        string
	Arch      string
}

type enrollRequest struct {
	Token    string `json:"token"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
}

type enrollResponse struct {
	ServerID   string `json:"server_id"`
	AgentToken string `json:"agent_token"`
}

// Enroll registers this agent with the center, receives its server id and
// agent token, and writes the credentials file to opts.TokenFile.
func Enroll(ctx context.Context, opts EnrollOptions) error {
	if strings.TrimSpace(opts.CenterURL) == "" {
		return errors.New("--center-url is required")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return errors.New("--token is required")
	}
	if strings.TrimSpace(opts.TokenFile) == "" {
		return errors.New("--token-file is required")
	}
	body, err := json.Marshal(enrollRequest{
		Token:    opts.Token,
		Hostname: opts.Hostname,
		Version:  opts.Version,
		OS:       opts.OS,
		Arch:     opts.Arch,
	})
	if err != nil {
		return fmt.Errorf("encode enroll request: %w", err)
	}
	endpoint := strings.TrimRight(strings.TrimSpace(opts.CenterURL), "/") + "/api/agent/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build enroll request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: enrollTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("enroll request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read enroll response: %w", err)
	}
	if resp.StatusCode != http.StatusCreated {
		var apiErr protocol.ErrorResponse
		if json.Unmarshal(data, &apiErr) == nil && apiErr.Error.Code != "" {
			return fmt.Errorf("center returned %d %s: %s", resp.StatusCode, apiErr.Error.Code, apiErr.Error.Message)
		}
		return fmt.Errorf("center returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out enrollResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return fmt.Errorf("decode enroll response: %w", err)
	}
	if strings.TrimSpace(out.ServerID) == "" || strings.TrimSpace(out.AgentToken) == "" {
		return errors.New("center enroll response is missing server_id or agent_token")
	}
	creds := state.Credentials{ServerID: out.ServerID, AgentToken: out.AgentToken}
	if err := state.WriteCredentials(opts.TokenFile, creds); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	return nil
}
