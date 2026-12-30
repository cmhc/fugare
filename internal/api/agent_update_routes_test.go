package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

func TestUpdateAgentRoute(t *testing.T) {
	h, _, fake := newBusinessTestHandler(t)

	unauth := doRequest(t, h, http.MethodPost, "/api/servers/srv-1/update-agent", nil, nil, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated update-agent status = %d, want 401", unauth.Code)
	}

	cookie, csrf, _ := loginForTest(t, h)
	noCSRF := doRequest(t, h, http.MethodPost, "/api/servers/srv-1/update-agent", nil, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("POST update-agent without CSRF status = %d, want 403", noCSRF.Code)
	}

	fake.mu.Lock()
	fake.updateAgentFunc = func(ctx context.Context, input application.AgentUpdateInput) (protocol.AgentUpdateResult, error) {
		if input.ServerID != "srv-1" || input.Timeout <= 0 {
			t.Errorf("RequestAgentUpdate input = %+v", input)
		}
		if input.Actor != testAdminUser || input.RemoteIP == "" {
			t.Errorf("RequestAgentUpdate actor/remoteIP = %q/%q", input.Actor, input.RemoteIP)
		}
		return protocol.AgentUpdateResult{
			RequestID: "req-update",
			Status:    protocol.AgentUpdateStatusUpdated,
			Message:   "updated aaaaaaaaaaaa -> bbbbbbbbbbbb",
		}, nil
	}
	fake.mu.Unlock()
	rec := doRequest(t, h, http.MethodPost, "/api/servers/srv-1/update-agent", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST update-agent status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var result protocol.AgentUpdateResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode update-agent response: %v", err)
	}
	if result.RequestID != "req-update" || result.Status != protocol.AgentUpdateStatusUpdated {
		t.Fatalf("update-agent response = %+v", result)
	}
	fake.mu.Lock()
	inputs := append([]application.AgentUpdateInput(nil), fake.updateAgentInputs...)
	fake.mu.Unlock()
	if len(inputs) != 1 || inputs[0].ServerID != "srv-1" ||
		inputs[0].Actor != testAdminUser || inputs[0].RemoteIP == "" ||
		inputs[0].Timeout != application.DefaultAgentUpdateTimeout {
		t.Fatalf("RequestAgentUpdate inputs = %+v, want srv-1 with actor, remote IP, and default timeout", inputs)
	}

	// Offline agents map to 409 AGENT_OFFLINE.
	fake.mu.Lock()
	fake.updateAgentFunc = func(context.Context, application.AgentUpdateInput) (protocol.AgentUpdateResult, error) {
		return protocol.AgentUpdateResult{}, apperr.ErrAgentOffline
	}
	fake.mu.Unlock()
	offline := doRequest(t, h, http.MethodPost, "/api/servers/srv-1/update-agent", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if offline.Code != http.StatusConflict {
		t.Fatalf("offline update-agent status = %d, want 409; body = %s", offline.Code, offline.Body.String())
	}
	if errResp := decodeError(t, offline); errResp.Error.Code != protocol.ErrCodeAgentOffline {
		t.Fatalf("offline error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeAgentOffline)
	}

	// Unsupported agents map to 409 CONFLICT.
	fake.mu.Lock()
	fake.updateAgentFunc = func(context.Context, application.AgentUpdateInput) (protocol.AgentUpdateResult, error) {
		return protocol.AgentUpdateResult{}, application.ErrAgentUpdateUnsupported
	}
	fake.mu.Unlock()
	unsupported := doRequest(t, h, http.MethodPost, "/api/servers/srv-1/update-agent", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if unsupported.Code != http.StatusConflict {
		t.Fatalf("unsupported update-agent status = %d, want 409; body = %s", unsupported.Code, unsupported.Body.String())
	}
	if errResp := decodeError(t, unsupported); errResp.Error.Code != protocol.ErrCodeConflict {
		t.Fatalf("unsupported error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeConflict)
	}
}
