package api

import (
	"context"
	"net/http"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// AgentService is the subset of the Agent Hub used by the public agent HTTP
// routes. *hub.Hub implements it.
type AgentService interface {
	Enroll(ctx context.Context, req application.EnrollRequest) (application.EnrollResponse, error)
	ServeWS(w http.ResponseWriter, r *http.Request)
}

// RegisterAgentAPI registers the public agent endpoints on the Server's mux:
// POST /api/agent/enroll and GET /api/agent/ws. Both paths are under
// /api/agent/* and therefore bypass the session cookie and CSRF middleware;
// the handlers authenticate the one-time enrollment token or the per-server
// agent bearer token themselves. It should be called before the handler is
// served.
func (s *Server) RegisterAgentAPI(agent AgentService) {
	mux := s.Mux()
	mux.HandleFunc("POST /api/agent/enroll", s.handleAgentEnroll(agent))
	mux.HandleFunc("GET /api/agent/ws", s.handleAgentWS(agent))
}

func (s *Server) handleAgentEnroll(agent AgentService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if agent == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		var req application.EnrollRequest
		if err := DecodeJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid enroll request: "+err.Error())
			return
		}
		res, err := agent.Enroll(r.Context(), req)
		if err != nil {
			writeServiceError(w, r, "agent enroll", err)
			return
		}
		WriteJSON(w, http.StatusCreated, res)
	}
}

func (s *Server) handleAgentWS(agent AgentService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if agent == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		agent.ServeWS(w, r)
	}
}
