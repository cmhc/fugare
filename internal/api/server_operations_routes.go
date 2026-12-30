package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// AgentUpdateService is the application service used by the manual agent
// update route. *application.AgentUpdateService implements it.
type AgentUpdateService interface {
	RequestAgentUpdate(ctx context.Context, input application.AgentUpdateInput) (protocol.AgentUpdateResult, error)
}

// RegisterServerOperationsAPI registers the manual agent update route on the
// Server's mux. It should be called before the handler is served.
func (s *Server) RegisterServerOperationsAPI(service AgentUpdateService) {
	mux := s.Mux()
	mux.HandleFunc("POST /api/servers/{id}/update-agent", s.handleUpdateAgent(service))
}

// --- Agent self-update ---

func (s *Server) handleUpdateAgent(service AgentUpdateService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		serverID := strings.TrimSpace(r.PathValue("id"))
		if serverID == "" {
			WriteError(w, protocol.ErrCodeNotFound, "server not found")
			return
		}
		result, err := service.RequestAgentUpdate(r.Context(), application.AgentUpdateInput{
			ServerID: serverID,
			Timeout:  application.DefaultAgentUpdateTimeout,
			Actor:    user.Username,
			RemoteIP: requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "update agent", err)
			return
		}
		WriteJSON(w, http.StatusOK, result)
	}
}
