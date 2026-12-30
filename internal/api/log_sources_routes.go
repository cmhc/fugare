package api

import (
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// RegisterLogSourcesAPI registers the center-managed log source routes on the
// Server's mux using the injected log source application service. A nil
// service leaves log source writes unavailable. It should be called before the
// handler is served.
func (s *Server) RegisterLogSourcesAPI(logSourceService *application.LogSourceService) {
	mux := s.Mux()
	mux.HandleFunc("GET /api/servers/{id}/log-sources", s.handleGetLogSources)
	mux.HandleFunc("PUT /api/servers/{id}/log-sources", s.handlePutLogSources(logSourceService))
}

// --- Log sources ---

type logSourcesPayload struct {
	Sources []protocol.LogSource `json:"sources"`
}

func (s *Server) handleGetLogSources(w http.ResponseWriter, r *http.Request) {
	if _, ok := requireUser(w, r); !ok {
		return
	}
	serverID := strings.TrimSpace(r.PathValue("id"))
	if serverID == "" {
		WriteError(w, protocol.ErrCodeNotFound, "server not found")
		return
	}
	view, err := s.queries.GetLogSourceView(r.Context(), serverID)
	if err != nil {
		writeServiceError(w, r, "get server log sources", err)
		return
	}
	WriteJSON(w, http.StatusOK, view)
}

func (s *Server) handlePutLogSources(logSourceService *application.LogSourceService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if logSourceService == nil {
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
		var payload logSourcesPayload
		if err := DecodeJSON(r, &payload); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid log sources request: "+err.Error())
			return
		}
		view, err := logSourceService.Save(r.Context(), application.SaveLogSourcesInput{
			ServerID: serverID,
			Sources:  payload.Sources,
			Actor:    user.Username,
			RemoteIP: requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "save log sources for "+serverID, err)
			return
		}
		WriteJSON(w, http.StatusOK, view)
	}
}
