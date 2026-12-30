package api

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/update"
	"github.com/fugare/fugare/internal/version"
)

// UpdateService is the application service used by the panel update routes.
// *application.UpdateService implements it; tests can inject a fake.
type UpdateService interface {
	Status(ctx context.Context, refresh bool) update.Status
	Apply(ctx context.Context, input application.UpdateApplyInput) (update.Status, error)
}

// RegisterUpdateAPI registers the panel update endpoints on the Server's mux.
// Both routes require an authenticated administrator session; POST is also
// protected by CSRF validation.
func (s *Server) RegisterUpdateAPI(service UpdateService) {
	mux := s.Mux()
	mux.HandleFunc("GET /api/update/status", s.handleGetUpdateStatus(service))
	mux.HandleFunc("POST /api/update/apply", s.handleApplyUpdate(service))
}

type updateApplyResponse struct {
	Status         string `json:"status"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version,omitempty"`
}

func (s *Server) handleGetUpdateStatus(service UpdateService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if service == nil {
			WriteJSON(w, http.StatusOK, update.Status{
				Configured:  false,
				CheckResult: update.CheckResult{CurrentVersion: version.String()},
			})
			return
		}
		refresh := false
		switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("refresh"))) {
		case "1", "true", "yes":
			refresh = true
		}
		WriteJSON(w, http.StatusOK, service.Status(r.Context(), refresh))
	}
}

func (s *Server) handleApplyUpdate(service UpdateService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			WriteError(w, protocol.ErrCodeUpdateNotAvailable, "update source is not configured")
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		status, err := service.Apply(r.Context(), application.UpdateApplyInput{
			Actor:    user.Username,
			RemoteIP: requestRemoteIP(r),
		})
		if err != nil {
			switch {
			case errors.Is(err, update.ErrNotConfigured):
				WriteError(w, protocol.ErrCodeUpdateNotAvailable, err.Error())
			case errors.Is(err, update.ErrNoUpdate):
				WriteError(w, protocol.ErrCodeUpdateNotAvailable, "no update is available")
			case errors.Is(err, update.ErrApplyInProgress):
				WriteError(w, protocol.ErrCodeUpdateInProgress, "an update is already in progress")
			default:
				log.Printf("api: start update: %v", err)
				WriteError(w, protocol.ErrCodeUpdateFailed, "failed to start update: "+err.Error())
			}
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		WriteJSON(w, http.StatusAccepted, updateApplyResponse{
			Status:         "updating",
			CurrentVersion: version.String(),
			TargetVersion:  status.LatestVersion,
		})
	}
}
