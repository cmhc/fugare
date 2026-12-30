package api

import (
	"log"
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/rulewire"
)

// RegisterRulesAPI registers the rule routes on the Server's mux using the
// injected rule application service. A nil service leaves rule writes
// unavailable. It should be called before the handler is served.
func (s *Server) RegisterRulesAPI(ruleService *application.RuleService) {
	mux := s.Mux()
	mux.HandleFunc("GET /api/rules", s.handleListRules)
	mux.HandleFunc("POST /api/rules", s.handleCreateRule(ruleService))
	mux.HandleFunc("GET /api/rules/{id}", s.handleGetRule)
	mux.HandleFunc("PUT /api/rules/{id}", s.handleUpdateRule(ruleService))
	mux.HandleFunc("GET /api/rules/{id}/versions", s.handleListRuleVersions)
}

// --- Rules ---

type rulesListResponse struct {
	Rules []protocol.Rule `json:"rules"`
}

type ruleVersionsResponse struct {
	Versions []ruleVersionView `json:"versions"`
}

// rulePayload is the request body for creating or updating a rule. Pointer
// fields let PUT apply partial updates (for example {"enabled":false} to
// toggle a rule) while keeping omitted fields unchanged.
type rulePayload struct {
	rulewire.Fields
	ID              *string `json:"id"`
	ExpectedVersion *int    `json:"expected_version"`
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.queries.ListRules(r.Context())
	if err != nil {
		log.Printf("api: list rules: %v", err)
		WriteError(w, protocol.ErrCodeInternal, "internal server error")
		return
	}
	if rules == nil {
		rules = []protocol.Rule{}
	}
	WriteJSON(w, http.StatusOK, rulesListResponse{Rules: rules})
}

func (s *Server) handleGetRule(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		WriteError(w, protocol.ErrCodeNotFound, "rule not found")
		return
	}
	rule, err := s.queries.GetRule(r.Context(), id)
	if err != nil {
		writeServiceError(w, r, "get rule", err)
		return
	}
	WriteJSON(w, http.StatusOK, rule)
}

func (s *Server) handleListRuleVersions(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		WriteError(w, protocol.ErrCodeNotFound, "rule not found")
		return
	}
	versions, err := s.queries.ListRuleVersions(r.Context(), id)
	if err != nil {
		writeServiceError(w, r, "list rule versions", err)
		return
	}
	WriteJSON(w, http.StatusOK, ruleVersionsResponse{Versions: newRuleVersionViews(versions)})
}

func (s *Server) handleCreateRule(ruleService *application.RuleService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ruleService == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		var payload rulePayload
		if err := DecodeJSON(r, &payload); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid rule request: "+err.Error())
			return
		}
		var id string
		if payload.ID != nil {
			id = *payload.ID
		}
		created, err := ruleService.Create(r.Context(), application.CreateRuleInput{
			ID:       id,
			Fields:   payload.Fields,
			Actor:    user.Username,
			RemoteIP: requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "create rule", err)
			return
		}
		WriteJSON(w, http.StatusCreated, created)
	}
}

func (s *Server) handleUpdateRule(ruleService *application.RuleService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ruleService == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "" {
			WriteError(w, protocol.ErrCodeNotFound, "rule not found")
			return
		}
		var payload rulePayload
		if err := DecodeJSON(r, &payload); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid rule request: "+err.Error())
			return
		}
		updated, err := ruleService.Update(r.Context(), application.UpdateRuleInput{
			ID:              id,
			BodyID:          payload.ID,
			Fields:          payload.Fields,
			ExpectedVersion: payload.ExpectedVersion,
			Actor:           user.Username,
			RemoteIP:        requestRemoteIP(r),
		})
		if err != nil {
			writeServiceError(w, r, "update rule", err)
			return
		}
		WriteJSON(w, http.StatusOK, updated)
	}
}
