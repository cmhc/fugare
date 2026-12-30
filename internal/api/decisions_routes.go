package api

import (
	"context"
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// DecisionCommandService is the application decision command surface used by
// the decision routes. *application.DecisionCommandService implements it;
// tests can inject a fake.
type DecisionCommandService interface {
	Ban(ctx context.Context, req application.ManualBanInput) (protocol.Decision, error)
	Unban(ctx context.Context, decisionID, actor string) (protocol.Decision, error)
}

// RegisterDecisionsAPI registers the decision list, manual ban, and unban
// routes on the Server's mux. It should be called before the handler is served.
func (s *Server) RegisterDecisionsAPI(service DecisionCommandService) {
	mux := s.Mux()
	mux.HandleFunc("GET /api/decisions", s.handleListDecisions)
	mux.HandleFunc("POST /api/decisions", s.handleCreateDecision(service))
	mux.HandleFunc("POST /api/decisions/{id}/unban", s.handleUnbanDecision(service))
}

// --- Decisions ---

type decisionsListResponse struct {
	Decisions []protocol.Decision `json:"decisions"`
	Total     int64               `json:"total"`
	Limit     int                 `json:"limit"`
	Offset    int                 `json:"offset"`
}

// manualBanRequest is the POST /api/decisions body for a manual center ban.
type manualBanRequest struct {
	IP              string `json:"ip"`
	Scope           string `json:"scope"`
	ServerID        string `json:"server_id"`
	DurationSeconds int    `json:"duration_seconds"`
	Reason          string `json:"reason"`
}

func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := application.DecisionFilter{
		ServerID: strings.TrimSpace(q.Get("server_id")),
		Scope:    strings.TrimSpace(q.Get("scope")),
		Status:   strings.TrimSpace(q.Get("status")),
		Source:   strings.TrimSpace(q.Get("source")),
		Action:   strings.TrimSpace(q.Get("action")),
		RuleID:   strings.TrimSpace(q.Get("rule_id")),
		IP:       strings.TrimSpace(q.Get("ip")),
	}
	if filter.Scope != "" {
		if err := protocol.ValidateScope(filter.Scope); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, err.Error())
			return
		}
	}
	switch filter.Status {
	case "", protocol.StatusActive, protocol.StatusExpired, protocol.StatusRemoved:
	default:
		WriteErrorf(w, protocol.ErrCodeValidationError, "invalid status %q", filter.Status)
		return
	}
	switch filter.Source {
	case "", protocol.SourceAgentRule, protocol.SourceCenter:
	default:
		WriteErrorf(w, protocol.ErrCodeValidationError, "invalid source %q", filter.Source)
		return
	}
	switch filter.Action {
	case "", protocol.ActionBan, protocol.ActionUnban:
	default:
		WriteErrorf(w, protocol.ErrCodeValidationError, "invalid action %q", filter.Action)
		return
	}
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		v, ok := parseQueryTimestampMS(raw)
		if !ok {
			WriteError(w, protocol.ErrCodeValidationError, "since must be a non-negative Unix millisecond timestamp")
			return
		}
		filter.SinceMS = v
	}
	if raw := strings.TrimSpace(q.Get("until")); raw != "" {
		v, ok := parseQueryTimestampMS(raw)
		if !ok {
			WriteError(w, protocol.ErrCodeValidationError, "until must be a non-negative Unix millisecond timestamp")
			return
		}
		filter.UntilMS = v
	}
	limit, offset, ok := parseQueryPage(w, q)
	if !ok {
		return
	}
	filter.Limit = limit
	filter.Offset = offset

	total, err := s.queries.CountDecisions(r.Context(), filter)
	if err != nil {
		writeServiceError(w, r, "count decisions", err)
		return
	}
	decisions, err := s.queries.ListDecisions(r.Context(), filter)
	if err != nil {
		writeServiceError(w, r, "list decisions", err)
		return
	}
	if decisions == nil {
		decisions = []protocol.Decision{}
	}
	WriteJSON(w, http.StatusOK, decisionsListResponse{
		Decisions: decisions,
		Total:     total,
		Limit:     normalizeQueryLimit(limit, protocol.DefaultDecisionLimit, protocol.MaxDecisionLimit),
		Offset:    max(offset, 0),
	})
}

func (s *Server) handleCreateDecision(service DecisionCommandService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		var req manualBanRequest
		if err := DecodeJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid manual ban request: "+err.Error())
			return
		}
		decision, err := service.Ban(r.Context(), application.ManualBanInput{
			IP:              req.IP,
			Scope:           req.Scope,
			ServerID:        req.ServerID,
			DurationSeconds: req.DurationSeconds,
			Reason:          req.Reason,
			Actor:           user.Username,
		})
		if err != nil {
			writeServiceError(w, r, "manual ban", err)
			return
		}
		WriteJSON(w, http.StatusCreated, decision)
	}
}

func (s *Server) handleUnbanDecision(service DecisionCommandService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			WriteError(w, protocol.ErrCodeInternal, "agent hub is not configured")
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "" {
			WriteError(w, protocol.ErrCodeValidationError, "decision id is required")
			return
		}
		decision, err := service.Unban(r.Context(), id, user.Username)
		if err != nil {
			writeServiceError(w, r, "unban decision", err)
			return
		}
		WriteJSON(w, http.StatusOK, decision)
	}
}
