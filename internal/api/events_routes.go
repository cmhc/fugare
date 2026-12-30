package api

import (
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// RegisterEventsAPI registers the event timeline and overview routes on the
// Server's mux. It should be called before the handler is served.
func (s *Server) RegisterEventsAPI() {
	mux := s.Mux()
	mux.HandleFunc("GET /api/events", s.handleListEvents)
	mux.HandleFunc("GET /api/events/{id}", s.handleGetEvent)
	mux.HandleFunc("GET /api/overview", s.handleGetOverview)
}

// --- Events ---

type eventsListResponse struct {
	Events []protocol.Event `json:"events"`
	Total  int64            `json:"total"`
	Limit  int              `json:"limit"`
	Offset int              `json:"offset"`
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := application.EventFilter{
		ServerID: strings.TrimSpace(q.Get("server_id")),
		Kind:     strings.TrimSpace(q.Get("kind")),
		RuleID:   strings.TrimSpace(q.Get("rule_id")),
		IP:       strings.TrimSpace(q.Get("ip")),
	}
	if filter.Kind != "" {
		if err := protocol.ValidateKind(filter.Kind); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, err.Error())
			return
		}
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

	total, err := s.queries.CountEvents(r.Context(), filter)
	if err != nil {
		writeServiceError(w, r, "count events", err)
		return
	}
	events, err := s.queries.ListEvents(r.Context(), filter)
	if err != nil {
		writeServiceError(w, r, "list events", err)
		return
	}
	if events == nil {
		events = []protocol.Event{}
	}
	WriteJSON(w, http.StatusOK, eventsListResponse{
		Events: events,
		Total:  total,
		Limit:  normalizeQueryLimit(limit, protocol.DefaultEventLimit, protocol.MaxEventLimit),
		Offset: max(offset, 0),
	})
}

func (s *Server) handleGetEvent(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		WriteError(w, protocol.ErrCodeNotFound, "event not found")
		return
	}
	event, err := s.queries.GetEvent(r.Context(), id)
	if err != nil {
		writeServiceError(w, r, "get event", err)
		return
	}
	WriteJSON(w, http.StatusOK, event)
}

// --- Overview ---

func (s *Server) handleGetOverview(w http.ResponseWriter, r *http.Request) {
	overview, err := s.queries.Overview(r.Context(), protocol.NowMS())
	if err != nil {
		writeServiceError(w, r, "overview", err)
		return
	}
	WriteJSON(w, http.StatusOK, newOverviewView(overview))
}
