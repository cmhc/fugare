package api

import (
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// --- Audit ---

type auditListResponse struct {
	Entries []auditEntryView `json:"entries"`
	Total   int64            `json:"total"`
	Limit   int              `json:"limit"`
	Offset  int              `json:"offset"`
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := application.AuditFilter{
		Actor:      strings.TrimSpace(q.Get("actor")),
		Action:     strings.TrimSpace(q.Get("action")),
		TargetType: strings.TrimSpace(q.Get("target_type")),
		TargetID:   strings.TrimSpace(q.Get("target_id")),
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
	limit, offset, pageOK := parseQueryPage(w, q)
	if !pageOK {
		return
	}
	filter.Limit = limit
	filter.Offset = offset

	total, err := s.queries.CountAudit(r.Context(), filter)
	if err != nil {
		writeServiceError(w, r, "count audit", err)
		return
	}
	entries, err := s.queries.ListAudit(r.Context(), filter)
	if err != nil {
		writeServiceError(w, r, "list audit", err)
		return
	}
	effectiveLimit := filter.Limit
	if effectiveLimit <= 0 {
		effectiveLimit = protocol.DefaultAuditLimit
	}
	if effectiveLimit > protocol.MaxAuditLimit {
		effectiveLimit = protocol.MaxAuditLimit
	}
	WriteJSON(w, http.StatusOK, auditListResponse{
		Entries: newAuditEntryViews(entries),
		Total:   total,
		Limit:   effectiveLimit,
		Offset:  filter.Offset,
	})
}
