package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// AIService is the application AI service used by the AI REST routes.
// *application.AIService implements it.
type AIService interface {
	Chat(ctx context.Context, message, createdBy string) (*application.AIChatResult, error)
	OpenChatStream(ctx context.Context, req application.AIChatStreamRequest) (*application.AIChatStream, error)
	ListDrafts(ctx context.Context, status string, limit, offset int) ([]application.AIDraft, error)
	GetDraft(ctx context.Context, id string) (application.AIDraft, error)
	Replay(ctx context.Context, draftID string, req application.AIDraftReplayRequest) (application.DraftReplay, error)
	Approve(ctx context.Context, draftID, reviewer, remoteIP string) (application.AIDraft, error)
	Reject(ctx context.Context, draftID, reviewer, remoteIP string) (application.AIDraft, error)
}

// RegisterAIAPI registers the AI chat, draft, replay, approval, and rejection
// routes on the Server's mux. It intentionally exposes no ban, unban, direct
// rule-editing, or settings-editing endpoints. It should be called before the
// handler is served.
func (s *Server) RegisterAIAPI(service AIService) {
	mux := s.Mux()
	mux.HandleFunc("POST /api/ai/chat", s.handleAIChat(service))
	mux.HandleFunc("POST /api/ai/chat/stream", s.handleAIChatStream(service))
	mux.HandleFunc("GET /api/ai/drafts", s.handleAIListDrafts(service))
	mux.HandleFunc("GET /api/ai/drafts/{id}", s.handleAIGetDraft(service))
	mux.HandleFunc("POST /api/ai/drafts/{id}/replay", s.handleAIReplayDraft(service))
	mux.HandleFunc("POST /api/ai/drafts/{id}/approve", s.handleAIApproveDraft(service))
	mux.HandleFunc("POST /api/ai/drafts/{id}/reject", s.handleAIRejectDraft(service))
}

type aiChatRequest struct {
	Message string `json:"message"`
}

func (s *Server) handleAIChat(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			WriteError(w, protocol.ErrCodeLLMNotConfigured, "LLM is not configured")
			return
		}
		var req aiChatRequest
		if err := DecodeJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid chat request: "+err.Error())
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		res, err := service.Chat(r.Context(), req.Message, user.Username)
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		if res.ToolCalls == nil {
			res.ToolCalls = []application.AIChatToolCall{}
		}
		WriteJSON(w, http.StatusOK, res)
	}
}

func (s *Server) handleAIChatStream(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			WriteError(w, protocol.ErrCodeLLMNotConfigured, "LLM is not configured")
			return
		}
		var req application.AIChatStreamRequest
		if err := DecodeJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid chat request: "+err.Error())
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		req.CreatedBy = user.Username

		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		stream, err := service.OpenChatStream(ctx, req)
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		if stream == nil {
			writeServiceError(w, r, "AI stream", &apperr.Error{Code: protocol.ErrCodeInternal, Message: "AI stream is not configured"})
			return
		}
		serveAIChatStream(ctx, w, stream)
	}
}

// serveAIChatStream commits the SSE response headers and writes every stream
// event as an `event:`/`data:` frame followed by a blank line. The stream emits
// its own final error event for failures after the stream opened, so the
// returned Run error is not reported twice.
func serveAIChatStream(ctx context.Context, w http.ResponseWriter, stream *application.AIChatStream) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	writeEvent := func(event application.AIChatStreamEvent) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		var frame bytes.Buffer
		frame.WriteString("event: ")
		frame.WriteString(event.EventName())
		frame.WriteString("\ndata: ")
		frame.Write(data)
		frame.WriteString("\n\n")
		if _, err := w.Write(frame.Bytes()); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	terminal := false
	runErr := stream.Run(func(event application.AIChatStreamEvent) error {
		switch event.(type) {
		case application.AIChatDoneEvent, application.AIChatErrorEvent:
			terminal = true
		}
		return writeEvent(event)
	})
	if runErr == nil || terminal || ctx.Err() != nil {
		return
	}
	// Defensive fallback: Run normally emits its own error event before
	// returning a post-start failure. Keep the stream contract intact if a
	// future code path returns without one.
	code := protocol.ErrCodeInternal
	message := "internal server error"
	if apperr.Code(runErr) == protocol.ErrCodeLLMError {
		code = protocol.ErrCodeLLMError
		message = protocol.TruncateUTF8(runErr.Error(), 300)
	}
	_ = writeEvent(application.AIChatErrorEvent{
		Error: application.AIChatStreamError{Code: code, Message: message},
	})
}

type aiDraftListResponse struct {
	Drafts []aiDraftView `json:"drafts"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
}

func (s *Server) handleAIListDrafts(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			writeServiceError(w, r, "AI service", &apperr.Error{Code: protocol.ErrCodeInternal, Message: "AI service is not configured"})
			return
		}
		q := r.URL.Query()
		status := strings.TrimSpace(q.Get("status"))
		limit, offset, ok := parseQueryPage(w, q)
		if !ok {
			return
		}
		drafts, err := service.ListDrafts(r.Context(), status, limit, offset)
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		effectiveLimit := limit
		if effectiveLimit <= 0 {
			effectiveLimit = protocol.DefaultDraftLimit
		}
		if effectiveLimit > protocol.MaxDraftLimit {
			effectiveLimit = protocol.MaxDraftLimit
		}
		WriteJSON(w, http.StatusOK, aiDraftListResponse{
			Drafts: newAIDraftViews(drafts),
			Limit:  effectiveLimit,
			Offset: offset,
		})
	}
}

func (s *Server) handleAIGetDraft(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			writeServiceError(w, r, "AI service", &apperr.Error{Code: protocol.ErrCodeInternal, Message: "AI service is not configured"})
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		draft, err := service.GetDraft(r.Context(), id)
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		WriteJSON(w, http.StatusOK, newAIDraftView(draft))
	}
}

type aiReplayRequest struct {
	ServerID   string   `json:"server_id"`
	SampleLogs []string `json:"sample_logs"`
}

type aiReplayResponse struct {
	ScannedLines int                 `json:"scanned_lines"`
	MatchCount   int                 `json:"match_count"`
	SampleIPs    []string            `json:"sample_ips"`
	Samples      []protocol.Evidence `json:"samples"`
	ReplayedAt   int64               `json:"replayed_at,omitempty"`
}

func (s *Server) handleAIReplayDraft(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			writeServiceError(w, r, "AI service", &apperr.Error{Code: protocol.ErrCodeInternal, Message: "AI service is not configured"})
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		var req aiReplayRequest
		if err := DecodeJSON(r, &req); err != nil {
			WriteError(w, protocol.ErrCodeValidationError, "invalid replay request: "+err.Error())
			return
		}
		replay, err := service.Replay(r.Context(), id, application.AIDraftReplayRequest{
			ServerID:   req.ServerID,
			SampleLogs: req.SampleLogs,
		})
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		sampleIPs := replay.SampleIPs
		if sampleIPs == nil {
			sampleIPs = []string{}
		}
		samples := replay.Samples
		if samples == nil {
			samples = []protocol.Evidence{}
		}
		WriteJSON(w, http.StatusOK, aiReplayResponse{
			ScannedLines: replay.ScannedLines,
			MatchCount:   replay.MatchCount,
			SampleIPs:    sampleIPs,
			Samples:      samples,
			ReplayedAt:   replay.ReplayedAt,
		})
	}
}

func (s *Server) handleAIApproveDraft(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			writeServiceError(w, r, "AI service", &apperr.Error{Code: protocol.ErrCodeInternal, Message: "AI service is not configured"})
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		draft, err := service.Approve(r.Context(), id, user.Username, requestRemoteIP(r))
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		WriteJSON(w, http.StatusOK, newAIDraftView(draft))
	}
}

func (s *Server) handleAIRejectDraft(service AIService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if service == nil {
			writeServiceError(w, r, "AI service", &apperr.Error{Code: protocol.ErrCodeInternal, Message: "AI service is not configured"})
			return
		}
		user, ok := requireUser(w, r)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		draft, err := service.Reject(r.Context(), id, user.Username, requestRemoteIP(r))
		if err != nil {
			writeServiceError(w, r, "AI request", err)
			return
		}
		WriteJSON(w, http.StatusOK, newAIDraftView(draft))
	}
}
