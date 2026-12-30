package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/ai"
	"github.com/fugare/fugare/internal/ai/pageaction"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const aiChatTestBaseMS = int64(1_700_000_000_000)

type chatLLMScript struct {
	mu       sync.Mutex
	handlers []func(call int, req map[string]any) (int, string)
	requests []map[string]any
	headers  []http.Header
	paths    []string
}

func newChatLLMServer(t *testing.T, handlers ...func(int, map[string]any) (int, string)) (*httptest.Server, *chatLLMScript) {
	t.Helper()
	script := &chatLLMScript{handlers: handlers}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		script.mu.Lock()
		n := len(script.requests)
		script.requests = append(script.requests, req)
		script.headers = append(script.headers, r.Header.Clone())
		script.paths = append(script.paths, r.URL.Path)
		var h func(int, map[string]any) (int, string)
		if n < len(script.handlers) {
			h = script.handlers[n]
		}
		script.mu.Unlock()
		if h == nil {
			http.Error(w, "no scripted LLM response", http.StatusInternalServerError)
			return
		}
		status, resp := h(n, req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	return srv, script
}

func (s *chatLLMScript) snapshot() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]any(nil), s.requests...)
}

func (s *chatLLMScript) snapshotHeadersAndPaths() ([]http.Header, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers...), append([]string(nil), s.paths...)
}

func chatCompletionJSON(content string, toolCalls ...map[string]any) string {
	msg := map[string]any{"role": "assistant", "content": content}
	if len(toolCalls) > 0 {
		msg["tool_calls"] = toolCalls
	}
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{"message": msg, "finish_reason": "stop"}},
	})
	return string(data)
}

func chatToolCallSpec(id, name, arguments string) map[string]any {
	return map[string]any{
		"id":   id,
		"type": "function",
		"function": map[string]any{
			"name":      name,
			"arguments": arguments,
		},
	}
}

func chatFinalHandler(reply string) func(int, map[string]any) (int, string) {
	return func(int, map[string]any) (int, string) {
		out, _ := json.Marshal(map[string]string{"reply": reply})
		return http.StatusOK, chatCompletionJSON(string(out))
	}
}

func chatToolHandler(id, name, arguments string) func(int, map[string]any) (int, string) {
	return func(int, map[string]any) (int, string) {
		return http.StatusOK, chatCompletionJSON("", chatToolCallSpec(id, name, arguments))
	}
}

func chatContentHandler(content string) func(int, map[string]any) (int, string) {
	return func(int, map[string]any) (int, string) {
		return http.StatusOK, chatCompletionJSON(content)
	}
}

func chatStreamChunkJSON(content string) string {
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{
			"index": 0,
			"delta": map[string]any{"content": content},
		}},
	})
	return string(data)
}

func chatStreamFinishJSON(reason string) string {
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": reason,
		}},
	})
	return string(data)
}

func chatStreamSSE(deltas ...string) string {
	var b strings.Builder
	for _, delta := range deltas {
		b.WriteString("data: " + chatStreamChunkJSON(delta) + "\n\n")
	}
	b.WriteString("data: " + chatStreamFinishJSON("stop") + "\n\n")
	b.WriteString("data: [DONE]\n\n")
	return b.String()
}

func chatStreamSSEHandler(deltas ...string) func(int, map[string]any) (int, string) {
	return func(int, map[string]any) (int, string) {
		return http.StatusOK, chatStreamSSE(deltas...)
	}
}

func chatTestRule(id string) protocol.Rule {
	return protocol.Rule{
		ID:      id,
		Name:    "SSH brute force " + id,
		Enabled: true,
		Version: 1,
		Parser:  protocol.ParserSSHD,
		Conditions: []protocol.Condition{
			{Field: "result", Operator: protocol.OperatorEq, Value: "failed"},
		},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            protocol.ScopeGlobal,
		MaxBansPerMinute: 3,
	}
}

func chatRuleJSON(t *testing.T, rule protocol.Rule) string {
	t.Helper()
	data, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("marshal rule: %v", err)
	}
	return string(data)
}

func chatValidPageContextJSON(t *testing.T) string {
	t.Helper()
	page := map[string]any{
		"key":   "decisions",
		"title": "封禁",
		"route": map[string]any{
			"segments": []string{"decisions"},
			"query":    map[string]string{"status": "active", "ip": "203.0.113.7"},
		},
		"state": map[string]any{
			"filters": map[string]any{"status": "active", "scope": ""},
		},
		"capabilities": []map[string]any{
			{"action": "set_filter", "fields": []string{"server_id", "scope", "status", "ip"}},
			{"action": "prefill_ban"},
		},
	}
	data, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("marshal page: %v", err)
	}
	return string(data)
}

type aiChatTestEnv struct {
	t   *testing.T
	ctx context.Context
	st  *store.Store
	svc *AIChatService
}

func newAIChatTestEnv(t *testing.T, lookupEnv func(string) string) *aiChatTestEnv {
	t.Helper()
	st, _ := newApplicationTestStore(t)
	backend := NewAIBackend(st, AIBackendOptions{Now: func() int64 { return aiChatTestBaseMS }})
	svc := NewAIChatService(st, AIChatServiceOptions{Backend: backend, LookupEnv: lookupEnv})
	return &aiChatTestEnv{t: t, ctx: context.Background(), st: st, svc: svc}
}

func (e *aiChatTestEnv) enableLLM(baseURL string) {
	e.t.Helper()
	settings, err := e.st.GetSettings(e.ctx)
	if err != nil {
		e.t.Fatalf("GetSettings: %v", err)
	}
	settings.LLMBaseURL = baseURL
	settings.LLMModel = "test-model"
	settings.LLMTimeoutSeconds = 5
	if err := e.st.PutSettings(e.ctx, settings); err != nil {
		e.t.Fatalf("PutSettings: %v", err)
	}
}

func chatRequestMessages(t *testing.T, req map[string]any) []map[string]any {
	t.Helper()
	raw, _ := req["messages"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		msg, _ := item.(map[string]any)
		out = append(out, msg)
	}
	return out
}

func chatRequestToolNames(t *testing.T, req map[string]any) []string {
	t.Helper()
	raw, _ := req["tools"].([]any)
	names := make([]string, 0, len(raw))
	for _, item := range raw {
		tool, _ := item.(map[string]any)
		fn, _ := tool["function"].(map[string]any)
		name, _ := fn["name"].(string)
		names = append(names, name)
	}
	return names
}

func runAIChatStream(t *testing.T, stream *AIChatStream) ([]AIChatStreamEvent, error) {
	t.Helper()
	var events []AIChatStreamEvent
	err := stream.Run(func(event AIChatStreamEvent) error {
		events = append(events, event)
		return nil
	})
	return events, err
}

func lastAIChatEvent(t *testing.T, events []AIChatStreamEvent) AIChatStreamEvent {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("no stream events emitted")
	}
	return events[len(events)-1]
}

func TestAIChatServiceChat(t *testing.T) {
	t.Run("not configured returns LLM_NOT_CONFIGURED", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		res, err := env.svc.Chat(env.ctx, "hello", "admin")
		if err == nil || res != nil {
			t.Fatalf("Chat = (%v, %v), want not configured error", res, err)
		}
		if !errors.Is(err, ai.ErrNotConfigured) {
			t.Fatalf("err = %v, want ai.ErrNotConfigured", err)
		}
		if got := apperr.Code(err); got != protocol.ErrCodeLLMNotConfigured {
			t.Fatalf("apperr.Code = %q, want %q", got, protocol.ErrCodeLLMNotConfigured)
		}
	})

	t.Run("validates message", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		for _, tc := range []struct {
			name    string
			message string
			want    string
		}{
			{"empty", "   ", "message is required"},
			{"oversized", strings.Repeat("a", MaxChatMessageBytes+1), "message is too large"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res, err := env.svc.Chat(env.ctx, tc.message, "admin")
				if err == nil || res != nil {
					t.Fatalf("Chat = (%v, %v), want validation error", res, err)
				}
				if got := apperr.Code(err); got != protocol.ErrCodeValidationError {
					t.Fatalf("apperr.Code = %q, want VALIDATION_ERROR", got)
				}
				if err.Error() != tc.want {
					t.Fatalf("err = %q, want %q", err.Error(), tc.want)
				}
			})
		}
	})

	t.Run("loads stored settings with environment fallback", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(key string) string {
			switch key {
			case "FUGARE_LLM_API_KEY":
				return "env-key"
			case "FUGARE_LLM_TIMEOUT_SECONDS":
				return "12"
			default:
				return ""
			}
		})
		srv, script := newChatLLMServer(t, chatFinalHandler("ok"))
		env.enableLLM(srv.URL + "/v1/")
		res, err := env.svc.Chat(env.ctx, "hi", "admin")
		if err != nil {
			t.Fatalf("Chat: %v", err)
		}
		if res.Reply != "ok" {
			t.Fatalf("reply = %q, want ok", res.Reply)
		}
		headers, paths := script.snapshotHeadersAndPaths()
		if len(paths) != 1 || paths[0] != "/v1/chat/completions" {
			t.Fatalf("paths = %v, want [/v1/chat/completions]", paths)
		}
		if gotAuth := headers[0].Get("Authorization"); gotAuth != "Bearer env-key" {
			t.Fatalf("Authorization = %q, want env fallback key", gotAuth)
		}
		reqs := script.snapshot()
		if len(reqs) != 1 {
			t.Fatalf("LLM requests = %d, want 1", len(reqs))
		}
		if reqs[0]["model"] != "test-model" {
			t.Fatalf("model = %v, want stored test-model", reqs[0]["model"])
		}
	})

	t.Run("env-only configuration works without stored settings", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(key string) string {
			switch key {
			case "FUGARE_LLM_BASE_URL":
				return envBaseURL(t)
			case "FUGARE_LLM_MODEL":
				return "env-model"
			default:
				return ""
			}
		})
		res, err := env.svc.Chat(env.ctx, "hi", "admin")
		if err != nil {
			t.Fatalf("Chat: %v", err)
		}
		if res.Reply != "ok" {
			t.Fatalf("reply = %q, want ok", res.Reply)
		}
	})

	t.Run("returns reply, tool calls, and creates pending draft", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		rule := chatTestRule("rule-chat-draft")
		srv, script := newChatLLMServer(t,
			chatToolHandler("call-1", ai.ToolDraftRule, `{"rule":`+chatRuleJSON(t, rule)+`,"summary":"block failed root logins"}`),
			chatFinalHandler("Drafted a pending SSH rule for review."),
		)
		env.enableLLM(srv.URL + "/v1")

		res, err := env.svc.Chat(env.ctx, "  draft a rule for failed SSH logins  ", "admin")
		if err != nil {
			t.Fatalf("Chat: %v", err)
		}
		if res.Reply != "Drafted a pending SSH rule for review." {
			t.Fatalf("reply = %q", res.Reply)
		}
		if len(res.ToolCalls) != 1 || res.ToolCalls[0].Name != ai.ToolDraftRule {
			t.Fatalf("tool_calls = %+v, want one draft_rule call", res.ToolCalls)
		}
		if !strings.Contains(res.ToolCalls[0].Arguments, rule.ID) || res.ToolCalls[0].ResultSummary == "" {
			t.Fatalf("tool call = %+v", res.ToolCalls[0])
		}
		if res.DraftID == "" {
			t.Fatal("chat result missing draft_id")
		}
		draft, err := env.st.GetAIDraft(env.ctx, res.DraftID)
		if err != nil {
			t.Fatalf("GetAIDraft: %v", err)
		}
		if draft.Status != store.DraftStatusPending || draft.CreatedBy != "admin" || draft.Summary != "block failed root logins" {
			t.Fatalf("draft = %+v", draft)
		}
		if draft.Rule.ID != rule.ID || draft.Rule.Threshold != rule.Threshold {
			t.Fatalf("draft rule = %+v, want %+v", draft.Rule, rule)
		}
		if rules, err := env.st.ListRules(env.ctx); err != nil || len(rules) != 0 {
			t.Fatalf("rules after draft = %+v, err=%v, want none", rules, err)
		}
		reqs := script.snapshot()
		if len(reqs) != 2 {
			t.Fatalf("LLM requests = %d, want 2", len(reqs))
		}
		messages := chatRequestMessages(t, reqs[0])
		if len(messages) != 2 {
			t.Fatalf("first request messages = %d, want 2", len(messages))
		}
		if sys, _ := messages[0]["content"].(string); sys != ai.SystemPrompt {
			t.Fatalf("system prompt = %q, want SystemPrompt", sys)
		}
		if user, _ := messages[1]["content"].(string); user != "draft a rule for failed SSH logins" {
			t.Fatalf("user message = %q, want trimmed message", user)
		}
		if tools := chatRequestToolNames(t, reqs[0]); len(tools) != 6 {
			t.Fatalf("chat tools = %v, want 6", tools)
		}
	})

	t.Run("no tools response serializes empty tool_calls array", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		srv, _ := newChatLLMServer(t, chatFinalHandler("just a reply"))
		env.enableLLM(srv.URL + "/v1")

		res, err := env.svc.Chat(env.ctx, "hello", "admin")
		if err != nil {
			t.Fatalf("Chat: %v", err)
		}
		if res.ToolCalls == nil || len(res.ToolCalls) != 0 {
			t.Fatalf("tool_calls = %#v, want non-nil empty slice", res.ToolCalls)
		}
		data, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("marshal result: %v", err)
		}
		if string(data) != `{"reply":"just a reply","tool_calls":[]}` {
			t.Fatalf("result JSON = %s", data)
		}
	})

	t.Run("upstream failure keeps LLM_ERROR", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		srv, _ := newChatLLMServer(t, func(int, map[string]any) (int, string) {
			return http.StatusBadGateway, `{"error":{"message":"upstream down"}}`
		})
		env.enableLLM(srv.URL + "/v1")

		_, err := env.svc.Chat(env.ctx, "hello", "admin")
		if err == nil {
			t.Fatal("Chat succeeded despite upstream failure")
		}
		if got := apperr.Code(err); got != protocol.ErrCodeLLMError {
			t.Fatalf("apperr.Code = %q, want LLM_ERROR", got)
		}
		if !strings.Contains(err.Error(), "HTTP 502") {
			t.Fatalf("err = %v, want HTTP 502 detail", err)
		}
	})
}

func envBaseURL(t *testing.T) string {
	t.Helper()
	srv, _ := newChatLLMServer(t, chatFinalHandler("ok"))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1"
}

func TestAIChatServiceStream(t *testing.T) {
	t.Run("event JSON matches SSE payload fields", func(t *testing.T) {
		cases := []struct {
			event AIChatStreamEvent
			name  string
			want  string
		}{
			{AIChatDeltaEvent{Text: "hi"}, "delta", `{"text":"hi"}`},
			{AIChatToolEvent{Name: "draft_rule", Arguments: "{}", ResultSummary: "ok", DraftID: "d1"}, "tool", `{"name":"draft_rule","arguments":"{}","result_summary":"ok","draft_id":"d1"}`},
			{AIChatToolEvent{Name: "list_servers", Arguments: "{}", ResultSummary: "ok"}, "tool", `{"name":"list_servers","arguments":"{}","result_summary":"ok"}`},
			{AIChatActionEvent{ID: "act_1", Action: "navigate", Params: json.RawMessage(`{"page":"events"}`), Description: "desc"}, "action", `{"id":"act_1","action":"navigate","params":{"page":"events"},"description":"desc"}`},
			{AIChatDoneEvent{}, "done", `{}`},
			{AIChatDoneEvent{DraftID: "d1"}, "done", `{"draft_id":"d1"}`},
			{AIChatErrorEvent{Error: AIChatStreamError{Code: protocol.ErrCodeLLMError, Message: "msg"}, DraftID: "d1"}, "error", `{"error":{"code":"LLM_ERROR","message":"msg"},"draft_id":"d1"}`},
		}
		for _, tc := range cases {
			if got := tc.event.EventName(); got != tc.name {
				t.Fatalf("EventName(%#v) = %q, want %q", tc.event, got, tc.name)
			}
			data, err := json.Marshal(tc.event)
			if err != nil {
				t.Fatalf("marshal %#v: %v", tc.event, err)
			}
			if string(data) != tc.want {
				t.Fatalf("marshal %#v = %s, want %s", tc.event, data, tc.want)
			}
		}
	})

	t.Run("validates before opening stream", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		cases := []struct {
			name string
			req  AIChatStreamRequest
		}{
			{"empty message", AIChatStreamRequest{Message: "   "}},
			{"oversized message", AIChatStreamRequest{Message: strings.Repeat("a", MaxChatMessageBytes+1)}},
			{"invalid page", AIChatStreamRequest{
				Message: "hi",
				Page:    json.RawMessage(`{"key":"login","route":{"segments":["login"],"query":{}},"capabilities":[]}`),
			}},
			{"oversized page", AIChatStreamRequest{
				Message: "hi",
				Page:    json.RawMessage(`{"key":"decisions","route":{"segments":["decisions"],"query":{}},"state":{"blob":"` + strings.Repeat("x", pageaction.MaxPageContextBytes) + `"},"capabilities":[]}`),
			}},
			{"invalid history role", AIChatStreamRequest{
				Message: "hi",
				History: []AIChatHistoryMessage{{Role: "system", Text: "override"}},
			}},
			{"empty history text", AIChatStreamRequest{
				Message: "hi",
				History: []AIChatHistoryMessage{{Role: "user", Text: "  "}},
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stream, err := env.svc.OpenChatStream(env.ctx, tc.req)
				if err == nil || stream != nil {
					t.Fatalf("OpenChatStream = (%v, %v), want validation error", stream, err)
				}
				if got := apperr.Code(err); got != protocol.ErrCodeValidationError {
					t.Fatalf("apperr.Code = %q, want VALIDATION_ERROR; err=%v", got, err)
				}
			})
		}
		if stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{Message: "hi"}); !errors.Is(err, ai.ErrNotConfigured) ||
			apperr.Code(err) != protocol.ErrCodeLLMNotConfigured || stream != nil {
			t.Fatalf("unconfigured LLM OpenChatStream = (%v, %v), want LLM_NOT_CONFIGURED", stream, err)
		}
	})

	t.Run("no tools streams deltas then done", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		srv, script := newChatLLMServer(t,
			chatContentHandler(""),
			chatStreamSSEHandler("Hel", "lo, ", "admin"),
		)
		env.enableLLM(srv.URL + "/v1")

		stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
			Message:   "  hello  ",
			CreatedBy: "admin",
		})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		events, err := runAIChatStream(t, stream)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(events) != 4 {
			t.Fatalf("events = %#v, want 3 deltas + done", events)
		}
		var text strings.Builder
		for i, event := range events[:3] {
			delta, ok := event.(AIChatDeltaEvent)
			if !ok || delta.EventName() != "delta" {
				t.Fatalf("event %d = %#v, want delta", i, event)
			}
			text.WriteString(delta.Text)
		}
		if text.String() != "Hello, admin" {
			t.Fatalf("streamed text = %q, want Hello, admin", text.String())
		}
		done, ok := events[3].(AIChatDoneEvent)
		if !ok || done.EventName() != "done" || done.DraftID != "" {
			t.Fatalf("last event = %#v, want done without draft_id", events[3])
		}
		eventJSON, _ := json.Marshal(done)
		if string(eventJSON) != `{}` {
			t.Fatalf("done event JSON = %s, want {}", eventJSON)
		}

		reqs := script.snapshot()
		if len(reqs) != 2 {
			t.Fatalf("LLM requests = %d, want 2 (tool planning + final stream)", len(reqs))
		}
		for i, req := range reqs {
			messages := chatRequestMessages(t, req)
			if len(messages) == 0 {
				t.Fatalf("request %d has no messages", i)
			}
			if sys, _ := messages[0]["content"].(string); sys != ai.StreamSystemPrompt {
				t.Fatalf("request %d system message = %q, want StreamSystemPrompt", i, sys)
			}
		}
		firstTools := chatRequestToolNames(t, reqs[0])
		if len(firstTools) != 7 {
			t.Fatalf("streaming tool list = %v, want 6 read-only tools + page_action", firstTools)
		}
		foundPageAction := false
		for _, name := range firstTools {
			if name == pageaction.ToolPageAction {
				foundPageAction = true
			}
		}
		if !foundPageAction {
			t.Fatalf("streaming tool list %v missing page_action", firstTools)
		}
		if streamTrue, _ := reqs[1]["stream"].(bool); !streamTrue {
			t.Fatalf("final request stream = %v, want true", reqs[1]["stream"])
		}
		if _, hasTools := reqs[1]["tools"]; hasTools {
			t.Fatalf("final streaming request must not include tools: %v", reqs[1]["tools"])
		}
		if stream == nil {
			t.Fatal("stream became nil")
		}
	})

	t.Run("tool rounds emit tool events and wrapped results", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		srv, script := newChatLLMServer(t,
			chatToolHandler("c1", ai.ToolListServers, `{}`),
			chatToolHandler("c2", ai.ToolListDecisions, `{"limit":3}`),
			chatContentHandler(""),
			chatStreamSSEHandler("All done."),
		)
		env.enableLLM(srv.URL + "/v1")

		stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
			Message:   "check the center",
			CreatedBy: "admin",
		})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		events, err := runAIChatStream(t, stream)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(events) != 4 {
			t.Fatalf("events = %#v, want 2 tools, delta, done", events)
		}
		var names []string
		for _, event := range events {
			if tool, ok := event.(AIChatToolEvent); ok {
				names = append(names, tool.Name)
				if tool.Arguments == "" || tool.ResultSummary == "" || tool.DraftID != "" {
					t.Fatalf("tool event = %+v", tool)
				}
			}
		}
		if len(names) != 2 || names[0] != ai.ToolListServers || names[1] != ai.ToolListDecisions {
			t.Fatalf("tool events = %v, want [list_servers list_decisions]", names)
		}
		if delta, ok := events[2].(AIChatDeltaEvent); !ok || delta.Text != "All done." {
			t.Fatalf("delta event = %#v", events[2])
		}
		if done, ok := events[3].(AIChatDoneEvent); !ok || done.DraftID != "" {
			t.Fatalf("last event = %#v, want done", events[3])
		}
		reqs := script.snapshot()
		if len(reqs) != 4 {
			t.Fatalf("LLM requests = %d, want 4", len(reqs))
		}
		for i := 0; i < 3; i++ {
			if tools := chatRequestToolNames(t, reqs[i]); len(tools) != 7 {
				t.Fatalf("request %d tools = %v, want 7", i, tools)
			}
		}
		foundWrappedTool := false
		for _, msg := range chatRequestMessages(t, reqs[2]) {
			if msg["role"] != "tool" {
				continue
			}
			content, _ := msg["content"].(string)
			if !strings.Contains(content, `"untrusted":true`) || !strings.Contains(content, ai.UntrustedNotice) {
				t.Fatalf("tool message not wrapped as untrusted: %q", content)
			}
			foundWrappedTool = true
		}
		if !foundWrappedTool {
			t.Fatal("third planning request missing tool messages")
		}
		if _, hasTools := reqs[3]["tools"]; hasTools {
			t.Fatalf("final streaming request must not include tools: %v", reqs[3]["tools"])
		}
		foundWrappedResult := false
		for _, msg := range chatRequestMessages(t, reqs[3]) {
			content, _ := msg["content"].(string)
			if strings.Contains(content, streamToolResultsPrefix) &&
				strings.Contains(content, `"untrusted":true`) && strings.Contains(content, ai.UntrustedNotice) {
				foundWrappedResult = true
			}
		}
		if !foundWrappedResult {
			t.Fatal("final streaming request missing untrusted-wrapped tool results")
		}
	})

	t.Run("page_action queues actions and validates against target page", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		srv, _ := newChatLLMServer(t,
			func(int, map[string]any) (int, string) {
				return http.StatusOK, chatCompletionJSON("",
					chatToolCallSpec("c1", pageaction.ToolPageAction, `{"action":"navigate","params":{"page":"events"}}`),
					chatToolCallSpec("c2", pageaction.ToolPageAction, `{"action":"set_filter","params":{"fields":{"kind":"rule_match","ip":"203.0.113.5"}}}`),
					chatToolCallSpec("c3", pageaction.ToolPageAction, `{"action":"open_event","params":{"event_id":" evt-1 "}}`),
				)
			},
			chatContentHandler(""),
			chatStreamSSEHandler("queued"),
		)
		env.enableLLM(srv.URL + "/v1")

		stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
			Message:   "go to events and filter rule matches",
			Page:      json.RawMessage(chatValidPageContextJSON(t)),
			CreatedBy: "admin",
		})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		events, err := runAIChatStream(t, stream)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		var actions []AIChatActionEvent
		order := make([]string, 0, len(events))
		for _, event := range events {
			order = append(order, event.EventName())
			if action, ok := event.(AIChatActionEvent); ok {
				actions = append(actions, action)
			}
			if ev, ok := event.(AIChatErrorEvent); ok {
				t.Fatalf("unexpected error event: %+v", ev)
			}
		}
		if len(actions) != 3 {
			t.Fatalf("action events = %+v, want 3", actions)
		}
		wantIDs := []string{"act_1", "act_2", "act_3"}
		wantActions := []string{pageaction.PageActionNavigate, pageaction.PageActionSetFilter, pageaction.PageActionOpenEvent}
		for i, action := range actions {
			if action.ID != wantIDs[i] || action.Action != wantActions[i] || action.Description == "" {
				t.Fatalf("action %d = %+v", i, action)
			}
		}
		if !strings.Contains(actions[1].Description, "事件类型=rule_match") {
			t.Fatalf("set_filter description = %q", actions[1].Description)
		}
		var filterParams struct {
			Fields map[string]string `json:"fields"`
		}
		if err := json.Unmarshal(actions[1].Params, &filterParams); err != nil {
			t.Fatalf("set_filter params: %v", err)
		}
		if filterParams.Fields["kind"] != "rule_match" || filterParams.Fields["ip"] != "203.0.113.5" {
			t.Fatalf("set_filter fields = %+v", filterParams.Fields)
		}
		var openParams map[string]any
		if err := json.Unmarshal(actions[2].Params, &openParams); err != nil {
			t.Fatalf("open_event params: %v", err)
		}
		if openParams["event_id"] != "evt-1" {
			t.Fatalf("open_event params = %v", openParams)
		}
		wantOrder := []string{"action", "tool", "action", "tool", "action", "tool", "delta", "done"}
		if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("event order = %v, want %v", order, wantOrder)
		}
		actionJSON, _ := json.Marshal(actions[0])
		if !strings.Contains(string(actionJSON), `"id":"act_1"`) {
			t.Fatalf("action event JSON = %s", actionJSON)
		}
	})

	t.Run("invalid page_action is fed back to the model", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		srv, script := newChatLLMServer(t,
			chatToolHandler("c1", pageaction.ToolPageAction, `{"action":"ban_ip","params":{"ip":"203.0.113.7"}}`),
			chatContentHandler(""),
			chatStreamSSEHandler("corrected without action"),
		)
		env.enableLLM(srv.URL + "/v1")
		stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
			Message: "ban it",
			Page:    json.RawMessage(chatValidPageContextJSON(t)),
		})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		events, err := runAIChatStream(t, stream)
		if err != nil {
			t.Fatalf("Run returned error despite feedback path: %v", err)
		}
		actionCount := 0
		toolRejected := false
		for _, event := range events {
			switch ev := event.(type) {
			case AIChatActionEvent:
				actionCount++
			case AIChatToolEvent:
				if ev.Name == pageaction.ToolPageAction && strings.Contains(ev.ResultSummary, "rejected") {
					toolRejected = true
				}
			case AIChatErrorEvent:
				t.Fatalf("unexpected stream error event: %+v", ev)
			}
		}
		if actionCount != 0 {
			t.Fatalf("invalid action queued %d actions, want 0", actionCount)
		}
		if !toolRejected {
			t.Fatalf("expected a rejected page_action tool event: %#v", events)
		}
		if _, ok := lastAIChatEvent(t, events).(AIChatDoneEvent); !ok {
			t.Fatalf("last event = %#v, want done", lastAIChatEvent(t, events))
		}
		reqs := script.snapshot()
		if len(reqs) != 3 {
			t.Fatalf("LLM requests = %d, want 3", len(reqs))
		}
		foundFeedback := false
		for _, msg := range chatRequestMessages(t, reqs[1]) {
			if msg["role"] != "tool" {
				continue
			}
			content, _ := msg["content"].(string)
			if strings.Contains(content, "ban_ip") && strings.Contains(content, "page_action") &&
				strings.Contains(content, ai.UntrustedNotice) {
				foundFeedback = true
			}
		}
		if !foundFeedback {
			t.Fatalf("second planning request missing page_action rejection tool result")
		}
	})

	t.Run("draft_rule draft_id on tool, done, and error events", func(t *testing.T) {
		t.Run("tool and done carry draft_id", func(t *testing.T) {
			env := newAIChatTestEnv(t, func(string) string { return "" })
			rule := chatTestRule("rule-stream-draft")
			srv, _ := newChatLLMServer(t,
				chatToolHandler("c1", ai.ToolDraftRule, `{"rule":`+chatRuleJSON(t, rule)+`,"summary":"stream draft"}`),
				chatContentHandler(""),
				chatStreamSSEHandler("Draft created."),
			)
			env.enableLLM(srv.URL + "/v1")
			stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
				Message:   "draft a rule",
				CreatedBy: "admin",
			})
			if err != nil {
				t.Fatalf("OpenChatStream: %v", err)
			}
			events, err := runAIChatStream(t, stream)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			var draftID string
			for _, event := range events {
				if tool, ok := event.(AIChatToolEvent); ok && tool.Name == ai.ToolDraftRule {
					draftID = tool.DraftID
				}
			}
			if draftID == "" {
				t.Fatalf("draft_rule tool event missing draft_id: %#v", events)
			}
			done, ok := lastAIChatEvent(t, events).(AIChatDoneEvent)
			if !ok || done.DraftID != draftID {
				t.Fatalf("done event = %#v, want draft_id %q", lastAIChatEvent(t, events), draftID)
			}
			draft, err := env.st.GetAIDraft(env.ctx, draftID)
			if err != nil {
				t.Fatalf("GetAIDraft: %v", err)
			}
			if draft.Status != store.DraftStatusPending || draft.CreatedBy != "admin" || draft.Summary != "stream draft" {
				t.Fatalf("draft = %+v", draft)
			}
			if rules, err := env.st.ListRules(env.ctx); err != nil || len(rules) != 0 {
				t.Fatalf("rules after draft = %+v, err=%v, want none", rules, err)
			}
		})

		t.Run("final stream failure error event carries draft_id", func(t *testing.T) {
			env := newAIChatTestEnv(t, func(string) string { return "" })
			rule := chatTestRule("rule-stream-draft-fail")
			srv, _ := newChatLLMServer(t,
				chatToolHandler("c1", ai.ToolDraftRule, `{"rule":`+chatRuleJSON(t, rule)+`,"summary":"will fail later"}`),
				chatContentHandler(""),
				func(int, map[string]any) (int, string) {
					return http.StatusBadGateway, `{"error":{"message":"upstream down"}}`
				},
			)
			env.enableLLM(srv.URL + "/v1")
			stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
				Message:   "draft a rule",
				CreatedBy: "admin",
			})
			if err != nil {
				t.Fatalf("OpenChatStream: %v", err)
			}
			events, err := runAIChatStream(t, stream)
			if err == nil {
				t.Fatal("Run succeeded despite final stream failure")
			}
			var toolDraftID string
			for _, event := range events {
				if tool, ok := event.(AIChatToolEvent); ok && tool.Name == ai.ToolDraftRule {
					toolDraftID = tool.DraftID
				}
				if _, ok := event.(AIChatDoneEvent); ok {
					t.Fatalf("unexpected done event after final stream failure: %#v", event)
				}
			}
			if toolDraftID == "" {
				t.Fatalf("tool event missing draft_id: %#v", events)
			}
			streamErr, ok := lastAIChatEvent(t, events).(AIChatErrorEvent)
			if !ok {
				t.Fatalf("last event = %#v, want error event", lastAIChatEvent(t, events))
			}
			if streamErr.Error.Code != protocol.ErrCodeLLMError || streamErr.DraftID != toolDraftID {
				t.Fatalf("error event = %+v, want LLM_ERROR with draft_id %q", streamErr, toolDraftID)
			}
			if !strings.HasPrefix(streamErr.Error.Message, "LLM request failed:") {
				t.Fatalf("error message = %q, want public LLM request failure", streamErr.Error.Message)
			}
			if entry, err := env.st.GetAIDraft(env.ctx, toolDraftID); err != nil || entry.Status != store.DraftStatusPending {
				t.Fatalf("draft after failed final stream = %+v, err=%v, want pending", entry, err)
			}
		})
	})

	t.Run("history and page snapshot are bounded and sent upstream", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		history := make([]AIChatHistoryMessage, 0, 15)
		for i := 0; i < 15; i++ {
			role := "user"
			if i%2 == 1 {
				role = "assistant"
			}
			history = append(history, AIChatHistoryMessage{Role: role, Text: fmt.Sprintf("h%02d", i)})
		}
		srv, script := newChatLLMServer(t, chatContentHandler(""), chatStreamSSEHandler("ok"))
		env.enableLLM(srv.URL + "/v1")
		stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{
			Message: "current question",
			Page:    json.RawMessage(chatValidPageContextJSON(t)),
			History: history,
		})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		if _, err := runAIChatStream(t, stream); err != nil {
			t.Fatalf("Run: %v", err)
		}
		reqs := script.snapshot()
		if len(reqs) != 2 {
			t.Fatalf("LLM requests = %d, want 2", len(reqs))
		}
		for i, req := range reqs {
			messages := chatRequestMessages(t, req)
			var historyTexts []string
			pageFound := false
			currentCount := 0
			for _, msg := range messages {
				role, _ := msg["role"].(string)
				content, _ := msg["content"].(string)
				if content == "current question" && role == "user" {
					currentCount++
				}
				if strings.HasPrefix(content, streamPageContextPrefix) {
					pageFound = true
					if !strings.Contains(content, `"untrusted":true`) ||
						!strings.Contains(content, ai.UntrustedNotice) ||
						!strings.Contains(content, `"key":"decisions"`) {
						t.Fatalf("request %d page snapshot not wrapped/included correctly: %s", i, content)
					}
				}
				if role == "user" || role == "assistant" {
					if strings.HasPrefix(content, "h") && len(content) == 3 {
						historyTexts = append(historyTexts, content)
					}
				}
			}
			if len(historyTexts) != MaxChatHistoryMessages {
				t.Fatalf("request %d history = %v, want last %d messages", i, historyTexts, MaxChatHistoryMessages)
			}
			if historyTexts[0] != "h03" || historyTexts[len(historyTexts)-1] != "h14" {
				t.Fatalf("request %d history = %v, want h03..h14", i, historyTexts)
			}
			if !pageFound {
				t.Fatalf("request %d missing page snapshot", i)
			}
			if currentCount != 1 {
				t.Fatalf("request %d current user message count = %d, want 1", i, currentCount)
			}
		}
	})

	t.Run("context cancel stops reading upstream without terminal event", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		var streamRequests int32
		var mu sync.Mutex
		upstreamCanceled := make(chan struct{}, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			streaming, _ := req["stream"].(bool)
			if !streaming {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, chatCompletionJSON(""))
				return
			}
			mu.Lock()
			streamRequests++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: "+chatStreamChunkJSON("first")+"\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			select {
			case <-r.Context().Done():
				select {
				case upstreamCanceled <- struct{}{}:
				default:
				}
			case <-time.After(2 * time.Second):
			}
		}))
		t.Cleanup(srv.Close)
		env.enableLLM(srv.URL + "/v1")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stream, err := env.svc.OpenChatStream(ctx, AIChatStreamRequest{Message: "cancel me"})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		var events []AIChatStreamEvent
		err = stream.Run(func(event AIChatStreamEvent) error {
			events = append(events, event)
			if delta, ok := event.(AIChatDeltaEvent); ok && delta.Text == "first" {
				cancel()
			}
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err)
		}
		if len(events) != 1 {
			t.Fatalf("events = %#v, want only the first delta", events)
		}
		select {
		case <-upstreamCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("upstream request was not canceled after client context cancellation")
		}
		mu.Lock()
		got := streamRequests
		mu.Unlock()
		if got != 1 {
			t.Fatalf("streaming upstream requests = %d, want 1", got)
		}
	})

	t.Run("tool planning stops after five rounds", func(t *testing.T) {
		env := newAIChatTestEnv(t, func(string) string { return "" })
		handlers := make([]func(int, map[string]any) (int, string), 0, ai.MaxToolRounds+1)
		for i := 0; i < ai.MaxToolRounds; i++ {
			handlers = append(handlers, chatToolHandler(fmt.Sprintf("c%d", i), ai.ToolListServers, `{}`))
		}
		handlers = append(handlers, chatStreamSSEHandler("final"))
		srv, script := newChatLLMServer(t, handlers...)
		env.enableLLM(srv.URL + "/v1")
		stream, err := env.svc.OpenChatStream(env.ctx, AIChatStreamRequest{Message: "loop"})
		if err != nil {
			t.Fatalf("OpenChatStream: %v", err)
		}
		events, err := runAIChatStream(t, stream)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		toolCount := 0
		for _, event := range events {
			if _, ok := event.(AIChatToolEvent); ok {
				toolCount++
			}
		}
		if toolCount != ai.MaxToolRounds {
			t.Fatalf("tool events = %d, want %d", toolCount, ai.MaxToolRounds)
		}
		if _, ok := lastAIChatEvent(t, events).(AIChatDoneEvent); !ok {
			t.Fatalf("last event = %#v, want done", lastAIChatEvent(t, events))
		}
		reqs := script.snapshot()
		if len(reqs) != ai.MaxToolRounds+1 {
			t.Fatalf("LLM requests = %d, want %d", len(reqs), ai.MaxToolRounds+1)
		}
		if tools := chatRequestToolNames(t, reqs[ai.MaxToolRounds]); len(tools) != 0 {
			t.Fatalf("final streaming request tools = %v, want none", tools)
		}
	})
}
