package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/ai/pageaction"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/protocol"
)

const (
	// DefaultTimeout is used when the configured LLM timeout is zero.
	DefaultTimeout = 30 * time.Second
	// MaxTimeout is the upper bound applied to the HTTP client timeout.
	MaxTimeout = 600 * time.Second
	// MaxToolRounds is the maximum number of assistant tool-calling rounds
	// completed before the model must produce a final answer.
	MaxToolRounds = 5
	// MaxToolArgumentsBytes bounds the raw JSON arguments of one tool call.
	MaxToolArgumentsBytes = 4 << 20
	// DefaultDraftCreatedBy is the default creator recorded on AI drafts.
	DefaultDraftCreatedBy = "ai"
	maxLLMResponseBytes   = 8 << 20
	maxLLMErrorBodyBytes  = 4096
)

var (
	// ErrNotConfigured is returned when llm_base_url or llm_model is missing.
	ErrNotConfigured = apperr.Sentinel(protocol.ErrCodeLLMNotConfigured, "ai: LLM is not configured")
	// ErrLLM wraps HTTP, network, protocol, and response framing failures from
	// the Chat Completions endpoint.
	ErrLLM = apperr.Sentinel(protocol.ErrCodeLLMError, "ai: LLM request failed")
	// ErrToolNotAllowed marks attempts to invoke a tool outside the read-only
	// registry.
	ErrToolNotAllowed = apperr.Sentinel(protocol.ErrCodeLLMError, "ai: tool is not allowed")
	// ErrInvalidToolCall wraps unknown tools, malformed arguments, and schema
	// violations in model-requested tool calls. It is defined in pageaction so
	// page action validation and tool execution share one sentinel.
	ErrInvalidToolCall = pageaction.ErrInvalidToolCall
	// ErrInvalidOutput wraps violations of the strict final output schema and
	// invalid tool output data.
	ErrInvalidOutput = apperr.Sentinel(protocol.ErrCodeLLMError, "ai: invalid output")
)

func isNilInterface(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// Config is the vendor-neutral OpenAI compatible Chat Completions
// configuration. Ollama is supported by pointing BaseURL at its /v1 endpoint.
type Config struct {
	BaseURL        string
	APIKey         string
	Model          string
	Timeout        time.Duration
	DraftCreatedBy string
}

// Normalize trims configuration values and applies safe defaults.
func (c Config) Normalize() Config {
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	c.APIKey = strings.TrimSpace(c.APIKey)
	c.Model = strings.TrimSpace(c.Model)
	c.DraftCreatedBy = strings.TrimSpace(c.DraftCreatedBy)
	if c.DraftCreatedBy == "" {
		c.DraftCreatedBy = DefaultDraftCreatedBy
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.Timeout > MaxTimeout {
		c.Timeout = MaxTimeout
	}
	return c
}

// Configured reports whether a valid HTTP(S) base URL and a model are present.
func (c Config) Configured() bool {
	return strings.TrimSpace(c.Model) != "" && protocol.ValidateHTTPBaseURL(c.BaseURL) == nil
}

func envValue(getenv func(string) string, keys ...string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, key := range keys {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
	}
	return ""
}

// ConfigFromLookup reads LLM configuration using getenv (nil means
// os.Getenv). BaseURL and Model are required to consider the LLM configured;
// APIKey is optional for endpoints such as local Ollama.
func ConfigFromLookup(getenv func(string) string) Config {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := Config{
		BaseURL: envValue(getenv, "FUGARE_LLM_BASE_URL", "LLM_BASE_URL", "llm_base_url"),
		APIKey:  envValue(getenv, "FUGARE_LLM_API_KEY", "LLM_API_KEY", "llm_api_key"),
		Model:   envValue(getenv, "FUGARE_LLM_MODEL", "LLM_MODEL", "llm_model"),
		Timeout: DefaultTimeout,
	}
	rawTimeout := envValue(getenv, "FUGARE_LLM_TIMEOUT_SECONDS", "LLM_TIMEOUT_SECONDS", "llm_timeout_seconds")
	if rawTimeout != "" {
		if seconds, err := strconv.Atoi(rawTimeout); err == nil && seconds > 0 {
			cfg.Timeout = time.Duration(seconds) * time.Second
		}
	}
	return cfg.Normalize()
}

// ListModels fetches available model IDs from the OpenAI-compatible
// {BaseURL}/models endpoint. APIKey is optional for endpoints such as local
// Ollama. It uses the same timeout and response-size limits as chat requests
// and wraps network, HTTP, and response-format failures in ErrLLM.
func ListModels(ctx context.Context, cfg Config) ([]string, error) {
	cfg = cfg.Normalize()
	if err := protocol.ValidateHTTPBaseURL(cfg.BaseURL); err != nil {
		return nil, fmt.Errorf("%w: invalid llm_base_url %q", ErrNotConfigured, cfg.BaseURL)
	}
	endpoint := cfg.BaseURL + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %v", ErrLLM, err)
	}
	req.Header.Set("Accept", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	client := &http.Client{Timeout: cfg.Timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLLM, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read response: %v", ErrLLM, err)
	}
	if len(body) > maxLLMResponseBytes {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrLLM, maxLLMResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > maxLLMErrorBodyBytes {
			msg = protocol.TruncateUTF8(msg, maxLLMErrorBodyBytes)
		}
		return nil, fmt.Errorf("%w: HTTP %d: %s", ErrLLM, resp.StatusCode, msg)
	}

	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("%w: invalid response JSON: %v", ErrLLM, err)
	}
	models := make([]string, 0, len(parsed.Data))
	seen := make(map[string]bool, len(parsed.Data))
	for _, item := range parsed.Data {
		id := strings.TrimSpace(item.ID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		models = append(models, id)
	}
	return models, nil
}

// ChatOptions controls one chat request.
type ChatOptions struct {
	// CreatedBy is recorded as the creator of drafts created by draft_rule.
	CreatedBy string
}

// ToolCall describes one executed read-only tool call.
type ToolCall struct {
	Name          string `json:"name"`
	Arguments     string `json:"arguments"`
	ResultSummary string `json:"result_summary"`
}

// ChatResult is the single request-response result of Chat. DraftID is set to
// the latest pending draft created by draft_rule, if any.
type ChatResult struct {
	Reply     string     `json:"reply"`
	ToolCalls []ToolCall `json:"tool_calls"`
	DraftID   string     `json:"draft_id,omitempty"`
}

// Client is an OpenAI compatible Chat Completions client wired to a strictly
// read-only tool registry.
type Client struct {
	cfg          Config
	backend      Backend
	registry     *ToolRegistry
	httpClient   *http.Client
	streamClient *http.Client
	sessionID    string
}

// NewClient validates cfg and creates a Client. Missing base URL or model
// returns ErrNotConfigured so callers can degrade AI endpoints without
// affecting the rest of the center.
func NewClient(cfg Config, backend Backend) (*Client, error) {
	if isnil.IsNil(backend) {
		backend = nil
	}
	cfg = cfg.Normalize()
	if !cfg.Configured() {
		return nil, fmt.Errorf("%w: llm_base_url and llm_model are required", ErrNotConfigured)
	}
	httpClient := &http.Client{Timeout: cfg.Timeout}
	return &Client{
		cfg:          cfg,
		backend:      backend,
		registry:     NewReadOnlyToolRegistry(),
		httpClient:   httpClient,
		streamClient: &http.Client{Transport: httpClient.Transport},
		sessionID:    newProviderSessionID(),
	}, nil
}

func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.cfg
}

func (c *Client) Registry() *ToolRegistry {
	if c == nil {
		return nil
	}
	return c.registry
}

// Chat sends one administrator message, executes at most MaxToolRounds rounds
// of read-only tool calls, and validates the model's final JSON output.
func (c *Client) Chat(ctx context.Context, message string) (*ChatResult, error) {
	return c.ChatWithOptions(ctx, message, ChatOptions{})
}

func (c *Client) ChatWithOptions(ctx context.Context, message string, opts ChatOptions) (*ChatResult, error) {
	if c == nil {
		return nil, ErrNotConfigured
	}
	if strings.TrimSpace(message) == "" {
		return nil, errors.New("ai: message is required")
	}
	createdBy := strings.TrimSpace(opts.CreatedBy)
	if createdBy == "" {
		createdBy = c.cfg.DraftCreatedBy
	}
	if createdBy == "" {
		createdBy = DefaultDraftCreatedBy
	}

	messages := []ChatMessage{
		{Role: "system", Content: SystemPrompt},
		{Role: "user", Content: message},
	}
	records := make([]ToolCall, 0)
	draftID := ""
	rounds := 0

	for requestIndex := 0; ; requestIndex++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrLLM, err)
		}
		var tools []chatTool
		if rounds < MaxToolRounds {
			tools = c.registry.openAITools()
		}
		messageResp, err := c.chatCompletion(ctx, messages, tools)
		if err != nil {
			return nil, err
		}
		if len(messageResp.ToolCalls) > 0 {
			if rounds >= MaxToolRounds {
				return nil, fmt.Errorf("%w: model requested tools after %d rounds", ErrLLM, MaxToolRounds)
			}
			for i := range messageResp.ToolCalls {
				if strings.TrimSpace(messageResp.ToolCalls[i].ID) == "" {
					messageResp.ToolCalls[i].ID = fmt.Sprintf("call_%d_%d", requestIndex, i)
				}
				if messageResp.ToolCalls[i].Type == "" {
					messageResp.ToolCalls[i].Type = "function"
				}
				if messageResp.ToolCalls[i].Type != "function" {
					return nil, fmt.Errorf("%w: unsupported tool call type %q", ErrLLM, messageResp.ToolCalls[i].Type)
				}
			}
			assistant := ChatMessage{
				Role:      "assistant",
				Content:   messageResp.Content,
				ToolCalls: messageResp.ToolCalls,
			}
			messages = append(messages, assistant)

			for _, call := range messageResp.ToolCalls {
				exec, err := c.registry.Execute(ctx, c.backend, call.Function.Name, call.Function.Arguments, ExecuteOptions{CreatedBy: createdBy})
				if err != nil {
					return nil, err
				}
				messages = append(messages, ChatMessage{
					Role:       "tool",
					ToolCallID: call.ID,
					Content:    exec.ResultJSON,
				})
				records = append(records, ToolCall{
					Name:          exec.Name,
					Arguments:     exec.Arguments,
					ResultSummary: exec.ResultSummary,
				})
				if exec.DraftID != "" {
					draftID = exec.DraftID
				}
			}
			rounds++
			continue
		}

		out, err := ParseFinalOutput(messageResp.Content)
		if err != nil {
			return nil, err
		}
		return &ChatResult{Reply: out.Reply, ToolCalls: records, DraftID: draftID}, nil
	}
}

// ChatCompletion sends one non-streaming Chat Completions request for the given
// conversation messages. When registry is non-nil its tool definitions are
// offered to the model. It is the low-level primitive for callers that
// orchestrate their own multi-round tool loop; Chat runs the full read-only
// conversation loop.
func (c *Client) ChatCompletion(ctx context.Context, messages []ChatMessage, registry *ToolRegistry) (ChatCompletionResult, error) {
	if c == nil {
		return ChatCompletionResult{}, ErrNotConfigured
	}
	var tools []chatTool
	if registry != nil {
		tools = registry.openAITools()
	}
	out, err := c.chatCompletion(ctx, messages, tools)
	if err != nil {
		return ChatCompletionResult{}, err
	}
	return ChatCompletionResult{Content: out.Content, ToolCalls: out.ToolCalls}, nil
}

// ChatMessage is one message in a Chat Completions conversation. Streaming
// and multi-step tool orchestration callers build the message list with it.
type ChatMessage struct {
	Role       string            `json:"role"`
	Content    string            `json:"content,omitempty"`
	ToolCalls  []ToolCallRequest `json:"tool_calls,omitempty"`
	ToolCallID string            `json:"tool_call_id,omitempty"`
}

// ToolCallFunction is the function name and raw JSON arguments of a model
// requested tool call.
type ToolCallFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolCallRequest is one tool call requested by the model.
type ToolCallRequest struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ToolCallFunction `json:"function"`
}

// ChatCompletionResult is one assistant response from the tool-enabled Chat
// Completions endpoint.
type ChatCompletionResult struct {
	Content   string
	ToolCalls []ToolCallRequest
}

type chatTool struct {
	Type     string       `json:"type"`
	Function chatFunction `json:"function"`
}

type chatFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []ChatMessage `json:"messages"`
	Tools    []chatTool    `json:"tools,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Role      string          `json:"role"`
			Content   json.RawMessage `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error"`
}

func (c *Client) chatCompletion(ctx context.Context, messages []ChatMessage, tools []chatTool) (struct {
	Content   string
	ToolCalls []ToolCallRequest
}, error) {
	var out struct {
		Content   string
		ToolCalls []ToolCallRequest
	}
	reqBody := chatRequest{
		Model:    c.cfg.Model,
		Messages: messages,
		Tools:    tools,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return out, fmt.Errorf("%w: marshal request: %v", ErrLLM, err)
	}
	endpoint := c.cfg.BaseURL + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return out, fmt.Errorf("%w: build request: %v", ErrLLM, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	c.applyProviderHeaders(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrLLM, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLLMResponseBytes+1))
	if err != nil {
		return out, fmt.Errorf("%w: read response: %v", ErrLLM, err)
	}
	if len(body) > maxLLMResponseBytes {
		return out, fmt.Errorf("%w: response exceeds %d bytes", ErrLLM, maxLLMResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > maxLLMErrorBodyBytes {
			msg = protocol.TruncateUTF8(msg, maxLLMErrorBodyBytes)
		}
		return out, fmt.Errorf("%w: HTTP %d: %s", ErrLLM, resp.StatusCode, msg)
	}

	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return out, fmt.Errorf("%w: invalid response JSON: %v", ErrLLM, err)
	}
	if parsed.Error != nil {
		return out, fmt.Errorf("%w: upstream error: %s", ErrLLM, strings.TrimSpace(parsed.Error.Message))
	}
	if len(parsed.Choices) == 0 {
		return out, fmt.Errorf("%w: response has no choices", ErrLLM)
	}
	msg := parsed.Choices[0].Message
	content, err := parseChatContent(msg.Content)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrLLM, err)
	}
	out.Content = content
	for _, tc := range msg.ToolCalls {
		name := strings.TrimSpace(tc.Function.Name)
		if name == "" {
			return out, fmt.Errorf("%w: tool call is missing function name", ErrLLM)
		}
		out.ToolCalls = append(out.ToolCalls, ToolCallRequest{
			ID:   tc.ID,
			Type: tc.Type,
			Function: ToolCallFunction{
				Name:      name,
				Arguments: tc.Function.Arguments,
			},
		})
	}
	return out, nil
}

// parseChatContent extracts assistant text from an OpenAI content field, which
// is normally a string but may be null or an array of text parts.
func parseChatContent(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "", nil
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("invalid message content: %v", err)
		}
		return s, nil
	case '[':
		var parts []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if err := json.Unmarshal(trimmed, &parts); err != nil {
			return "", fmt.Errorf("invalid message content array: %v", err)
		}
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				b.WriteString(p.Text)
			}
		}
		return b.String(), nil
	default:
		return "", errors.New("message content must be a string or text parts array")
	}
}
