package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

// CompletionMessage is one message sent to the streaming Chat Completions
// endpoint. Streaming requests never carry tools.
type CompletionMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// StreamCompletion sends a tool-free Chat Completions request with
// stream=true. Each text delta is passed to onDelta as soon as its SSE event
// arrives; onDelta may be nil when only the accumulated reply is needed.
//
// The configured client Timeout bounds the wait for the first response byte
// and the idle gap between reads, not the total stream duration; callers
// bound total duration through ctx. HTTP, network, protocol, timeout, and
// cancellation failures wrap ErrLLM. Empty replies, truncated replies, and
// replies exceeding MaxReplyBytes wrap ErrInvalidOutput. The accumulated
// reply is also returned on error so callers can inspect any partial text.
func (c *Client) StreamCompletion(ctx context.Context, messages []CompletionMessage, onDelta func(string) error) (string, error) {
	if c == nil {
		return "", ErrNotConfigured
	}
	if len(messages) == 0 {
		return "", errors.New("ai: messages are required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %v", ErrLLM, err)
	}

	payload, err := json.Marshal(struct {
		Model    string              `json:"model"`
		Messages []CompletionMessage `json:"messages"`
		Stream   bool                `json:"stream"`
	}{Model: c.cfg.Model, Messages: messages, Stream: true})
	if err != nil {
		return "", fmt.Errorf("%w: marshal request: %v", ErrLLM, err)
	}

	timeout := c.cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var idleTimedOut atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		idleTimedOut.Store(true)
		cancel()
	})
	defer timer.Stop()

	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, c.cfg.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("%w: build request: %v", ErrLLM, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	c.applyProviderHeaders(req)

	streamClient := c.streamHTTPClient()
	resp, err := streamClient.Do(req)
	if err != nil {
		return "", streamFailure(ctx, &idleTimedOut, "request failed", timeout, err)
	}
	defer resp.Body.Close()

	reader := &idleResetReader{rc: resp.Body, timer: timer, timeout: timeout}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, readErr := io.ReadAll(io.LimitReader(reader, maxLLMErrorBodyBytes+1))
		if readErr != nil {
			return "", streamFailure(ctx, &idleTimedOut, "read error response", timeout, readErr)
		}
		msg := strings.TrimSpace(string(body))
		if len(msg) > maxLLMErrorBodyBytes {
			msg = protocol.TruncateUTF8(msg, maxLLMErrorBodyBytes)
		}
		return "", fmt.Errorf("%w: HTTP %d: %s", ErrLLM, resp.StatusCode, msg)
	}

	return c.readStreamEvents(ctx, &idleTimedOut, timeout, reader, onDelta)
}

// streamHTTPClient returns the no-total-timeout client used for streaming,
// sharing the transport of the regular HTTP client.
func (c *Client) streamHTTPClient() *http.Client {
	if c.streamClient != nil {
		return c.streamClient
	}
	var transport http.RoundTripper
	if c.httpClient != nil {
		transport = c.httpClient.Transport
	}
	return &http.Client{Transport: transport}
}

type idleResetReader struct {
	rc      io.Reader
	timer   *time.Timer
	timeout time.Duration
}

func (r *idleResetReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	if n > 0 {
		r.timer.Reset(r.timeout)
	}
	return n, err
}

func streamFailure(ctx context.Context, idleTimedOut *atomic.Bool, action string, timeout time.Duration, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w: %s: %v", ErrLLM, action, ctxErr)
	}
	if idleTimedOut.Load() {
		return fmt.Errorf("%w: %s: idle timeout after %s", ErrLLM, action, timeout)
	}
	return fmt.Errorf("%w: %s: %v", ErrLLM, action, err)
}
