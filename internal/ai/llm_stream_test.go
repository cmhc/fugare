package ai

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
	"sync/atomic"
	"testing"
	"time"
)

func streamTestClient(t *testing.T, baseURL string, timeout time.Duration) *Client {
	t.Helper()
	client, err := NewClient(Config{
		BaseURL: baseURL + "/v1",
		APIKey:  "sk-stream",
		Model:   "stream-model",
		Timeout: timeout,
	}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func writeSSE(w http.ResponseWriter, payload string) {
	_, _ = io.WriteString(w, "data: "+payload+"\n\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func streamChunkJSON(content string) string {
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{
			"index": 0,
			"delta": map[string]any{"content": content},
		}},
	})
	return string(data)
}

func streamFinishJSON(reason string) string {
	data, _ := json.Marshal(map[string]any{
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{},
			"finish_reason": reason,
		}},
	})
	return string(data)
}

func TestStreamCompletionNormal(t *testing.T) {
	var method, path, auth, accept, contentType string
	var requestBody map[string]any
	firstSeen := make(chan struct{})
	firstOnce := sync.Once{}
	var sawFirstBeforeFinish atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		path = r.URL.Path
		auth = r.Header.Get("Authorization")
		accept = r.Header.Get("Accept")
		contentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &requestBody)

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, streamChunkJSON("Hel"))

		select {
		case <-firstSeen:
			sawFirstBeforeFinish.Store(true)
		case <-time.After(2 * time.Second):
		}

		writeSSE(w, streamChunkJSON("lo, "))
		writeSSE(w, streamChunkJSON("世界"))
		writeSSE(w, streamFinishJSON("stop"))
		writeSSE(w, "[DONE]")
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, 2*time.Second)
	var deltas []string
	reply, err := client.StreamCompletion(context.Background(), []CompletionMessage{
		{Role: "system", Content: "be brief"},
		{Role: "user", Content: "hi"},
	}, func(delta string) error {
		deltas = append(deltas, delta)
		firstOnce.Do(func() { close(firstSeen) })
		return nil
	})
	if err != nil {
		t.Fatalf("StreamCompletion: %v", err)
	}
	if reply != "Hello, 世界" {
		t.Fatalf("reply = %q, want %q", reply, "Hello, 世界")
	}
	if got := strings.Join(deltas, ""); got != reply {
		t.Fatalf("deltas = %q, want callback increments of %q", got, reply)
	}
	if len(deltas) < 2 {
		t.Fatalf("callback invoked %d times, want per-delta callbacks", len(deltas))
	}
	if !sawFirstBeforeFinish.Load() {
		t.Fatal("callback was not invoked before stream finish markers were written")
	}

	if method != http.MethodPost || path != "/v1/chat/completions" {
		t.Fatalf("request = %s %s, want POST /v1/chat/completions", method, path)
	}
	if auth != "Bearer sk-stream" || accept != "text/event-stream" || contentType != "application/json" {
		t.Fatalf("headers = auth:%q accept:%q content-type:%q", auth, accept, contentType)
	}
	if stream, _ := requestBody["stream"].(bool); !stream {
		t.Fatalf("request stream = %v, want true", requestBody["stream"])
	}
	if _, hasTools := requestBody["tools"]; hasTools {
		t.Fatalf("streaming request unexpectedly included tools: %v", requestBody["tools"])
	}
	if requestBody["model"] != "stream-model" {
		t.Fatalf("request model = %v", requestBody["model"])
	}
}

func TestStreamCompletionUpstreamErrorObject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, `{"error":{"message":"rate limit hit","type":"rate_limit","code":429}}`)
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, 2*time.Second)
	called := false
	reply, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, func(string) error {
		called = true
		return nil
	})
	if !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "rate limit hit") {
		t.Fatalf("error = %v, want ErrLLM with upstream message", err)
	}
	if called || reply != "" {
		t.Fatalf("callback called = %v, reply = %q, want neither", called, reply)
	}
}

func TestStreamCompletionMidStreamDisconnect(t *testing.T) {
	t.Run("eof without end marker", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSE(w, streamChunkJSON("partial"))
		}))
		defer srv.Close()

		client := streamTestClient(t, srv.URL, 2*time.Second)
		reply, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
		if !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "[DONE]") {
			t.Fatalf("error = %v, want ErrLLM for missing end marker", err)
		}
		if reply != "partial" {
			t.Fatalf("partial reply = %q, want partial", reply)
		}
	})

	t.Run("connection reset", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			chunk := "data: " + streamChunkJSON("partial") + "\n\n"
			_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n", len(chunk), chunk)
			_ = buf.Flush()
			_ = conn.Close()
		}))
		defer srv.Close()

		client := streamTestClient(t, srv.URL, 2*time.Second)
		_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
		if !errors.Is(err, ErrLLM) {
			t.Fatalf("error = %v, want ErrLLM for dropped connection", err)
		}
	})
}

func TestStreamCompletionReplyTooLong(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, streamChunkJSON(strings.Repeat("a", MaxReplyBytes-10)))
		writeSSE(w, streamChunkJSON(strings.Repeat("b", 20)))
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, 2*time.Second)
	deltas := 0
	_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, func(string) error {
		deltas++
		return nil
	})
	if !errors.Is(err, ErrInvalidOutput) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %v, want ErrInvalidOutput for oversized reply", err)
	}
	if deltas != 1 {
		t.Fatalf("callback count = %d, want 1 accepted delta", deltas)
	}
}

func TestStreamCompletionContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, streamChunkJSON("first"))
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, 5*time.Second)
	reply, err := client.StreamCompletion(ctx, []CompletionMessage{{Role: "user", Content: "hi"}}, func(string) error {
		cancel()
		return nil
	})
	if !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("error = %v, want ErrLLM with context canceled", err)
	}
	if reply != "first" {
		t.Fatalf("reply = %q, want first", reply)
	}
}

func TestStreamCompletionContinuesPastTimeout(t *testing.T) {
	timeout := 200 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for i := 0; i < 5; i++ {
			if i > 0 {
				time.Sleep(80 * time.Millisecond)
			}
			writeSSE(w, streamChunkJSON(fmt.Sprintf("%d", i)))
		}
		writeSSE(w, streamFinishJSON("stop"))
		writeSSE(w, "[DONE]")
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, timeout)
	start := time.Now()
	reply, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
	if err != nil {
		t.Fatalf("StreamCompletion: %v", err)
	}
	if reply != "01234" {
		t.Fatalf("reply = %q, want 01234", reply)
	}
	if elapsed := time.Since(start); elapsed <= timeout {
		t.Fatalf("elapsed = %s, want stream longer than configured timeout %s", elapsed, timeout)
	}
}

func TestStreamCompletionIdleTimeout(t *testing.T) {
	timeout := 100 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, streamChunkJSON("first"))
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, timeout)
	reply, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
	if !errors.Is(err, ErrLLM) || !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("error = %v, want ErrLLM idle timeout", err)
	}
	if reply != "first" {
		t.Fatalf("partial reply = %q, want first", reply)
	}
}

func TestStreamCompletionFirstByteTimeout(t *testing.T) {
	timeout := 80 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, timeout)
	_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
	if !errors.Is(err, ErrLLM) || !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("error = %v, want ErrLLM first-byte timeout", err)
	}
}

func TestStreamCompletionEmptyReply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, streamFinishJSON("stop"))
		writeSSE(w, "[DONE]")
	}))
	defer srv.Close()

	client := streamTestClient(t, srv.URL, 2*time.Second)
	_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
	if !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("error = %v, want ErrInvalidOutput for empty reply", err)
	}
}

func TestAppendSSELine(t *testing.T) {
	lines := appendSSELine(nil, ": keep-alive")
	lines = appendSSELine(lines, "event: message")
	lines = appendSSELine(lines, "id: 1")
	lines = appendSSELine(lines, "data: first")
	lines = appendSSELine(lines, "data:second")
	if len(lines) != 2 || lines[0] != "first" || lines[1] != "second" {
		t.Fatalf("data lines = %q, want [first second]", lines)
	}
}

func TestParseStreamEvent(t *testing.T) {
	tests := []struct {
		name      string
		data      string
		wantDone  bool
		wantDelta string
		wantErr   error
		errText   string
	}{
		{name: "empty", data: "  "},
		{name: "done marker", data: "[DONE]", wantDone: true},
		{name: "text delta", data: `{"choices":[{"delta":{"content":"hi"}}]}`, wantDelta: "hi"},
		{name: "error message", data: `{"error":{"message":"rate limit hit","type":"rate_limit"}}`, wantErr: ErrLLM, errText: "upstream error: rate limit hit"},
		{name: "error type fallback", data: `{"error":{"type":"overloaded"}}`, wantErr: ErrLLM, errText: "upstream error: overloaded"},
		{name: "error unknown", data: `{"error":{}}`, wantErr: ErrLLM, errText: "upstream error: unknown error"},
		{name: "no choices", data: `{}`, wantErr: ErrLLM, errText: "stream chunk has no choices"},
		{name: "length finish", data: `{"choices":[{"finish_reason":"length"}]}`, wantErr: ErrInvalidOutput, errText: "finish_reason=length"},
		{name: "unsupported finish", data: `{"choices":[{"finish_reason":"tool_calls"}]}`, wantErr: ErrLLM, errText: `unsupported finish_reason "tool_calls"`},
		{name: "malformed json", data: `{not json}`, wantErr: ErrLLM, errText: "invalid stream chunk JSON"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, err := parseStreamEvent(tt.data)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), tt.errText) {
					t.Fatalf("error = %v, want %v containing %q", err, tt.wantErr, tt.errText)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseStreamEvent: %v", err)
			}
			if event.done != tt.wantDone || event.delta != tt.wantDelta {
				t.Fatalf("event = %+v, want done=%v delta=%q", event, tt.wantDone, tt.wantDelta)
			}
		})
	}
}

func TestStreamCompletionErrorCases(t *testing.T) {
	t.Run("non-2xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":{"message":"slow down"}}`)
		}))
		defer srv.Close()

		client := streamTestClient(t, srv.URL, 2*time.Second)
		_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
		if !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "HTTP 429") || !strings.Contains(err.Error(), "slow down") {
			t.Fatalf("error = %v, want ErrLLM with HTTP 429 body", err)
		}
	})

	t.Run("truncated by finish reason length", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSE(w, streamChunkJSON("cut off"))
			writeSSE(w, streamFinishJSON("length"))
			writeSSE(w, "[DONE]")
		}))
		defer srv.Close()

		client := streamTestClient(t, srv.URL, 2*time.Second)
		_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
		if !errors.Is(err, ErrInvalidOutput) || !strings.Contains(err.Error(), "length") {
			t.Fatalf("error = %v, want ErrInvalidOutput for finish_reason=length", err)
		}
	})

	t.Run("malformed chunk json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSE(w, `{not json}`)
		}))
		defer srv.Close()

		client := streamTestClient(t, srv.URL, 2*time.Second)
		_, err := client.StreamCompletion(context.Background(), []CompletionMessage{{Role: "user", Content: "hi"}}, nil)
		if !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "invalid stream chunk JSON") {
			t.Fatalf("error = %v, want ErrLLM protocol error", err)
		}
	})
}
