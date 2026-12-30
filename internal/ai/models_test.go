package ai

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestListModelsParsesAndDeduplicatesIDs(t *testing.T) {
	var method, path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		path = r.URL.Path
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-4o-mini"},{"id":" deepseek-chat "},{"id":"gpt-4o-mini"},{"id":""},{"id":"llama3.1"}]}`))
	}))
	defer srv.Close()

	models, err := ListModels(context.Background(), Config{
		BaseURL: srv.URL + "/v1/",
		APIKey:  " sk-test ",
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if method != http.MethodGet || path != "/v1/models" {
		t.Fatalf("upstream request = %s %s, want GET /v1/models", method, path)
	}
	if auth != "Bearer sk-test" {
		t.Fatalf("Authorization = %q, want Bearer sk-test", auth)
	}
	want := []string{"gpt-4o-mini", "deepseek-chat", "llama3.1"}
	if !reflect.DeepEqual(models, want) {
		t.Fatalf("models = %v, want %v", models, want)
	}
}

func TestListModelsWithoutKeyAndEmptyList(t *testing.T) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	models, err := ListModels(context.Background(), Config{BaseURL: srv.URL + "/v1"})
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if auth != "" {
		t.Fatalf("Authorization = %q, want empty header without api key", auth)
	}
	if models == nil || len(models) != 0 {
		t.Fatalf("models = %#v, want non-nil empty slice", models)
	}
}

func TestListModelsErrors(t *testing.T) {
	if _, err := ListModels(context.Background(), Config{BaseURL: "ftp://example.com/v1"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("invalid base URL error = %v, want ErrNotConfigured", err)
	}
	if _, err := ListModels(context.Background(), Config{BaseURL: "not-a-url"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("malformed base URL error = %v, want ErrNotConfigured", err)
	}

	status := http.StatusUnauthorized
	body := `{"error":{"message":"invalid api key"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	if _, err := ListModels(context.Background(), Config{BaseURL: srv.URL + "/v1"}); !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("HTTP error = %v, want ErrLLM with HTTP 401", err)
	}

	status = http.StatusOK
	body = `not-json`
	if _, err := ListModels(context.Background(), Config{BaseURL: srv.URL + "/v1"}); !errors.Is(err, ErrLLM) || !strings.Contains(err.Error(), "invalid response JSON") {
		t.Fatalf("JSON error = %v, want ErrLLM invalid response JSON", err)
	}
}

func TestListModelsHonorsTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
		}
	}))
	defer srv.Close()

	_, err := ListModels(context.Background(), Config{
		BaseURL: srv.URL + "/v1",
		Timeout: 20 * time.Millisecond,
	})
	if !errors.Is(err, ErrLLM) {
		t.Fatalf("timeout error = %v, want ErrLLM", err)
	}
}
