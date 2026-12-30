package application

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestSettingsServiceListLLMModelsReusesSavedKeyOnlyForSameBaseURL(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	putLLMTestSettings(t, st, "https://saved.example/v1", "sk-saved-1234", 5)
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"model-a"}]}`))
	}))
	defer upstream.Close()

	svc := NewSettingsService(st, nil, &recordingLogger{})

	// A different base URL must not inherit the saved key.
	if _, err := svc.ListLLMModels(ctx, ListLLMModelsInput{BaseURL: "https://other.example/v1"}); err == nil {
		t.Fatal("ListLLMModels with mismatched base_url succeeded, want validation error")
	} else if !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "api_key is required") {
		t.Fatalf("mismatched base_url error = %v, want validation error", err)
	}

	// Invalid base URLs are rejected before any store or network work.
	if _, err := svc.ListLLMModels(ctx, ListLLMModelsInput{BaseURL: "ftp://example.com/v1"}); !errors.Is(err, ErrValidation) {
		t.Fatalf("invalid base_url error = %v, want validation error", err)
	}

	// Matching base URL reuses the saved key; the trailing slash is normalized.
	putLLMTestSettings(t, st, upstream.URL+"/v1/", "sk-saved-1234", 5)
	models, err := svc.ListLLMModels(ctx, ListLLMModelsInput{BaseURL: upstream.URL + "/v1"})
	if err != nil {
		t.Fatalf("ListLLMModels same base_url: %v", err)
	}
	if len(models) != 1 || models[0] != "model-a" {
		t.Fatalf("models = %v, want [model-a]", models)
	}
	if gotAuth != "Bearer sk-saved-1234" {
		t.Fatalf("upstream Authorization = %q, want saved key", gotAuth)
	}

	// An explicit key overrides the saved key.
	if _, err := svc.ListLLMModels(ctx, ListLLMModelsInput{BaseURL: upstream.URL + "/v1", APIKey: "sk-explicit"}); err != nil {
		t.Fatalf("ListLLMModels explicit key: %v", err)
	}
	if gotAuth != "Bearer sk-explicit" {
		t.Fatalf("upstream Authorization = %q, want explicit key", gotAuth)
	}
}

func TestSettingsServiceListLLMModelsUpstreamFailureUsesLLMErrorCode(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
	}))
	defer upstream.Close()

	svc := NewSettingsService(st, nil, &recordingLogger{})
	_, err := svc.ListLLMModels(ctx, ListLLMModelsInput{BaseURL: upstream.URL + "/v1", APIKey: "sk-wrong"})
	if err == nil {
		t.Fatal("ListLLMModels upstream failure succeeded, want error")
	}
	if got := apperr.Code(err); got != protocol.ErrCodeLLMError {
		t.Fatalf("apperr.Code = %q, want %q", got, protocol.ErrCodeLLMError)
	}
	if !strings.Contains(err.Error(), "LLM model list request failed") || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("error = %q, want HTTP 401 detail", err.Error())
	}
}

func putLLMTestSettings(t *testing.T, st *store.Store, baseURL, apiKey string, timeoutSeconds int) {
	t.Helper()
	ctx := context.Background()
	settings, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	settings.LLMBaseURL = baseURL
	settings.LLMAPIKey = apiKey
	settings.LLMTimeoutSeconds = timeoutSeconds
	if err := st.PutSettings(ctx, settings); err != nil {
		t.Fatalf("PutSettings: %v", err)
	}
}
