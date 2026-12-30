package application

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/ai"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

// ListLLMModelsInput describes the model discovery request from the settings
// page. APIKey may be empty to reuse the saved key when BaseURL matches the
// saved base URL.
type ListLLMModelsInput struct {
	Provider string
	BaseURL  string
	APIKey   string
}

// ListLLMModels queries the configured OpenAI-compatible provider for its
// model list. The saved API key is only reused when the requested base URL
// matches the saved base URL, so a caller cannot redirect the stored key to a
// different host.
func (s *SettingsService) ListLLMModels(ctx context.Context, input ListLLMModelsInput) ([]string, error) {
	if s.store == nil {
		return nil, internalError(errors.New("application: store is not configured"))
	}
	baseURL, err := normalizeLLMModelsBaseURL(input.BaseURL)
	if err != nil {
		return nil, validationError(err)
	}
	settings, err := s.store.GetSettings(ctx)
	if err != nil {
		return nil, internalError(err)
	}
	apiKey := strings.TrimSpace(input.APIKey)
	savedKey := strings.TrimSpace(settings.LLMAPIKey)
	if apiKey == "" && savedKey != "" {
		savedBaseURL := strings.TrimRight(strings.TrimSpace(settings.LLMBaseURL), "/")
		if savedBaseURL != "" && savedBaseURL == baseURL {
			apiKey = savedKey
		} else {
			return nil, validationErrorf("api_key is required when base_url differs from the saved LLM base_url")
		}
	}
	timeout := time.Duration(settings.LLMTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = ai.DefaultTimeout
	}
	models, err := ai.ListModels(ctx, ai.Config{
		BaseURL: baseURL,
		APIKey:  apiKey,
		Timeout: timeout,
	})
	if err != nil {
		detail := strings.TrimPrefix(err.Error(), "ai: LLM request failed: ")
		return nil, apperr.Wrap(protocol.ErrCodeLLMError, "LLM model list request failed: "+protocol.TruncateUTF8(detail, 300), err)
	}
	if models == nil {
		models = []string{}
	}
	return models, nil
}

func normalizeLLMModelsBaseURL(raw string) (string, error) {
	base := strings.TrimSpace(raw)
	if err := protocol.ValidateHTTPBaseURL(base); err != nil {
		return "", errors.New("base_url " + err.Error())
	}
	return strings.TrimRight(base, "/"), nil
}
