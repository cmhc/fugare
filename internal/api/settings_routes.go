package api

import (
	"net/http"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

// --- Settings ---

type llmSettingsResponse struct {
	BaseURL          string `json:"base_url"`
	Model            string `json:"model"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	Configured       bool   `json:"configured"`
	APIKeyConfigured bool   `json:"api_key_configured"`
	APIKeyMasked     string `json:"api_key_masked"`
}

type settingsResponse struct {
	RetentionDays   int                 `json:"retention_days"`
	GlobalWhitelist []string            `json:"global_whitelist"`
	LLM             llmSettingsResponse `json:"llm"`
}

type llmSettingsInput struct {
	BaseURL        *string `json:"base_url"`
	Model          *string `json:"model"`
	TimeoutSeconds *int    `json:"timeout_seconds"`
	APIKey         *string `json:"api_key"`
	ClearAPIKey    *bool   `json:"clear_api_key"`
}

type settingsUpdateRequest struct {
	RetentionDays   *int              `json:"retention_days"`
	GlobalWhitelist *[]string         `json:"global_whitelist"`
	LLM             *llmSettingsInput `json:"llm"`
	ClearAPIKey     *bool             `json:"clear_api_key"`
}

// maskAPIKey masks a stored LLM API key so it can be displayed without
// revealing the secret. Short keys are fully masked.
func maskAPIKey(key string) string {
	if key == "" {
		return ""
	}
	if len(key) < 8 {
		return "****"
	}
	return "****" + key[len(key)-4:]
}

func settingsToResponse(settings application.Settings) settingsResponse {
	whitelist := settings.GlobalWhitelist
	if whitelist == nil {
		whitelist = []string{}
	}
	return settingsResponse{
		RetentionDays:   settings.RetentionDays,
		GlobalWhitelist: whitelist,
		LLM: llmSettingsResponse{
			BaseURL:          settings.LLMBaseURL,
			Model:            settings.LLMModel,
			TimeoutSeconds:   settings.LLMTimeoutSeconds,
			Configured:       settings.LLMConfigured(),
			APIKeyConfigured: settings.LLMAPIKey != "",
			APIKeyMasked:     maskAPIKey(settings.LLMAPIKey),
		},
	}
}

type llmModelsRequest struct {
	Provider string `json:"provider"`
	BaseURL  string `json:"base_url"`
	APIKey   string `json:"api_key"`
}

type llmModelsResponse struct {
	Models []string `json:"models"`
}

func (s *Server) handleListLLMModels(w http.ResponseWriter, r *http.Request) {
	var req llmModelsRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, protocol.ErrCodeValidationError, "invalid llm models request: "+err.Error())
		return
	}
	if _, ok := requireUser(w, r); !ok {
		return
	}
	models, err := s.settingsSvc.ListLLMModels(r.Context(), application.ListLLMModelsInput{
		Provider: req.Provider,
		BaseURL:  req.BaseURL,
		APIKey:   req.APIKey,
	})
	if err != nil {
		writeServiceError(w, r, "list llm models", err)
		return
	}
	WriteJSON(w, http.StatusOK, llmModelsResponse{Models: models})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.queries.GetSettings(r.Context())
	if err != nil {
		writeServiceError(w, r, "get settings", err)
		return
	}
	WriteJSON(w, http.StatusOK, settingsToResponse(settings))
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var req settingsUpdateRequest
	if err := DecodeJSON(r, &req); err != nil {
		WriteError(w, protocol.ErrCodeValidationError, "invalid settings request: "+err.Error())
		return
	}
	user, ok := requireUser(w, r)
	if !ok {
		return
	}

	input := application.UpdateSettingsInput{
		RetentionDays:   req.RetentionDays,
		GlobalWhitelist: req.GlobalWhitelist,
		ClearAPIKey:     req.ClearAPIKey != nil && *req.ClearAPIKey,
		Actor:           user.Username,
		RemoteIP:        requestRemoteIP(r),
	}
	if req.LLM != nil {
		if req.LLM.ClearAPIKey != nil && *req.LLM.ClearAPIKey {
			input.ClearAPIKey = true
		}
		input.LLMBaseURL = req.LLM.BaseURL
		input.LLMModel = req.LLM.Model
		input.LLMTimeoutSeconds = req.LLM.TimeoutSeconds
		input.LLMAPIKey = req.LLM.APIKey
	}

	updated, err := s.settingsSvc.Update(r.Context(), input)
	if err != nil {
		writeServiceError(w, r, "put settings", err)
		return
	}

	WriteJSON(w, http.StatusOK, settingsToResponse(updated))
}
