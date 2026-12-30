package application

import (
	"context"
	"slices"
	"strings"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// UpdateSettingsInput describes a partial settings update. Pointer fields let
// callers pass only the fields present in the request. ClearAPIKey clears the
// stored LLM API key; LLMAPIKey with a non-empty value sets a new key.
type UpdateSettingsInput struct {
	RetentionDays     *int
	GlobalWhitelist   *[]string
	LLMBaseURL        *string
	LLMModel          *string
	LLMTimeoutSeconds *int
	LLMAPIKey         *string
	ClearAPIKey       bool
	Actor             string
	RemoteIP          string
}

// SettingsService updates center settings. Settings writes and audit entries
// run in one transaction; policy is published after commit only when the
// global whitelist changed.
type SettingsService struct {
	serviceBase
	publisher PolicyPublisher
}

// NewSettingsService constructs a SettingsService. publisher and logger may be
// nil.
func NewSettingsService(st *store.Store, publisher PolicyPublisher, logger Logger) *SettingsService {
	if isnil.IsNil(publisher) {
		publisher = nil
	}
	return &SettingsService{
		serviceBase: newServiceBase(st, logger),
		publisher:   publisher,
	}
}

// Update applies a partial update to the stored settings. Fields whose values
// match the current settings are not part of the diff. With no changes it
// returns the current settings without writing audit or publishing policy.
// With changes it writes the settings and the settings.update audit entry in
// the same transaction, then publishes policy after commit only when the
// global whitelist changed.
func (s *SettingsService) Update(ctx context.Context, input UpdateSettingsInput) (Settings, error) {
	var (
		result   store.Settings
		outboxID int64
	)
	err := s.withTx(ctx, func(tx *store.Tx) error {
		current, err := tx.GetSettings(ctx)
		if err != nil {
			return internalError(err)
		}

		updated := current
		var changed []string

		if input.RetentionDays != nil && *input.RetentionDays != current.RetentionDays {
			updated.RetentionDays = *input.RetentionDays
			changed = append(changed, "retention_days")
		}
		if input.GlobalWhitelist != nil {
			whitelist := make([]string, 0, len(*input.GlobalWhitelist))
			for _, entry := range *input.GlobalWhitelist {
				whitelist = append(whitelist, strings.TrimSpace(entry))
			}
			if !slices.Equal(whitelist, current.GlobalWhitelist) {
				updated.GlobalWhitelist = whitelist
				changed = append(changed, "global_whitelist")
			}
		}
		if updated.GlobalWhitelist == nil {
			updated.GlobalWhitelist = []string{}
		}

		clearKey := input.ClearAPIKey
		var newAPIKey *string
		baseURLChanged := false
		if input.LLMBaseURL != nil {
			v := strings.TrimSpace(*input.LLMBaseURL)
			if v == "" {
				if strings.TrimSpace(current.LLMBaseURL) != "" {
					updated.LLMBaseURL = ""
					changed = append(changed, "llm.base_url")
					baseURLChanged = true
				}
			} else {
				if err := protocol.ValidateHTTPBaseURL(v); err != nil {
					return validationError(err)
				}
				normalizedInput := strings.TrimRight(v, "/")
				normalizedCurrent := strings.TrimRight(strings.TrimSpace(current.LLMBaseURL), "/")
				if normalizedInput != normalizedCurrent {
					updated.LLMBaseURL = v
					changed = append(changed, "llm.base_url")
					baseURLChanged = true
				}
			}
		}
		if input.LLMModel != nil {
			if v := strings.TrimSpace(*input.LLMModel); v != current.LLMModel {
				updated.LLMModel = v
				changed = append(changed, "llm.model")
			}
		}
		if input.LLMTimeoutSeconds != nil && *input.LLMTimeoutSeconds != current.LLMTimeoutSeconds {
			updated.LLMTimeoutSeconds = *input.LLMTimeoutSeconds
			changed = append(changed, "llm.timeout_seconds")
		}
		if input.LLMAPIKey != nil {
			if v := strings.TrimSpace(*input.LLMAPIKey); v != "" {
				newAPIKey = &v
			}
		}
		if clearKey && newAPIKey != nil {
			return validationErrorf("api_key and clear_api_key cannot be set together")
		}
		if baseURLChanged && strings.TrimSpace(updated.LLMBaseURL) != "" &&
			!clearKey && newAPIKey == nil && strings.TrimSpace(current.LLMAPIKey) != "" {
			return validationErrorf("api_key is required when changing llm base_url while an API key is configured; provide api_key or set clear_api_key")
		}
		switch {
		case clearKey:
			if updated.LLMAPIKey != "" {
				updated.LLMAPIKey = ""
				changed = append(changed, "llm.api_key")
			}
		case newAPIKey != nil:
			if *newAPIKey != current.LLMAPIKey {
				updated.LLMAPIKey = *newAPIKey
				changed = append(changed, "llm.api_key")
			}
		}

		// Legacy databases may contain an invalid llm_base_url saved before
		// URL validation existed. Clear it on any settings save instead of
		// blocking unrelated retention/whitelist updates.
		if input.LLMBaseURL == nil && strings.TrimSpace(updated.LLMBaseURL) != "" &&
			protocol.ValidateHTTPBaseURL(updated.LLMBaseURL) != nil {
			updated.LLMBaseURL = ""
			changed = append(changed, "llm.base_url")
		}
		if err := store.ValidateSettings(updated); err != nil {
			return validationError(err)
		}

		if len(changed) > 0 {
			if err := tx.PutSettings(ctx, updated); err != nil {
				return internalError(err)
			}
			// api_key changes are recorded by name only, never by value.
			if err := appendAuditTx(ctx, tx, audit.Record{
				Actor:      input.Actor,
				RemoteIP:   input.RemoteIP,
				Action:     audit.AuditActionSettingsUpdate,
				TargetType: audit.AuditTargetSettings,
				Detail:     "changed=" + strings.Join(changed, ","),
			}); err != nil {
				return err
			}
			for _, field := range changed {
				if field == "global_whitelist" && !isnil.IsNil(s.publisher) {
					id, err := s.enqueueOutboxTx(ctx, tx, store.OutboxKindPolicy, "")
					if err != nil {
						return err
					}
					outboxID = id
					break
				}
			}
		}
		result = updated
		return nil
	})
	if err != nil {
		return Settings{}, err
	}
	outbox.PublishPolicyOnce(ctx, s.store, outboxID, s.publisher, s.logger, "settings update")
	return toSettings(result), nil
}
