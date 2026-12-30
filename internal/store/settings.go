package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/fugare/fugare/internal/protocol"
)

// Settings keys stored in the settings table.
const (
	SettingRetentionDays     = "retention_days"
	SettingGlobalWhitelist   = "global_whitelist"
	SettingPolicyRevision    = "policy_revision"
	SettingLLMBaseURL        = "llm_base_url"
	SettingLLMAPIKey         = "llm_api_key"
	SettingLLMModel          = "llm_model"
	SettingLLMTimeoutSeconds = "llm_timeout_seconds"
)

// Settings defaults and validation bounds.
const (
	DefaultRetentionDays     = 30
	MinRetentionDays         = 1
	MaxRetentionDays         = 3650
	DefaultLLMTimeoutSeconds = 30
	MinLLMTimeoutSeconds     = 1
	MaxLLMTimeoutSeconds     = 600
)

// Settings is the typed view of the settings table. PolicyRevision is managed
// separately via BumpPolicyRevision and is not modified by PutSettings.
type Settings struct {
	RetentionDays     int      `json:"retention_days"`
	GlobalWhitelist   []string `json:"global_whitelist"`
	PolicyRevision    int64    `json:"policy_revision"`
	LLMBaseURL        string   `json:"llm_base_url"`
	LLMAPIKey         string   `json:"llm_api_key"`
	LLMModel          string   `json:"llm_model"`
	LLMTimeoutSeconds int      `json:"llm_timeout_seconds"`
}

// LLMConfigured reports whether enough valid LLM settings are present to
// attempt calls. The API key is optional (for example when using local Ollama).
func (s Settings) LLMConfigured() bool {
	return validLLMBaseURL(s.LLMBaseURL) && strings.TrimSpace(s.LLMModel) != ""
}

func validLLMBaseURL(raw string) bool {
	return protocol.ValidateHTTPBaseURL(raw) == nil
}

func defaultSettings() Settings {
	return Settings{
		RetentionDays:     DefaultRetentionDays,
		GlobalWhitelist:   []string{},
		PolicyRevision:    0,
		LLMBaseURL:        "",
		LLMAPIKey:         "",
		LLMModel:          "",
		LLMTimeoutSeconds: DefaultLLMTimeoutSeconds,
	}
}

type settingDefault struct {
	key   string
	value string
}

func defaultSettingEntries() []settingDefault {
	s := defaultSettings()
	whitelist, err := json.Marshal(s.GlobalWhitelist)
	if err != nil {
		panic("store: marshal default whitelist: " + err.Error())
	}
	return []settingDefault{
		{SettingRetentionDays, strconv.Itoa(s.RetentionDays)},
		{SettingGlobalWhitelist, string(whitelist)},
		{SettingPolicyRevision, strconv.FormatInt(s.PolicyRevision, 10)},
		{SettingLLMBaseURL, s.LLMBaseURL},
		{SettingLLMAPIKey, s.LLMAPIKey},
		{SettingLLMModel, s.LLMModel},
		{SettingLLMTimeoutSeconds, strconv.Itoa(s.LLMTimeoutSeconds)},
	}
}

// seedSettings inserts default settings without overwriting existing values.
func (s *Store) seedSettings(ctx context.Context) error {
	now := protocol.NowMS()
	return s.WithTx(ctx, func(tx *Tx) error {
		for _, d := range defaultSettingEntries() {
			_, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)`,
				d.key, d.value, now)
			if err != nil {
				return fmt.Errorf("store: seed setting %q: %w", d.key, err)
			}
		}
		return nil
	})
}

// GetSetting returns the raw value for key, or sql.ErrNoRows if the key does
// not exist.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	if strings.TrimSpace(key) == "" {
		return "", errors.New("store: setting key is required")
	}
	db, err := s.conn()
	if err != nil {
		return "", err
	}
	var value string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value); err != nil {
		return "", err
	}
	return value, nil
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("store: setting key is required")
	}
	db, err := s.conn()
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, protocol.NowMS())
	if err != nil {
		return fmt.Errorf("store: set setting %q: %w", key, err)
	}
	return nil
}

// GetSettings loads all settings, falling back to defaults for missing keys.
func (s *Store) GetSettings(ctx context.Context) (Settings, error) {
	db, err := s.conn()
	if err != nil {
		return Settings{}, err
	}
	return getSettingsQ(ctx, db)
}

// GetSettings loads all settings using the transaction, falling back to
// defaults for missing keys.
func (t *Tx) GetSettings(ctx context.Context) (Settings, error) {
	if t == nil || t.tx == nil {
		return Settings{}, errors.New("store: nil transaction")
	}
	return getSettingsQ(ctx, t)
}

func getSettingsQ(ctx context.Context, q dbtx) (Settings, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return Settings{}, fmt.Errorf("store: query settings: %w", err)
	}
	defer rows.Close()
	values := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return Settings{}, fmt.Errorf("store: scan setting: %w", err)
		}
		values[key] = value
	}
	if err := rows.Err(); err != nil {
		return Settings{}, fmt.Errorf("store: iterate settings: %w", err)
	}

	out := defaultSettings()
	if v, ok := values[SettingRetentionDays]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Settings{}, fmt.Errorf("store: invalid %s value %q: %w", SettingRetentionDays, v, err)
		}
		out.RetentionDays = n
	}
	if v, ok := values[SettingGlobalWhitelist]; ok {
		var list []string
		if err := json.Unmarshal([]byte(v), &list); err != nil {
			return Settings{}, fmt.Errorf("store: invalid %s value: %w", SettingGlobalWhitelist, err)
		}
		if list == nil {
			list = []string{}
		}
		out.GlobalWhitelist = list
	}
	if v, ok := values[SettingPolicyRevision]; ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return Settings{}, fmt.Errorf("store: invalid %s value %q: %w", SettingPolicyRevision, v, err)
		}
		out.PolicyRevision = n
	}
	if v, ok := values[SettingLLMBaseURL]; ok {
		out.LLMBaseURL = v
	}
	if v, ok := values[SettingLLMAPIKey]; ok {
		out.LLMAPIKey = v
	}
	if v, ok := values[SettingLLMModel]; ok {
		out.LLMModel = v
	}
	if v, ok := values[SettingLLMTimeoutSeconds]; ok {
		n, err := strconv.Atoi(v)
		if err != nil {
			return Settings{}, fmt.Errorf("store: invalid %s value %q: %w", SettingLLMTimeoutSeconds, v, err)
		}
		out.LLMTimeoutSeconds = n
	}
	return out, nil
}

func ValidateSettings(s Settings) error {
	if s.RetentionDays < MinRetentionDays || s.RetentionDays > MaxRetentionDays {
		return fmt.Errorf("store: retention_days must be between %d and %d", MinRetentionDays, MaxRetentionDays)
	}
	if err := protocol.ValidateWhitelist(s.GlobalWhitelist); err != nil {
		return fmt.Errorf("store: global_whitelist: %w", err)
	}
	if s.LLMTimeoutSeconds < MinLLMTimeoutSeconds || s.LLMTimeoutSeconds > MaxLLMTimeoutSeconds {
		return fmt.Errorf("store: llm timeout_seconds must be between %d and %d", MinLLMTimeoutSeconds, MaxLLMTimeoutSeconds)
	}
	if strings.TrimSpace(s.LLMBaseURL) != "" && !validLLMBaseURL(s.LLMBaseURL) {
		return errors.New("store: llm_base_url must be an http:// or https:// URL with a host")
	}
	return nil
}

// PutSettings validates and atomically stores the editable settings fields
// (retention_days, global_whitelist, and LLM configuration). Nil whitelist is
// stored as an empty JSON array. PolicyRevision is left untouched.
func (s *Store) PutSettings(ctx context.Context, settings Settings) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		return tx.PutSettings(ctx, settings)
	})
}

// PutSettings validates and stores the editable settings fields using the
// transaction, with the same semantics as Store.PutSettings.
func (t *Tx) PutSettings(ctx context.Context, settings Settings) error {
	if t == nil || t.tx == nil {
		return errors.New("store: nil transaction")
	}
	if settings.GlobalWhitelist == nil {
		settings.GlobalWhitelist = []string{}
	}
	if err := ValidateSettings(settings); err != nil {
		return err
	}
	whitelist, err := json.Marshal(settings.GlobalWhitelist)
	if err != nil {
		return fmt.Errorf("store: marshal global_whitelist: %w", err)
	}
	now := protocol.NowMS()
	entries := []settingDefault{
		{SettingRetentionDays, strconv.Itoa(settings.RetentionDays)},
		{SettingGlobalWhitelist, string(whitelist)},
		{SettingLLMBaseURL, settings.LLMBaseURL},
		{SettingLLMAPIKey, settings.LLMAPIKey},
		{SettingLLMModel, settings.LLMModel},
		{SettingLLMTimeoutSeconds, strconv.Itoa(settings.LLMTimeoutSeconds)},
	}
	for _, entry := range entries {
		_, err := t.ExecContext(ctx,
			`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			entry.key, entry.value, now)
		if err != nil {
			return fmt.Errorf("store: save setting %q: %w", entry.key, err)
		}
	}
	return nil
}

// BumpPolicyRevision atomically increments and returns the policy revision.
func (s *Store) BumpPolicyRevision(ctx context.Context) (int64, error) {
	var rev int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		rev, err = tx.BumpPolicyRevision(ctx)
		return err
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}

// BumpPolicyRevision atomically increments and returns the policy revision
// using the transaction.
func (t *Tx) BumpPolicyRevision(ctx context.Context) (int64, error) {
	if t == nil || t.tx == nil {
		return 0, errors.New("store: nil transaction")
	}
	return bumpPolicyRevisionQ(ctx, t)
}
