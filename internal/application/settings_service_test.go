package application

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/store"
)

const (
	settingsTestActor    = "settings-actor"
	settingsTestRemoteIP = "198.51.100.20"
)

func latestSettingsAudit(t *testing.T, st *store.Store) []store.AuditEntry {
	t.Helper()
	return auditEntriesFor(t, st, audit.AuditActionSettingsUpdate, "")
}

func TestSettingsServiceDiffAndPublishTriggers(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{}
	svc := NewSettingsService(st, pub, &recordingLogger{})

	// Retention change: audit records the field, but policy is not published.
	result, err := svc.Update(ctx, UpdateSettingsInput{
		RetentionDays: intPtr(14),
		Actor:         settingsTestActor,
		RemoteIP:      settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update retention: %v", err)
	}
	if result.RetentionDays != 14 || pub.calls != 0 {
		t.Fatalf("retention update result=%+v publishCalls=%d, want 14 and 0", result, pub.calls)
	}
	entries := latestSettingsAudit(t, st)
	if len(entries) != 1 {
		t.Fatalf("settings.update audit entries = %d, want 1", len(entries))
	}
	if entries[0].TargetType != audit.AuditTargetSettings || entries[0].TargetID != "" ||
		entries[0].Actor != settingsTestActor || entries[0].RemoteIP != settingsTestRemoteIP ||
		entries[0].Detail != "changed=retention_days" {
		t.Fatalf("retention audit entry = %+v", entries[0])
	}

	// Whitelist change adds its diff field and triggers exactly one publish.
	result, err = svc.Update(ctx, UpdateSettingsInput{
		GlobalWhitelist: stringSlicePtr([]string{"203.0.113.0/24"}),
		Actor:           settingsTestActor,
		RemoteIP:        settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update whitelist: %v", err)
	}
	if !reflect.DeepEqual(result.GlobalWhitelist, []string{"203.0.113.0/24"}) || pub.calls != 1 {
		t.Fatalf("whitelist update result=%+v publishCalls=%d, want whitelist and 1", result, pub.calls)
	}
	entries = latestSettingsAudit(t, st)
	if len(entries) != 2 {
		t.Fatalf("settings.update audit entries = %d, want 2", len(entries))
	}
	if entries[0].Detail != "changed=global_whitelist" ||
		entries[0].Actor != settingsTestActor || entries[0].RemoteIP != settingsTestRemoteIP {
		t.Fatalf("whitelist audit entry = %+v", entries[0])
	}

	// LLM changes record every changed field name and never the key value.
	const secret = "sk-test-secret-value-9999"
	result, err = svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL:        strPtr("  https://llm.example.com/v1  "),
		LLMModel:          strPtr("  model-a  "),
		LLMTimeoutSeconds: intPtr(45),
		LLMAPIKey:         strPtr(secret),
		Actor:             settingsTestActor,
		RemoteIP:          settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update LLM: %v", err)
	}
	if result.LLMBaseURL != "https://llm.example.com/v1" || result.LLMModel != "model-a" ||
		result.LLMTimeoutSeconds != 45 || result.LLMAPIKey != secret {
		t.Fatalf("LLM update result = %+v", result)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls after LLM update = %d, want 1", pub.calls)
	}
	entries = latestSettingsAudit(t, st)
	if len(entries) != 3 {
		t.Fatalf("settings.update audit entries = %d, want 3", len(entries))
	}
	wantLLMDetail := "changed=llm.base_url,llm.model,llm.timeout_seconds,llm.api_key"
	if entries[0].Detail != wantLLMDetail {
		t.Fatalf("LLM audit detail = %q, want %q", entries[0].Detail, wantLLMDetail)
	}
	if strings.Contains(entries[0].Detail, secret) {
		t.Fatalf("LLM audit detail leaked the api key: %q", entries[0].Detail)
	}

	// Identical values are a no-op: no audit and no publish.
	result, err = svc.Update(ctx, UpdateSettingsInput{
		RetentionDays:     intPtr(14),
		GlobalWhitelist:   stringSlicePtr([]string{"203.0.113.0/24"}),
		LLMBaseURL:        strPtr("https://llm.example.com/v1"),
		LLMModel:          strPtr("model-a"),
		LLMTimeoutSeconds: intPtr(45),
		LLMAPIKey:         strPtr(secret),
		Actor:             settingsTestActor,
		RemoteIP:          settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update no-op: %v", err)
	}
	if result.RetentionDays != 14 || pub.calls != 1 {
		t.Fatalf("no-op result=%+v publishCalls=%d", result, pub.calls)
	}
	if got := len(latestSettingsAudit(t, st)); got != 3 {
		t.Fatalf("settings.update audit entries after no-op = %d, want 3", got)
	}

	// Clearing the stored key is a diff; clearing it again is a no-op.
	result, err = svc.Update(ctx, UpdateSettingsInput{
		ClearAPIKey: true,
		Actor:       settingsTestActor,
		RemoteIP:    settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update clear api key: %v", err)
	}
	if result.LLMAPIKey != "" || pub.calls != 1 {
		t.Fatalf("clear api key result=%+v publishCalls=%d", result, pub.calls)
	}
	entries = latestSettingsAudit(t, st)
	if len(entries) != 4 || entries[0].Detail != "changed=llm.api_key" {
		t.Fatalf("clear api key audit entries = %+v", entries)
	}
	result, err = svc.Update(ctx, UpdateSettingsInput{
		ClearAPIKey: true,
		Actor:       settingsTestActor,
		RemoteIP:    settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update clear empty api key: %v", err)
	}
	if result.LLMAPIKey != "" || pub.calls != 1 {
		t.Fatalf("second clear result=%+v publishCalls=%d", result, pub.calls)
	}
	if got := len(latestSettingsAudit(t, st)); got != 4 {
		t.Fatalf("settings.update audit entries after repeated clear = %d, want 4", got)
	}

	// Whitespace-trimmed identical whitelist is also a no-op.
	if _, err := svc.Update(ctx, UpdateSettingsInput{
		GlobalWhitelist: stringSlicePtr([]string{"  203.0.113.0/24  "}),
		Actor:           settingsTestActor,
		RemoteIP:        settingsTestRemoteIP,
	}); err != nil {
		t.Fatalf("Update padded whitelist no-op: %v", err)
	}
	if got := len(latestSettingsAudit(t, st)); got != 4 || pub.calls != 1 {
		t.Fatalf("after padded no-op auditEntries=%d publishCalls=%d, want 4 and 1", got, pub.calls)
	}

	// Validation failures write nothing, audit nothing, and do not publish.
	validationCases := []struct {
		name      string
		input     UpdateSettingsInput
		wantInMsg string
	}{
		{
			name:      "retention bounds",
			input:     UpdateSettingsInput{RetentionDays: intPtr(0)},
			wantInMsg: "retention_days",
		},
		{
			name:      "timeout bounds",
			input:     UpdateSettingsInput{LLMTimeoutSeconds: intPtr(0)},
			wantInMsg: "timeout_seconds",
		},
		{
			name:      "invalid whitelist",
			input:     UpdateSettingsInput{GlobalWhitelist: stringSlicePtr([]string{"not-a-cidr"})},
			wantInMsg: "global_whitelist",
		},
		{
			name: "clear and api key together",
			input: UpdateSettingsInput{
				ClearAPIKey: true,
				LLMAPIKey:   strPtr("new-key-12345678"),
			},
			wantInMsg: "api_key and clear_api_key cannot be set together",
		},
	}
	for _, tc := range validationCases {
		tc.input.Actor = settingsTestActor
		tc.input.RemoteIP = settingsTestRemoteIP
		_, err := svc.Update(ctx, tc.input)
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("%s: error = %v, want ErrValidation", tc.name, err)
		}
		if !strings.Contains(err.Error(), tc.wantInMsg) {
			t.Fatalf("%s: error = %q, want message containing %q", tc.name, err.Error(), tc.wantInMsg)
		}
	}
	if got := len(latestSettingsAudit(t, st)); got != 4 || pub.calls != 1 {
		t.Fatalf("after validation failures auditEntries=%d publishCalls=%d, want 4 and 1", got, pub.calls)
	}
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after validation failures: %v", err)
	}
	if stored.RetentionDays != 14 ||
		!reflect.DeepEqual(stored.GlobalWhitelist, []string{"203.0.113.0/24"}) ||
		stored.LLMBaseURL != "https://llm.example.com/v1" ||
		stored.LLMModel != "model-a" ||
		stored.LLMTimeoutSeconds != 45 ||
		stored.LLMAPIKey != "" {
		t.Fatalf("stored settings changed by validation failures: %+v", stored)
	}
}

func TestSettingsServicePublishFailureCommits(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{err: errors.New("settings publish down")}
	logger := &recordingLogger{}
	svc := NewSettingsService(st, pub, logger)

	// Non-whitelist changes never call the publisher, even when it would fail.
	result, err := svc.Update(ctx, UpdateSettingsInput{
		RetentionDays: intPtr(10),
		Actor:         settingsTestActor,
		RemoteIP:      settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update retention: %v", err)
	}
	if result.RetentionDays != 10 || pub.calls != 0 {
		t.Fatalf("retention update result=%+v publishCalls=%d", result, pub.calls)
	}

	result, err = svc.Update(ctx, UpdateSettingsInput{
		GlobalWhitelist: stringSlicePtr([]string{"198.51.100.0/24"}),
		Actor:           settingsTestActor,
		RemoteIP:        settingsTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Update whitelist with publish failure returned error: %v", err)
	}
	if !reflect.DeepEqual(result.GlobalWhitelist, []string{"198.51.100.0/24"}) || pub.calls != 1 {
		t.Fatalf("whitelist update result=%+v publishCalls=%d", result, pub.calls)
	}
	if !strings.Contains(logger.text(), "settings publish down") {
		t.Fatalf("settings publish failure was not logged: %q", logger.text())
	}
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after publish failure: %v", err)
	}
	if stored.RetentionDays != 10 || !reflect.DeepEqual(stored.GlobalWhitelist, []string{"198.51.100.0/24"}) {
		t.Fatalf("stored settings after publish failure = %+v", stored)
	}
	entries := latestSettingsAudit(t, st)
	if len(entries) != 2 {
		t.Fatalf("settings.update audit entries = %d, want 2", len(entries))
	}
	if entries[0].Detail != "changed=global_whitelist" ||
		entries[0].Actor != settingsTestActor || entries[0].RemoteIP != settingsTestRemoteIP {
		t.Fatalf("whitelist audit entry = %+v", entries[0])
	}
}

func TestSettingsServiceAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	pub := &fakePolicyPublisher{}
	svc := NewSettingsService(st, pub, &recordingLogger{})

	if _, err := svc.Update(ctx, UpdateSettingsInput{
		RetentionDays: intPtr(14),
		Actor:         settingsTestActor,
		RemoteIP:      settingsTestRemoteIP,
	}); err != nil {
		t.Fatalf("seed Update: %v", err)
	}

	restore := hideAuditLog(t, dbPath)
	_, err := svc.Update(ctx, UpdateSettingsInput{
		RetentionDays:   intPtr(7),
		GlobalWhitelist: stringSlicePtr([]string{"203.0.113.0/24"}),
		Actor:           settingsTestActor,
		RemoteIP:        settingsTestRemoteIP,
	})
	restore()
	if !errors.Is(err, ErrInternal) {
		t.Fatalf("Update with audit failure error = %v, want ErrInternal", err)
	}
	if pub.calls != 0 {
		t.Fatalf("publish calls after failed settings audit = %d, want 0", pub.calls)
	}
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings after failed audit: %v", err)
	}
	if stored.RetentionDays != 14 || len(stored.GlobalWhitelist) != 0 {
		t.Fatalf("stored settings after failed audit = %+v, want retention 14 and empty whitelist", stored)
	}
	entries := latestSettingsAudit(t, st)
	if len(entries) != 1 || entries[0].Detail != "changed=retention_days" {
		t.Fatalf("settings.update audit entries after failed audit = %+v", entries)
	}
}

func TestSettingsServiceLLMBaseURLValidationAndKeyReuseGuard(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewSettingsService(st, &fakePolicyPublisher{}, &recordingLogger{})

	// Configure a valid base URL and key.
	if _, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL:        strPtr("https://llm.example.com/v1"),
		LLMModel:          strPtr("model-a"),
		LLMTimeoutSeconds: intPtr(30),
		LLMAPIKey:         strPtr("sk-old-secret"),
		Actor:             settingsTestActor,
	}); err != nil {
		t.Fatalf("initial update: %v", err)
	}

	// Changing base_url without a new key or clear is rejected so the saved
	// key is never forwarded to a different host.
	_, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL: strPtr("https://other.example.com/v1"),
		Actor:      settingsTestActor,
	})
	if !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "api_key is required") {
		t.Fatalf("base_url change without key error = %v, want validation error", err)
	}

	// Invalid base URLs are rejected even when unconfigured.
	if _, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL: strPtr("https:///"),
		Actor:      settingsTestActor,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("hostless base_url error = %v, want validation error", err)
	}

	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if stored.LLMBaseURL != "https://llm.example.com/v1" || stored.LLMAPIKey != "sk-old-secret" {
		t.Fatalf("stored settings after rejected updates = %+v", stored)
	}

	// Changing base_url together with a new key is allowed.
	if _, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL: strPtr("https://other.example.com/v1"),
		LLMAPIKey:  strPtr("sk-new-secret"),
		Actor:      settingsTestActor,
	}); err != nil {
		t.Fatalf("base_url change with new key: %v", err)
	}
}

func TestSettingsServiceBaseURLTrailingSlashDoesNotRequireNewKey(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewSettingsService(st, &fakePolicyPublisher{}, &recordingLogger{})

	if _, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL:        strPtr("https://api.example.com/v1/"),
		LLMModel:          strPtr("model-a"),
		LLMTimeoutSeconds: intPtr(30),
		LLMAPIKey:         strPtr("sk-saved-secret"),
		Actor:             settingsTestActor,
	}); err != nil {
		t.Fatalf("initial update: %v", err)
	}

	// The panel submits built-in provider URLs without a trailing slash; this
	// must not count as a base_url change or demand the key again.
	updated, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL: strPtr("https://api.example.com/v1"),
		LLMModel:   strPtr("model-b"),
		Actor:      settingsTestActor,
	})
	if err != nil {
		t.Fatalf("trailing-slash equivalent update rejected: %v", err)
	}
	if updated.LLMModel != "model-b" || updated.LLMAPIKey != "sk-saved-secret" || updated.LLMBaseURL != "https://api.example.com/v1/" {
		t.Fatalf("updated settings = %+v", updated)
	}
}

func TestSettingsServiceUnrelatedUpdateClearsLegacyInvalidBaseURL(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	if err := st.WithTx(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE settings SET value = ? WHERE key = ?`, "https:///bad", store.SettingLLMBaseURL)
		return err
	}); err != nil {
		t.Fatalf("seed legacy invalid base_url: %v", err)
	}
	svc := NewSettingsService(st, &fakePolicyPublisher{}, &recordingLogger{})
	updated, err := svc.Update(ctx, UpdateSettingsInput{RetentionDays: intPtr(14), Actor: settingsTestActor})
	if err != nil {
		t.Fatalf("unrelated update with legacy invalid base_url failed: %v", err)
	}
	if updated.RetentionDays != 14 || updated.LLMBaseURL != "" {
		t.Fatalf("updated settings = %+v, want retention 14 and cleared base_url", updated)
	}
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if stored.RetentionDays != 14 || stored.LLMBaseURL != "" {
		t.Fatalf("stored settings = %+v", stored)
	}
}

func TestSettingsServiceRejectsMalformedBaseURLBeforeKeyGuard(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewSettingsService(st, &fakePolicyPublisher{}, &recordingLogger{})
	if _, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL:        strPtr("https://llm.example.com/v1"),
		LLMModel:          strPtr("model-a"),
		LLMTimeoutSeconds: intPtr(30),
		LLMAPIKey:         strPtr("sk-old-secret"),
		Actor:             settingsTestActor,
	}); err != nil {
		t.Fatalf("initial update: %v", err)
	}
	for _, raw := range []string{"/", "https:///", "https://"} {
		_, err := svc.Update(ctx, UpdateSettingsInput{
			LLMBaseURL: strPtr(raw),
			Actor:      settingsTestActor,
		})
		if !errors.Is(err, ErrValidation) || strings.Contains(err.Error(), "api_key is required") {
			t.Fatalf("base_url %q error = %v, want URL validation error", raw, err)
		}
	}
	// A slash-only value must not be normalized into "unchanged" against the
	// default empty base URL either.
	st2, _ := newApplicationTestStore(t)
	svc2 := NewSettingsService(st2, &fakePolicyPublisher{}, &recordingLogger{})
	if _, err := svc2.Update(ctx, UpdateSettingsInput{LLMBaseURL: strPtr("/"), Actor: settingsTestActor}); !errors.Is(err, ErrValidation) {
		t.Fatalf("slash-only base_url on empty settings error = %v, want validation", err)
	}
}

func TestSettingsServiceExplicitEmptyBaseURLClearsSavedValue(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewSettingsService(st, &fakePolicyPublisher{}, &recordingLogger{})
	if _, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL:        strPtr("https://llm.example.com/v1"),
		LLMModel:          strPtr("model-a"),
		LLMTimeoutSeconds: intPtr(30),
		LLMAPIKey:         strPtr("sk-saved-secret"),
		Actor:             settingsTestActor,
	}); err != nil {
		t.Fatalf("initial update: %v", err)
	}
	updated, err := svc.Update(ctx, UpdateSettingsInput{
		LLMBaseURL: strPtr("   "),
		Actor:      settingsTestActor,
	})
	if err != nil {
		t.Fatalf("clear base_url update: %v", err)
	}
	if updated.LLMBaseURL != "" || updated.LLMAPIKey != "sk-saved-secret" {
		t.Fatalf("updated settings = %+v, want cleared base_url and kept key", updated)
	}
	stored, err := st.GetSettings(ctx)
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if stored.LLMBaseURL != "" {
		t.Fatalf("stored base_url = %q, want empty", stored.LLMBaseURL)
	}
}

func TestSettingsServiceClearsLegacySlashOnlyBaseURL(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	if err := st.WithTx(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE settings SET value = ? WHERE key = ?`, "/", store.SettingLLMBaseURL)
		return err
	}); err != nil {
		t.Fatalf("seed legacy slash base_url: %v", err)
	}
	svc := NewSettingsService(st, &fakePolicyPublisher{}, &recordingLogger{})
	updated, err := svc.Update(ctx, UpdateSettingsInput{LLMBaseURL: strPtr("   "), Actor: settingsTestActor})
	if err != nil {
		t.Fatalf("explicit empty base_url with legacy slash failed: %v", err)
	}
	if updated.LLMBaseURL != "" {
		t.Fatalf("updated base_url = %q, want empty", updated.LLMBaseURL)
	}
	stored, err := st.GetSettings(ctx)
	if err != nil || stored.LLMBaseURL != "" {
		t.Fatalf("stored base_url = %q, err=%v; want empty", stored.LLMBaseURL, err)
	}
}
