package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/store"
)

const (
	enrollmentTokenTestActor    = "enrollment-token-actor"
	enrollmentTokenTestRemoteIP = "198.51.100.20"
)

func TestEnrollmentTokenServiceCreateRevoke(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	svc := NewEnrollmentTokenService(st, &recordingLogger{})

	// Nil TTL uses the 24h default.
	issued, err := svc.Create(ctx, CreateEnrollmentTokenInput{
		Actor:    enrollmentTokenTestActor,
		RemoteIP: enrollmentTokenTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Create default TTL: %v", err)
	}
	if issued.ID == "" || issued.Token == "" || issued.CreatedBy != enrollmentTokenTestActor {
		t.Fatalf("issued default token = %+v", issued)
	}
	if got := issued.ExpiresAt - issued.CreatedAt; got != store.DefaultEnrollmentTokenTTL.Milliseconds() {
		t.Fatalf("default token ttl = %d ms, want %d ms", got, store.DefaultEnrollmentTokenTTL.Milliseconds())
	}
	entries := auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenCreate, issued.ID)
	if len(entries) != 1 {
		t.Fatalf("enrollment_token.create audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if audit.AuditTargetEnrollmentToken != "enrollment_token" ||
		entry.Action != "enrollment_token.create" || entry.TargetType != "enrollment_token" ||
		entry.Actor != enrollmentTokenTestActor || entry.RemoteIP != enrollmentTokenTestRemoteIP ||
		entry.Detail != fmt.Sprintf("expires_at=%d", issued.ExpiresAt) {
		t.Fatalf("enrollment_token.create audit entry = %+v", entry)
	}

	// TTL 0 creates a token that never expires.
	never, err := svc.Create(ctx, CreateEnrollmentTokenInput{
		TTLSeconds: intPtr(0),
		Actor:      enrollmentTokenTestActor,
		RemoteIP:   enrollmentTokenTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Create never-expiring token: %v", err)
	}
	if never.ExpiresAt != 0 || never.Status != store.EnrollmentStatusActive {
		t.Fatalf("never-expiring token = %+v, want expires_at 0 active", never)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenCreate, never.ID); len(entries) != 1 ||
		entries[0].Detail != "expires_at=0" {
		t.Fatalf("never-expiring audit entries = %+v", entries)
	}

	// Explicit positive TTL is mapped to seconds.
	short, err := svc.Create(ctx, CreateEnrollmentTokenInput{
		TTLSeconds: intPtr(60),
		Actor:      enrollmentTokenTestActor,
		RemoteIP:   enrollmentTokenTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Create explicit TTL: %v", err)
	}
	if got := short.ExpiresAt - short.CreatedAt; got != 60_000 {
		t.Fatalf("explicit token ttl = %d ms, want 60000 ms", got)
	}

	// Out-of-range TTLs fail validation without writing an audit entry.
	beforeCreateAudits := len(auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenCreate, ""))
	for _, ttl := range []int{-1, MaxEnrollmentTokenTTLSeconds + 1} {
		_, err := svc.Create(ctx, CreateEnrollmentTokenInput{
			TTLSeconds: intPtr(ttl),
			Actor:      enrollmentTokenTestActor,
			RemoteIP:   enrollmentTokenTestRemoteIP,
		})
		if !errors.Is(err, ErrValidation) {
			t.Fatalf("Create ttl=%d error = %v, want ErrValidation", ttl, err)
		}
		wantMsg := fmt.Sprintf("ttl_seconds must be 0 (never expires) or between 1 and %d", MaxEnrollmentTokenTTLSeconds)
		if err.Error() != wantMsg || !strings.Contains(wantMsg, "2592000") {
			t.Fatalf("Create ttl=%d message = %q, want %q", ttl, err.Error(), wantMsg)
		}
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenCreate, "")); got != beforeCreateAudits {
		t.Fatalf("enrollment_token.create audit entries after validation errors = %d, want %d", got, beforeCreateAudits)
	}
	listed, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if len(listed) != 3 {
		t.Fatalf("stored enrollment tokens = %d, want 3", len(listed))
	}

	// Revoke marks the token revoked and writes one revoke audit entry.
	revoked, err := svc.Revoke(ctx, RevokeEnrollmentTokenInput{
		ID:       short.ID,
		Actor:    enrollmentTokenTestActor,
		RemoteIP: enrollmentTokenTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if revoked.ID != short.ID || revoked.RevokedAt == 0 || revoked.Status != store.EnrollmentStatusRevoked {
		t.Fatalf("revoked token = %+v, want revoked with timestamp", revoked)
	}
	entries = auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenRevoke, short.ID)
	if len(entries) != 1 {
		t.Fatalf("enrollment_token.revoke audit entries = %d, want 1", len(entries))
	}
	entry = entries[0]
	if entry.Action != "enrollment_token.revoke" || entry.TargetType != "enrollment_token" ||
		entry.Actor != enrollmentTokenTestActor || entry.RemoteIP != enrollmentTokenTestRemoteIP ||
		entry.Detail != "" {
		t.Fatalf("enrollment_token.revoke audit entry = %+v", entry)
	}

	// Revoking again returns the token without another audit entry.
	again, err := svc.Revoke(ctx, RevokeEnrollmentTokenInput{
		ID:       short.ID,
		Actor:    "another-actor",
		RemoteIP: "203.0.113.99",
	})
	if err != nil {
		t.Fatalf("repeated Revoke: %v", err)
	}
	if again.ID != short.ID || again.RevokedAt != revoked.RevokedAt {
		t.Fatalf("repeated revoke token = %+v, want same revoked_at %d", again, revoked.RevokedAt)
	}
	if got := len(auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenRevoke, short.ID)); got != 1 {
		t.Fatalf("enrollment_token.revoke audit entries after repeated revoke = %d, want 1", got)
	}

	// Missing and blank IDs return the not-found sentinel.
	for _, id := range []string{"missing-token", "   "} {
		if _, err := svc.Revoke(ctx, RevokeEnrollmentTokenInput{ID: id, Actor: enrollmentTokenTestActor}); !errors.Is(err, ErrNotFound) ||
			!errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("Revoke(%q) error = %v, want ErrNotFound wrapping sql.ErrNoRows", id, err)
		} else if err.Error() != "enrollment token not found" {
			t.Fatalf("Revoke(%q) message = %q, want %q", id, err.Error(), "enrollment token not found")
		}
	}
}

func TestEnrollmentTokenServiceCreateCLI(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	svc := NewEnrollmentTokenService(st, &recordingLogger{})

	// Zero TTL uses the 24h default, and the token creator is independent of
	// the audit actor.
	defaulted, err := svc.CreateCLI(ctx, CreateEnrollmentTokenCLIInput{
		TTL:       0,
		CreatedBy: " cli-creator ",
		Actor:     audit.AuditActorCLI,
	})
	if err != nil {
		t.Fatalf("CreateCLI default TTL: %v", err)
	}
	if defaulted.ID == "" || defaulted.Token == "" || defaulted.CreatedBy != "cli-creator" {
		t.Fatalf("default CLI token = %+v", defaulted)
	}
	if got := defaulted.ExpiresAt - defaulted.CreatedAt; got != store.DefaultEnrollmentTokenTTL.Milliseconds() {
		t.Fatalf("default CLI token ttl = %d ms, want %d ms", got, store.DefaultEnrollmentTokenTTL.Milliseconds())
	}
	entries := auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenCreate, defaulted.ID)
	if len(entries) != 1 {
		t.Fatalf("enrollment_token.create audit entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if entry.Actor != audit.AuditActorCLI || entry.TargetType != audit.AuditTargetEnrollmentToken ||
		entry.TargetID != defaulted.ID || entry.RemoteIP != "" ||
		entry.Detail != fmt.Sprintf("expires_at=%d", defaulted.ExpiresAt) {
		t.Fatalf("CLI enrollment_token.create audit entry = %+v", entry)
	}

	// The CLI accepts fixed TTLs beyond the Web 30-day limit.
	longTTL := 365 * 24 * time.Hour
	long, err := svc.CreateCLI(ctx, CreateEnrollmentTokenCLIInput{
		TTL:       longTTL,
		CreatedBy: "cli-creator",
		Actor:     audit.AuditActorCLI,
	})
	if err != nil {
		t.Fatalf("CreateCLI long TTL: %v", err)
	}
	if got := long.ExpiresAt - long.CreatedAt; got != longTTL.Milliseconds() {
		t.Fatalf("long CLI token ttl = %d ms, want %d ms", got, longTTL.Milliseconds())
	}

	// The never-expire sentinel creates a token stored with expires_at 0.
	never, err := svc.CreateCLI(ctx, CreateEnrollmentTokenCLIInput{
		TTL:       store.NeverExpiresTokenTTL,
		CreatedBy: "cli-creator",
		Actor:     audit.AuditActorCLI,
	})
	if err != nil {
		t.Fatalf("CreateCLI never expires: %v", err)
	}
	if never.ExpiresAt != 0 || never.Status != store.EnrollmentStatusActive {
		t.Fatalf("never-expiring CLI token = %+v, want expires_at 0 active", never)
	}
	if entries := auditEntriesFor(t, st, audit.AuditActionEnrollmentTokenCreate, never.ID); len(entries) != 1 ||
		entries[0].Detail != "expires_at=0" {
		t.Fatalf("never-expiring CLI audit entries = %+v", entries)
	}

	// Negative TTLs other than the sentinel are rejected without side effects.
	beforeValidate, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if _, err := svc.CreateCLI(ctx, CreateEnrollmentTokenCLIInput{
		TTL:       -2 * time.Hour,
		CreatedBy: "cli-creator",
		Actor:     audit.AuditActorCLI,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("CreateCLI invalid ttl error = %v, want ErrValidation", err)
	}
	afterValidate, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens after validation: %v", err)
	}
	if len(afterValidate) != len(beforeValidate) {
		t.Fatalf("stored tokens after invalid CLI ttl = %d, want %d", len(afterValidate), len(beforeValidate))
	}

	// Audit failure rolls the CLI token creation back.
	restore := hideAuditLog(t, dbPath)
	_, createErr := svc.CreateCLI(ctx, CreateEnrollmentTokenCLIInput{
		TTL:       time.Hour,
		CreatedBy: "cli-creator",
		Actor:     audit.AuditActorCLI,
	})
	restore()
	if !errors.Is(createErr, ErrInternal) {
		t.Fatalf("CreateCLI with audit failure error = %v, want ErrInternal", createErr)
	}
	afterFailure, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens after failure: %v", err)
	}
	if len(afterFailure) != len(beforeValidate) {
		t.Fatalf("stored tokens after failed CLI create = %d, want %d", len(afterFailure), len(beforeValidate))
	}
}

func TestEnrollmentTokenServiceAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	st, dbPath := newApplicationTestStore(t)
	svc := NewEnrollmentTokenService(st, &recordingLogger{})

	existing, err := svc.Create(ctx, CreateEnrollmentTokenInput{
		TTLSeconds: intPtr(3600),
		Actor:      enrollmentTokenTestActor,
		RemoteIP:   enrollmentTokenTestRemoteIP,
	})
	if err != nil {
		t.Fatalf("Create seed token: %v", err)
	}
	before, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens before failure: %v", err)
	}

	restore := hideAuditLog(t, dbPath)
	_, createErr := svc.Create(ctx, CreateEnrollmentTokenInput{
		TTLSeconds: intPtr(60),
		Actor:      enrollmentTokenTestActor,
		RemoteIP:   enrollmentTokenTestRemoteIP,
	})
	_, revokeErr := svc.Revoke(ctx, RevokeEnrollmentTokenInput{
		ID:       existing.ID,
		Actor:    enrollmentTokenTestActor,
		RemoteIP: enrollmentTokenTestRemoteIP,
	})
	restore()

	if !errors.Is(createErr, ErrInternal) {
		t.Fatalf("Create with audit failure error = %v, want ErrInternal", createErr)
	}
	if !errors.Is(revokeErr, ErrInternal) {
		t.Fatalf("Revoke with audit failure error = %v, want ErrInternal", revokeErr)
	}

	after, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens after failure: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("enrollment tokens after failed Create = %d, want %d", len(after), len(before))
	}
	stored, err := st.GetEnrollmentToken(ctx, existing.ID)
	if err != nil {
		t.Fatalf("GetEnrollmentToken: %v", err)
	}
	if stored.RevokedAt != 0 || stored.Status != store.EnrollmentStatusActive {
		t.Fatalf("token after failed Revoke = %+v, want active and unrevoked", stored)
	}
}
