package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func TestEnrollmentServiceConsumeToken(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	tokens := NewEnrollmentTokenService(st, &recordingLogger{})
	svc := NewEnrollmentService(st, &recordingLogger{})

	issued, err := tokens.Create(ctx, CreateEnrollmentTokenInput{Actor: "admin"})
	if err != nil {
		t.Fatalf("Create enrollment token: %v", err)
	}
	res, err := svc.ConsumeToken(ctx, EnrollRequest{
		Token:    "  " + issued.Token + "  ",
		Hostname: "  web-1  ",
		Version:  " 0.1.0 ",
		OS:       " linux ",
		Arch:     " amd64 ",
	})
	if err != nil {
		t.Fatalf("ConsumeToken valid: %v", err)
	}
	if res.ServerID == "" || res.AgentToken == "" {
		t.Fatalf("ConsumeToken response = %+v, want server_id and agent_token", res)
	}
	srv, err := st.GetServer(ctx, res.ServerID)
	if err != nil {
		t.Fatalf("GetServer(enrolled): %v", err)
	}
	if srv.Hostname != "web-1" || srv.Version != "0.1.0" || srv.OS != "linux" || srv.Arch != "amd64" {
		t.Fatalf("enrolled server fields = %+v, want trimmed values", srv)
	}
	if srv.AgentTokenHash == "" || srv.AgentTokenHash == res.AgentToken {
		t.Fatalf("agent token hash = %q, want non-plaintext hash", srv.AgentTokenHash)
	}
	if got, err := st.GetServerByAgentToken(ctx, res.AgentToken); err != nil || got.ID != res.ServerID {
		t.Fatalf("GetServerByAgentToken = %+v, %v; want %s", got, err, res.ServerID)
	}

	// The token is single-use and reports ENROLL_TOKEN_USED.
	_, err = svc.ConsumeToken(ctx, EnrollRequest{
		Token: issued.Token, Hostname: "web-2", Version: "0.1.0",
	})
	if apperr.Code(err) != protocol.ErrCodeEnrollTokenUsed ||
		err.Error() != "enrollment token has already been used: "+store.ErrEnrollTokenUsed.Error() {
		t.Fatalf("reused token error = %v code=%q", err, apperr.Code(err))
	}
	if !errors.Is(err, store.ErrEnrollTokenUsed) {
		t.Fatalf("reused token error = %v, want cause ErrEnrollTokenUsed", err)
	}

	// Unknown, empty, expired, and revoked tokens keep their fixed codes.
	_, err = svc.ConsumeToken(ctx, EnrollRequest{
		Token: "not-a-real-token", Hostname: "web-3", Version: "0.1.0",
	})
	if apperr.Code(err) != protocol.ErrCodeEnrollTokenInvalid || !errors.Is(err, store.ErrEnrollTokenInvalid) {
		t.Fatalf("unknown token error = %v code=%q", err, apperr.Code(err))
	}
	_, err = svc.ConsumeToken(ctx, EnrollRequest{
		Token: "   ", Hostname: "web-3", Version: "0.1.0",
	})
	if apperr.Code(err) != protocol.ErrCodeEnrollTokenInvalid {
		t.Fatalf("empty token error = %v code=%q, want ENROLL_TOKEN_INVALID", err, apperr.Code(err))
	}

	expired, err := st.CreateEnrollmentToken(ctx, "admin", time.Millisecond)
	if err != nil {
		t.Fatalf("Create expired token: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	_, err = svc.ConsumeToken(ctx, EnrollRequest{
		Token: expired.Token, Hostname: "web-expired", Version: "0.1.0",
	})
	if apperr.Code(err) != protocol.ErrCodeEnrollTokenExpired || !errors.Is(err, store.ErrEnrollTokenExpired) {
		t.Fatalf("expired token error = %v code=%q", err, apperr.Code(err))
	}

	revoked, err := st.CreateEnrollmentToken(ctx, "admin", time.Hour)
	if err != nil {
		t.Fatalf("Create revoked token: %v", err)
	}
	if err := st.RevokeEnrollmentToken(ctx, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollmentToken: %v", err)
	}
	_, err = svc.ConsumeToken(ctx, EnrollRequest{
		Token: revoked.Token, Hostname: "web-revoked", Version: "0.1.0",
	})
	if apperr.Code(err) != protocol.ErrCodeEnrollTokenInvalid || !errors.Is(err, store.ErrEnrollTokenRevoked) {
		t.Fatalf("revoked token error = %v code=%q", err, apperr.Code(err))
	}

	// Validation failures do not consume a valid token.
	valid, err := tokens.Create(ctx, CreateEnrollmentTokenInput{Actor: "admin"})
	if err != nil {
		t.Fatalf("Create valid token: %v", err)
	}
	_, err = svc.ConsumeToken(ctx, EnrollRequest{Token: valid.Token, Version: "0.1.0"})
	if apperr.Code(err) != protocol.ErrCodeValidationError || err.Error() != "hostname is required" {
		t.Fatalf("missing hostname error = %v code=%q", err, apperr.Code(err))
	}
	_, err = svc.ConsumeToken(ctx, EnrollRequest{Token: valid.Token, Hostname: "web-valid"})
	if apperr.Code(err) != protocol.ErrCodeValidationError || err.Error() != "version is required" {
		t.Fatalf("missing version error = %v code=%q", err, apperr.Code(err))
	}
	if _, err := svc.ConsumeToken(ctx, EnrollRequest{
		Token: valid.Token, Hostname: "web-valid", Version: "0.1.0",
	}); err != nil {
		t.Fatalf("ConsumeToken after validation failures: %v", err)
	}
}
