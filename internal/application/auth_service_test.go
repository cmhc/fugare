package application

import (
	"context"
	"errors"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

func TestAuthServiceCreateSessionRejectsPasswordChangedAfterAuthenticate(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	user := seedAdminUser(t, st)
	svc := NewAuthService(st, &recordingLogger{})

	authenticated, err := svc.Authenticate(ctx, "admin", adminTestPassword)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if err := st.UpdateUserPassword(ctx, user.ID, "new-admin-password-456"); err != nil {
		t.Fatalf("UpdateUserPassword: %v", err)
	}
	_, _, err = svc.CreateSession(ctx, authenticated.ID, authenticated.PasswordHash, authenticated.Username, "203.0.113.5")
	if !errors.Is(err, ErrUnauthenticated) || apperr.Code(err) != protocol.ErrCodeUnauthenticated {
		t.Fatalf("CreateSession after password change error = %v code=%q, want UNAUTHENTICATED", err, apperr.Code(err))
	}
	if _, err := st.GetSession(ctx, "any"); err == nil {
		t.Fatal("unexpected session lookup success")
	}
}

func TestAuthServiceSessionLifecycleAndCSRF(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	seedAdminUser(t, st)
	svc := NewAuthService(st, &recordingLogger{})

	authenticated, err := svc.Authenticate(ctx, "admin", adminTestPassword)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if authenticated.ID == "" || authenticated.Username != "admin" || authenticated.CreatedAt <= 0 {
		t.Fatalf("Authenticate user = %+v, want id, username and created_at", authenticated)
	}

	token, sess, err := svc.CreateSession(ctx, authenticated.ID, authenticated.PasswordHash, authenticated.Username, "203.0.113.5")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if token == "" || sess.UserID != authenticated.ID || sess.CSRFToken == "" {
		t.Fatalf("CreateSession returned token=%q session=%+v", token, sess)
	}
	if sess.ExpiresAt-sess.CreatedAt != DefaultSessionTTL.Milliseconds() {
		t.Fatalf("session ttl = %d ms, want %d ms", sess.ExpiresAt-sess.CreatedAt, DefaultSessionTTL.Milliseconds())
	}

	resolvedSess, resolvedUser, err := svc.GetSessionWithUser(ctx, token)
	if err != nil {
		t.Fatalf("GetSessionWithUser: %v", err)
	}
	if resolvedSess != sess {
		t.Fatalf("GetSessionWithUser session = %+v, want %+v", resolvedSess, sess)
	}
	if resolvedUser != authenticated {
		t.Fatalf("GetSessionWithUser user = %+v, want %+v", resolvedUser, authenticated)
	}

	if !ValidCSRF(resolvedSess, resolvedSess.CSRFToken) {
		t.Fatal("ValidCSRF rejected matching token")
	}
	if !resolvedSess.ValidCSRF(resolvedSess.CSRFToken) {
		t.Fatal("Session.ValidCSRF rejected matching token")
	}
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"wrong", resolvedSess.CSRFToken + "-wrong"},
		{"prefix", resolvedSess.CSRFToken[:len(resolvedSess.CSRFToken)-1]},
	} {
		if ValidCSRF(resolvedSess, tc.token) {
			t.Fatalf("ValidCSRF accepted %s token", tc.name)
		}
	}
	if ValidCSRF(Session{}, "anything") {
		t.Fatal("ValidCSRF accepted session with empty csrf token")
	}

	if err := svc.DeleteSession(ctx, token, authenticated.Username, authenticated.ID, "203.0.113.5"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, _, err := svc.GetSessionWithUser(ctx, token); !errors.Is(err, ErrUnauthenticated) || apperr.Code(err) != protocol.ErrCodeUnauthenticated {
		t.Fatalf("GetSessionWithUser after delete error = %v code=%q, want UNAUTHENTICATED", err, apperr.Code(err))
	}
}
