package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

func enrollTestServer(t *testing.T, st *Store, hostname, version string) EnrollResult {
	t.Helper()
	ctx := context.Background()
	issued, err := st.CreateEnrollmentToken(ctx, "admin", 0)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{
		Token:    issued.Token,
		Hostname: hostname,
		Version:  version,
		OS:       "linux",
		Arch:     "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	return res
}

func TestPasswordHash(t *testing.T) {
	const password = "correct horse battery staple"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	const prefix = "$argon2id$v=19$m=65536,t=3,p=2$"
	if !strings.HasPrefix(hash, prefix) {
		t.Fatalf("hash = %q, want prefix %q", hash, prefix)
	}
	if strings.Contains(hash, password) {
		t.Fatal("hash must not contain the plaintext password")
	}

	ok, err := VerifyPassword(hash, password)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword correct = %v, %v; want true, nil", ok, err)
	}
	for _, wrong := range []string{"wrong password", "", password + " "} {
		ok, err := VerifyPassword(hash, wrong)
		if err != nil || ok {
			t.Fatalf("VerifyPassword(%q) = %v, %v; want false, nil", wrong, ok, err)
		}
	}

	// Random salts make repeated hashes of the same password differ.
	hash2, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword second: %v", err)
	}
	if hash == hash2 {
		t.Fatal("two password hashes must use different random salts")
	}
	ok, err = VerifyPassword(hash2, password)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword second hash = %v, %v; want true, nil", ok, err)
	}

	// Unicode passwords round-trip.
	unicodeHash, err := HashPassword("密码-пароль-🔐")
	if err != nil {
		t.Fatalf("HashPassword unicode: %v", err)
	}
	if ok, err := VerifyPassword(unicodeHash, "密码-пароль-🔐"); err != nil || !ok {
		t.Fatalf("VerifyPassword unicode = %v, %v; want true, nil", ok, err)
	}

	if _, err := HashPassword(""); err == nil {
		t.Fatal("HashPassword empty password: expected error")
	}

	malformed := []string{
		"",
		"not-a-hash",
		"$argon2i$v=19$m=65536,t=3,p=2$c2FsdA$a2V5",
		"$argon2id$v=18$m=65536,t=3,p=2$c2FsdA$a2V5",
		"$argon2id$v=19$m=0,t=3,p=2$c2FsdA$a2V5",
		"$argon2id$v=19$m=65536,t=0,p=2$c2FsdA$a2V5",
		"$argon2id$v=19$m=65536,t=3,p=0$c2FsdA$a2V5",
		"$argon2id$v=19$m=9999999,t=3,p=2$c2FsdA$a2V5",
		"$argon2id$v=19$x=1,t=3,p=2$c2FsdA$a2V5",
		"$argon2id$v=19$m=65536,t=3,p=2$!!!$a2V5",
		"$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$",
		"$argon2id$v=19$m=65536,t=3,p=2$c2FsdA",
	}
	for _, bad := range malformed {
		if ok, err := VerifyPassword(bad, password); err == nil || ok {
			t.Errorf("VerifyPassword(%q) = %v, %v; want false with error", bad, ok, err)
		}
	}
}

func TestSession(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	hash, err := HashPassword("admin-password")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	user, err := st.CreateUser(ctx, "admin", hash)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	userID := user.ID

	before := protocol.NowMS()
	token, sess, err := st.CreateSession(ctx, userID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if token == "" {
		t.Fatal("plaintext session token is empty")
	}
	if sess.ID != HashToken(token) {
		t.Fatalf("session id = %q, want HashToken(token) %q", sess.ID, HashToken(token))
	}
	if sess.ID == token {
		t.Fatal("session id must not equal the plaintext token")
	}
	if sess.UserID != userID {
		t.Fatalf("session user_id = %q, want %q", sess.UserID, userID)
	}
	if sess.CSRFToken == "" || sess.CSRFToken == token {
		t.Fatalf("invalid csrf token %q", sess.CSRFToken)
	}
	if sess.ExpiresAt-sess.CreatedAt != DefaultSessionTTL.Milliseconds() {
		t.Fatalf("session ttl = %d ms, want %d ms", sess.ExpiresAt-sess.CreatedAt, DefaultSessionTTL.Milliseconds())
	}
	if sess.CreatedAt < before || sess.CreatedAt > protocol.NowMS() {
		t.Fatalf("session created_at = %d, want around %d", sess.CreatedAt, before)
	}

	// Only the token hash is stored in the database.
	var storedID, storedCSRF string
	if err := st.db.QueryRowContext(ctx, `SELECT id, csrf_token FROM sessions WHERE id = ?`, sess.ID).Scan(&storedID, &storedCSRF); err != nil {
		t.Fatalf("query stored session: %v", err)
	}
	if storedID != HashToken(token) || storedID == token {
		t.Fatalf("stored session id = %q, want token hash", storedID)
	}
	if storedCSRF != sess.CSRFToken {
		t.Fatalf("stored csrf = %q, want %q", storedCSRF, sess.CSRFToken)
	}

	// Token lookup and user join.
	got, err := st.GetSession(ctx, token)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if !reflect.DeepEqual(got, sess) {
		t.Fatalf("GetSession = %+v, want %+v", got, sess)
	}
	gotSess, gotUser, err := st.GetSessionWithUser(ctx, token)
	if err != nil {
		t.Fatalf("GetSessionWithUser: %v", err)
	}
	if !reflect.DeepEqual(gotSess, sess) || gotUser.ID != userID || gotUser.Username != "admin" {
		t.Fatalf("GetSessionWithUser = %+v, %+v", gotSess, gotUser)
	}

	// CSRF validation.
	if !ValidCSRF(sess, sess.CSRFToken) {
		t.Fatal("ValidCSRF rejected the matching token")
	}
	if !sess.ValidCSRF(sess.CSRFToken) {
		t.Fatal("Session.ValidCSRF rejected the matching token")
	}
	for _, bad := range []string{"", "wrong", sess.CSRFToken + "x", token} {
		if ValidCSRF(sess, bad) {
			t.Errorf("ValidCSRF accepted invalid token %q", bad)
		}
	}

	// Invalid and unknown tokens.
	for _, bad := range []string{"", "   ", "unknown-token"} {
		if _, err := st.GetSession(ctx, bad); !errors.Is(err, ErrSessionInvalid) {
			t.Errorf("GetSession(%q) error = %v, want ErrSessionInvalid", bad, err)
		}
	}
	if _, _, err := st.GetSessionWithUser(ctx, "unknown-token"); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("GetSessionWithUser unknown error = %v, want ErrSessionInvalid", err)
	}

	// Sessions require an existing user.
	if _, _, err := st.CreateSession(ctx, "missing-user"); err == nil {
		t.Fatal("CreateSession for unknown user: expected foreign key error")
	}
	if _, _, err := st.CreateSession(ctx, ""); err == nil {
		t.Fatal("CreateSession empty user id: expected error")
	}

	// A second session is independent.
	token2, sess2, err := st.CreateSession(ctx, userID)
	if err != nil {
		t.Fatalf("CreateSession second: %v", err)
	}
	if token2 == token || sess2.CSRFToken == sess.CSRFToken || sess2.ID == sess.ID {
		t.Fatal("second session must have distinct token and csrf token")
	}

	// Expired sessions are rejected and cleaned up.
	if _, err := st.db.ExecContext(ctx, `UPDATE sessions SET expires_at = ? WHERE id = ?`, protocol.NowMS()-1, sess.ID); err != nil {
		t.Fatalf("expire session: %v", err)
	}
	if _, err := st.GetSession(ctx, token); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("GetSession expired error = %v, want ErrSessionExpired", err)
	}
	if _, _, err := st.GetSessionWithUser(ctx, token); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("GetSessionWithUser expired error = %v, want ErrSessionExpired", err)
	}
	if _, err := st.CleanupExpiredSessions(ctx, 0); err == nil {
		t.Fatal("CleanupExpiredSessions non-positive now: expected error")
	}
	removed, err := st.CleanupExpiredSessions(ctx, protocol.NowMS())
	if err != nil {
		t.Fatalf("CleanupExpiredSessions: %v", err)
	}
	if removed != 1 {
		t.Fatalf("CleanupExpiredSessions removed = %d, want 1", removed)
	}
	if _, err := st.GetSession(ctx, token); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("cleaned up session error = %v, want ErrSessionInvalid", err)
	}
	if got2, err := st.GetSession(ctx, token2); err != nil || got2.UserID != userID {
		t.Fatalf("valid session was removed by cleanup: %+v, %v", got2, err)
	}
	if removed, err := st.CleanupExpiredSessions(ctx, protocol.NowMS()); err != nil || removed != 0 {
		t.Fatalf("second CleanupExpiredSessions = %d, %v; want 0, nil", removed, err)
	}

	// Deleting a session invalidates it immediately and is idempotent.
	if err := st.DeleteSession(ctx, token2); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, err := st.GetSession(ctx, token2); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("deleted session error = %v, want ErrSessionInvalid", err)
	}
	if err := st.DeleteSession(ctx, token2); err != nil {
		t.Fatalf("DeleteSession repeat: %v", err)
	}
	if err := st.DeleteSession(ctx, ""); err != nil {
		t.Fatalf("DeleteSession empty token: %v", err)
	}
	if err := st.DeleteSession(ctx, "never-existed"); err != nil {
		t.Fatalf("DeleteSession unknown token: %v", err)
	}

	// DeleteSessionsForUser removes all sessions of that user.
	tokA, _, err := st.CreateSession(ctx, userID)
	if err != nil {
		t.Fatalf("CreateSession A: %v", err)
	}
	tokB, _, err := st.CreateSession(ctx, userID)
	if err != nil {
		t.Fatalf("CreateSession B: %v", err)
	}
	n, err := st.DeleteSessionsForUser(ctx, userID)
	if err != nil || n != 2 {
		t.Fatalf("DeleteSessionsForUser = %d, %v; want 2, nil", n, err)
	}
	for _, tok := range []string{tokA, tokB} {
		if _, err := st.GetSession(ctx, tok); !errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("session after DeleteSessionsForUser error = %v, want ErrSessionInvalid", err)
		}
	}
	if n, err := st.DeleteSessionsForUser(ctx, userID); err != nil || n != 0 {
		t.Fatalf("DeleteSessionsForUser second = %d, %v; want 0, nil", n, err)
	}
	if _, err := st.DeleteSessionsForUser(ctx, ""); err == nil {
		t.Fatal("DeleteSessionsForUser empty user id: expected error")
	}
}

func TestAgentToken(t *testing.T) {
	ctx := context.Background()

	token, hash, err := GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken: %v", err)
	}
	if token == "" || hash == "" {
		t.Fatal("GenerateAgentToken returned empty values")
	}
	if hash != HashToken(token) || hash == token {
		t.Fatalf("hash = %q, want HashToken(token) %q", hash, HashToken(token))
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("agent token is not raw base64url: %v", err)
	}
	if len(raw) != AgentTokenBytes {
		t.Fatalf("agent token random bytes = %d, want %d", len(raw), AgentTokenBytes)
	}
	token2, hash2, err := GenerateAgentToken()
	if err != nil {
		t.Fatalf("GenerateAgentToken second: %v", err)
	}
	if token2 == token || hash2 == hash {
		t.Fatal("two generated agent tokens must differ")
	}
	if !VerifyAgentToken(token, hash) || !VerifyAgentToken(token2, hash2) {
		t.Fatal("VerifyAgentToken rejected the matching token")
	}
	if VerifyAgentToken(token, hash2) || VerifyAgentToken(token2, hash) {
		t.Fatal("VerifyAgentToken accepted a mismatched token")
	}
	if VerifyAgentToken("", hash) || VerifyAgentToken(token, "") || VerifyAgentToken("wrong", hash) {
		t.Fatal("VerifyAgentToken accepted an invalid token or hash")
	}

	// Enrolled servers persist only the agent token hash and can be looked up.
	st := newTestStore(t)
	res := enrollTestServer(t, st, "agent-1", "1.0.0")
	srv := res.Server
	if res.AgentToken == "" {
		t.Fatal("enroll returned empty agent token")
	}
	if srv.AgentTokenHash != HashToken(res.AgentToken) || srv.AgentTokenHash == res.AgentToken {
		t.Fatalf("server agent_token_hash = %q, want HashToken(%q)", srv.AgentTokenHash, res.AgentToken)
	}
	if !VerifyAgentToken(res.AgentToken, srv.AgentTokenHash) {
		t.Fatal("VerifyAgentToken rejected enrolled token")
	}
	var stored string
	if err := st.db.QueryRowContext(ctx, `SELECT agent_token_hash FROM servers WHERE id = ?`, srv.ID).Scan(&stored); err != nil {
		t.Fatalf("query agent_token_hash: %v", err)
	}
	if stored != srv.AgentTokenHash || strings.Contains(stored, res.AgentToken) {
		t.Fatal("database must store the agent token hash only")
	}

	found, err := st.GetServerByAgentToken(ctx, res.AgentToken)
	if err != nil {
		t.Fatalf("GetServerByAgentToken: %v", err)
	}
	if found.ID != srv.ID || found.Hostname != "agent-1" {
		t.Fatalf("GetServerByAgentToken = %+v", found)
	}
	if _, err := st.GetServerByAgentToken(ctx, "wrong-token"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetServerByAgentToken wrong token error = %v, want sql.ErrNoRows", err)
	}
	for _, empty := range []string{"", "   "} {
		if _, err := st.GetServerByAgentToken(ctx, empty); !errors.Is(err, ErrInvalidAgentToken) {
			t.Fatalf("GetServerByAgentToken(%q) error = %v, want ErrInvalidAgentToken", empty, err)
		}
	}

	// A second server gets its own independent token.
	res2 := enrollTestServer(t, st, "agent-2", "1.0.0")
	if res2.AgentToken == res.AgentToken || res2.Server.AgentTokenHash == srv.AgentTokenHash {
		t.Fatal("second server must have a distinct agent token")
	}
	found2, err := st.GetServerByAgentToken(ctx, res2.AgentToken)
	if err != nil || found2.ID != res2.Server.ID {
		t.Fatalf("GetServerByAgentToken second = %+v, %v", found2, err)
	}
}

func TestServer(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	res := enrollTestServer(t, st, "web-1", "1.0.0")
	srv := res.Server
	if srv.ID == "" {
		t.Fatal("enrolled server has empty id")
	}
	if srv.Hostname != "web-1" || srv.Version != "1.0.0" || srv.OS != "linux" || srv.Arch != "amd64" {
		t.Fatalf("enrolled server fields = %+v", srv)
	}
	if srv.EnforcerMode != "" || srv.Online || srv.LastSeenAt != 0 || srv.QueueDepth != 0 {
		t.Fatalf("fresh server state = %+v, want offline with zero last_seen", srv)
	}
	if srv.ActiveBans == nil || len(srv.ActiveBans) != 0 || srv.PausedRules == nil || len(srv.PausedRules) != 0 {
		t.Fatalf("fresh server arrays = %#v / %#v, want empty non-nil slices", srv.ActiveBans, srv.PausedRules)
	}
	if srv.CreatedAt <= 0 {
		t.Fatalf("created_at = %d, want positive", srv.CreatedAt)
	}

	got, err := st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.ID != srv.ID || got.Hostname != "web-1" || got.AgentTokenHash != srv.AgentTokenHash || got.Online {
		t.Fatalf("GetServer = %+v", got)
	}
	if _, err := st.GetServer(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetServer missing error = %v, want sql.ErrNoRows", err)
	}
	if _, err := st.GetServer(ctx, ""); err == nil {
		t.Fatal("GetServer empty id: expected error")
	}

	// hello updates reported metadata, last_seen, and online status.
	before := protocol.NowMS()
	hello := protocol.AgentHello{
		Hostname:     "web-renamed",
		Version:      "1.1.0",
		OS:           "linux",
		Arch:         "arm64",
		EnforcerMode: protocol.EnforcerNftables,
	}
	if err := st.UpdateServerHello(ctx, srv.ID, hello); err != nil {
		t.Fatalf("UpdateServerHello: %v", err)
	}
	got, err = st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("GetServer after hello: %v", err)
	}
	if got.Hostname != "web-renamed" || got.Version != "1.1.0" || got.OS != "linux" || got.Arch != "arm64" ||
		got.EnforcerMode != protocol.EnforcerNftables {
		t.Fatalf("server after hello = %+v", got)
	}
	if got.LastSeenAt < before || !got.Online {
		t.Fatalf("server after hello last_seen=%d online=%v, want >= %d and online", got.LastSeenAt, got.Online, before)
	}
	if err := st.UpdateServerHello(ctx, srv.ID, protocol.AgentHello{}); err == nil {
		t.Fatal("UpdateServerHello invalid hello: expected error")
	}
	if err := st.UpdateServerHello(ctx, "missing", hello); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateServerHello missing error = %v, want sql.ErrNoRows", err)
	}

	// report_state updates reported state and last_seen.
	before = protocol.NowMS()
	state := protocol.ReportState{
		Online:       true,
		Version:      "1.2.0",
		Hostname:     "web-state",
		EnforcerMode: protocol.EnforcerNftJSON,
		ActiveBans:   []string{"203.0.113.5", "2001:db8::1"},
		PausedRules:  []string{"rule-1"},
		QueueDepth:   4,
	}
	if err := st.UpdateServerState(ctx, srv.ID, state); err != nil {
		t.Fatalf("UpdateServerState: %v", err)
	}
	got, err = st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("GetServer after state: %v", err)
	}
	if got.Version != "1.2.0" || got.Hostname != "web-state" || got.EnforcerMode != protocol.EnforcerNftJSON ||
		got.QueueDepth != 4 || !got.Online || got.LastSeenAt < before {
		t.Fatalf("server after state = %+v", got)
	}
	if !reflect.DeepEqual(got.ActiveBans, state.ActiveBans) || !reflect.DeepEqual(got.PausedRules, state.PausedRules) {
		t.Fatalf("server arrays = %#v / %#v, want %#v / %#v", got.ActiveBans, got.PausedRules, state.ActiveBans, state.PausedRules)
	}

	// Nil slices persist as empty arrays, and online=false is stored.
	offlineState := protocol.ReportState{
		Online:       false,
		Version:      "1.2.1",
		Hostname:     "web-state",
		EnforcerMode: protocol.EnforcerMemory,
	}
	if err := st.UpdateServerState(ctx, srv.ID, offlineState); err != nil {
		t.Fatalf("UpdateServerState offline: %v", err)
	}
	got, err = st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("GetServer after offline state: %v", err)
	}
	if got.Online || got.ActiveBans == nil || len(got.ActiveBans) != 0 || got.PausedRules == nil || len(got.PausedRules) != 0 || got.QueueDepth != 0 {
		t.Fatalf("server after offline state = %+v", got)
	}
	if err := st.UpdateServerState(ctx, srv.ID, protocol.ReportState{}); err == nil {
		t.Fatal("UpdateServerState invalid state: expected error")
	}
	if err := st.UpdateServerState(ctx, "missing", offlineState); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateServerState missing error = %v, want sql.ErrNoRows", err)
	}

	// last_seen refresh brings the server back online; explicit offline clears it.
	if err := st.UpdateServerLastSeen(ctx, srv.ID); err != nil {
		t.Fatalf("UpdateServerLastSeen: %v", err)
	}
	got, err = st.GetServer(ctx, srv.ID)
	if err != nil || !got.Online {
		t.Fatalf("GetServer after last_seen = %+v, %v; want online", got, err)
	}
	lastSeen := got.LastSeenAt
	if err := st.SetServerOffline(ctx, srv.ID); err != nil {
		t.Fatalf("SetServerOffline: %v", err)
	}
	got, err = st.GetServer(ctx, srv.ID)
	if err != nil || got.Online {
		t.Fatalf("GetServer after SetServerOffline = %+v, %v; want offline", got, err)
	}
	if got.LastSeenAt != lastSeen {
		t.Fatalf("SetServerOffline changed last_seen_at from %d to %d", lastSeen, got.LastSeenAt)
	}
	if err := st.SetServerOffline(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("SetServerOffline missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.UpdateServerLastSeen(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UpdateServerLastSeen missing error = %v, want sql.ErrNoRows", err)
	}

	// Online is derived from last_seen_at: a stale last_seen becomes offline
	// even if the stored online flag is still set.
	if err := st.UpdateServerHello(ctx, srv.ID, hello); err != nil {
		t.Fatalf("UpdateServerHello again: %v", err)
	}
	stale := protocol.NowMS() - ServerOnlineWindowMS - 15_000
	if _, err := st.db.ExecContext(ctx, `UPDATE servers SET last_seen_at = ? WHERE id = ?`, stale, srv.ID); err != nil {
		t.Fatalf("set stale last_seen: %v", err)
	}
	got, err = st.GetServer(ctx, srv.ID)
	if err != nil || got.Online || got.LastSeenAt != stale {
		t.Fatalf("GetServer stale = %+v, %v; want offline with last_seen %d", got, err, stale)
	}

	// Boundary checks for the 45 second online window.
	base := int64(1_800_000_000_000)
	cases := []struct {
		name       string
		lastSeenAt int64
		nowMS      int64
		want       bool
	}{
		{"fresh", base, base, true},
		{"exact boundary", base, base + ServerOnlineWindowMS, true},
		{"one ms stale", base, base + ServerOnlineWindowMS + 1, false},
		{"never seen", 0, base, false},
		{"zero now", base, 0, false},
		{"clock skew in future", base + 1000, base, true},
	}
	for _, tc := range cases {
		if got := IsServerOnline(tc.lastSeenAt, tc.nowMS); got != tc.want {
			t.Errorf("IsServerOnline(%s: %d, %d) = %v, want %v", tc.name, tc.lastSeenAt, tc.nowMS, got, tc.want)
		}
	}

	// Listing includes all servers and reflects online status.
	if err := st.UpdateServerLastSeen(ctx, srv.ID); err != nil {
		t.Fatalf("UpdateServerLastSeen before list: %v", err)
	}
	second := enrollTestServer(t, st, "web-2", "2.0.0")
	servers, err := st.ListServers(ctx)
	if err != nil {
		t.Fatalf("ListServers: %v", err)
	}
	if len(servers) != 2 {
		t.Fatalf("ListServers len = %d, want 2", len(servers))
	}
	byID := make(map[string]Server, len(servers))
	for _, s := range servers {
		byID[s.ID] = s
		if s.ActiveBans == nil || s.PausedRules == nil {
			t.Errorf("ListServers server %s has nil slices", s.ID)
		}
	}
	if s, ok := byID[srv.ID]; !ok || !s.Online {
		t.Errorf("listed first server = %+v, present=%v; want online", s, ok)
	}
	if s, ok := byID[second.Server.ID]; !ok || s.Online {
		t.Errorf("listed second server = %+v, present=%v; want offline", s, ok)
	}
}

func TestEnrollmentToken(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	before := protocol.NowMS()
	issued, err := st.CreateEnrollmentToken(ctx, "admin", 0)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	if issued.Token == "" || issued.ID == "" {
		t.Fatalf("issued token = %+v, want id and plaintext token", issued)
	}
	if issued.CreatedBy != "admin" || issued.Status != EnrollmentStatusActive {
		t.Fatalf("issued token metadata = %+v", issued.EnrollmentToken)
	}
	if issued.UsedAt != 0 || issued.UsedByServerID != "" || issued.RevokedAt != 0 {
		t.Fatalf("fresh token should be unused and unrevoked: %+v", issued.EnrollmentToken)
	}
	if issued.ExpiresAt-issued.CreatedAt != DefaultEnrollmentTokenTTL.Milliseconds() {
		t.Fatalf("default ttl = %d ms, want %d ms", issued.ExpiresAt-issued.CreatedAt, DefaultEnrollmentTokenTTL.Milliseconds())
	}
	if issued.ExpiresAt-issued.CreatedAt != int64(24*time.Hour/time.Millisecond) {
		t.Fatalf("default ttl = %d ms, want 24h", issued.ExpiresAt-issued.CreatedAt)
	}
	if issued.CreatedAt < before || issued.CreatedAt > protocol.NowMS() {
		t.Fatalf("created_at = %d, want around %d", issued.CreatedAt, before)
	}

	// Only the token hash is stored and lists never include plaintext.
	var storedHash string
	if err := st.db.QueryRowContext(ctx, `SELECT token_hash FROM enrollment_tokens WHERE id = ?`, issued.ID).Scan(&storedHash); err != nil {
		t.Fatalf("query token_hash: %v", err)
	}
	if storedHash != HashToken(issued.Token) || storedHash == issued.Token || strings.Contains(storedHash, issued.Token) {
		t.Fatalf("stored token_hash = %q, want hash of plaintext", storedHash)
	}
	listed, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != issued.ID || listed[0].Status != EnrollmentStatusActive {
		t.Fatalf("ListEnrollmentTokens = %+v", listed)
	}
	listedJSON, err := json.Marshal(listed)
	if err != nil {
		t.Fatalf("marshal token list: %v", err)
	}
	if strings.Contains(string(listedJSON), issued.Token) {
		t.Fatal("token list JSON leaked the plaintext token")
	}
	gotTok, err := st.GetEnrollmentToken(ctx, issued.ID)
	if err != nil || gotTok.ID != issued.ID || gotTok.Status != EnrollmentStatusActive {
		t.Fatalf("GetEnrollmentToken = %+v, %v", gotTok, err)
	}
	if _, err := st.GetEnrollmentToken(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetEnrollmentToken missing error = %v, want sql.ErrNoRows", err)
	}

	// Custom TTL and validation.
	custom, err := st.CreateEnrollmentToken(ctx, "admin", 90*time.Minute)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken custom ttl: %v", err)
	}
	if custom.ExpiresAt-custom.CreatedAt != (90 * time.Minute).Milliseconds() {
		t.Fatalf("custom ttl = %d ms, want %d ms", custom.ExpiresAt-custom.CreatedAt, (90 * time.Minute).Milliseconds())
	}
	if _, err := st.CreateEnrollmentToken(ctx, "  ", 0); err == nil {
		t.Fatal("CreateEnrollmentToken empty creator: expected error")
	}

	// Unknown and empty tokens are invalid.
	for _, bad := range []string{"", "unknown-token"} {
		if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{Token: bad, Hostname: "h", Version: "v1"}); !errors.Is(err, ErrEnrollTokenInvalid) {
			t.Fatalf("ConsumeEnrollmentToken(%q) error = %v, want ErrEnrollTokenInvalid", bad, err)
		}
	}

	// Invalid input rolls back and leaves the token usable.
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{Token: issued.Token, Hostname: "", Version: "v1"}); err == nil {
		t.Fatal("ConsumeEnrollmentToken empty hostname: expected error")
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{Token: issued.Token, Hostname: "h", Version: ""}); err == nil {
		t.Fatal("ConsumeEnrollmentToken empty version: expected error")
	}
	afterFailed, err := st.GetEnrollmentToken(ctx, issued.ID)
	if err != nil || afterFailed.Status != EnrollmentStatusActive || afterFailed.UsedAt != 0 {
		t.Fatalf("token after failed consume = %+v, %v; want still active", afterFailed, err)
	}
	if servers, err := st.ListServers(ctx); err != nil || len(servers) != 0 {
		t.Fatalf("servers after failed consume = %+v, %v; want none", servers, err)
	}

	// Successful consumption creates the server and marks the token used.
	enrolled, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{
		Token:    issued.Token,
		Hostname: " host-1 ",
		Version:  " v1 ",
		OS:       " linux ",
		Arch:     " amd64 ",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	if enrolled.AgentToken == "" || enrolled.Server.ID == "" {
		t.Fatalf("enroll result = %+v", enrolled)
	}
	if enrolled.Server.Hostname != "host-1" || enrolled.Server.Version != "v1" || enrolled.Server.OS != "linux" || enrolled.Server.Arch != "amd64" {
		t.Fatalf("enrolled server fields not trimmed: %+v", enrolled.Server)
	}
	if enrolled.Server.AgentTokenHash != HashToken(enrolled.AgentToken) {
		t.Fatal("enrolled server agent token hash mismatch")
	}
	usedTok, err := st.GetEnrollmentToken(ctx, issued.ID)
	if err != nil {
		t.Fatalf("GetEnrollmentToken used: %v", err)
	}
	if usedTok.Status != EnrollmentStatusUsed || usedTok.UsedAt <= 0 || usedTok.UsedByServerID != enrolled.Server.ID {
		t.Fatalf("used token = %+v", usedTok)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{Token: issued.Token, Hostname: "host-2", Version: "v1"}); !errors.Is(err, ErrEnrollTokenUsed) {
		t.Fatalf("reused token error = %v, want ErrEnrollTokenUsed", err)
	}
	servers, err := st.ListServers(ctx)
	if err != nil || len(servers) != 1 || servers[0].ID != enrolled.Server.ID {
		t.Fatalf("servers after consume = %+v, %v; want only enrolled server", servers, err)
	}

	// Expired tokens are rejected and reported as expired.
	expiring, err := st.CreateEnrollmentToken(ctx, "admin", 5*time.Millisecond)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken expiring: %v", err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{Token: expiring.Token, Hostname: "host-exp", Version: "v1"}); !errors.Is(err, ErrEnrollTokenExpired) {
		t.Fatalf("expired token error = %v, want ErrEnrollTokenExpired", err)
	}
	expiredTok, err := st.GetEnrollmentToken(ctx, expiring.ID)
	if err != nil || expiredTok.Status != EnrollmentStatusExpired || expiredTok.UsedAt != 0 {
		t.Fatalf("expired token state = %+v, %v", expiredTok, err)
	}

	// Revoked tokens are rejected and revocation is idempotent.
	revoked, err := st.CreateEnrollmentToken(ctx, "admin", 0)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken revocable: %v", err)
	}
	if err := st.RevokeEnrollmentToken(ctx, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollmentToken: %v", err)
	}
	revokedTok, err := st.GetEnrollmentToken(ctx, revoked.ID)
	if err != nil || revokedTok.Status != EnrollmentStatusRevoked || revokedTok.RevokedAt <= 0 {
		t.Fatalf("revoked token state = %+v, %v", revokedTok, err)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{Token: revoked.Token, Hostname: "host-rev", Version: "v1"}); !errors.Is(err, ErrEnrollTokenRevoked) {
		t.Fatalf("revoked token error = %v, want ErrEnrollTokenRevoked", err)
	}
	firstRevokedAt := revokedTok.RevokedAt
	if err := st.RevokeEnrollmentToken(ctx, revoked.ID); err != nil {
		t.Fatalf("RevokeEnrollmentToken repeat: %v", err)
	}
	revokedAgain, err := st.GetEnrollmentToken(ctx, revoked.ID)
	if err != nil || revokedAgain.RevokedAt != firstRevokedAt {
		t.Fatalf("revoked token after repeat revoke = %+v, %v; want revoked_at unchanged %d", revokedAgain, err, firstRevokedAt)
	}
	if err := st.RevokeEnrollmentToken(ctx, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("RevokeEnrollmentToken missing error = %v, want sql.ErrNoRows", err)
	}
	if err := st.RevokeEnrollmentToken(ctx, ""); err == nil {
		t.Fatal("RevokeEnrollmentToken empty id: expected error")
	}

	// Failed consumptions never create servers.
	servers, err = st.ListServers(ctx)
	if err != nil || len(servers) != 1 {
		t.Fatalf("servers after rejected tokens = %+v, %v; want 1", servers, err)
	}

	// Full list reflects every status and never contains any plaintext token.
	all, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens all: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("ListEnrollmentTokens len = %d, want 4", len(all))
	}
	statusByID := make(map[string]string, len(all))
	for _, tok := range all {
		statusByID[tok.ID] = tok.Status
	}
	wantStatus := map[string]string{
		issued.ID:   EnrollmentStatusUsed,
		custom.ID:   EnrollmentStatusActive,
		expiring.ID: EnrollmentStatusExpired,
		revoked.ID:  EnrollmentStatusRevoked,
	}
	if !reflect.DeepEqual(statusByID, wantStatus) {
		t.Fatalf("token statuses = %v, want %v", statusByID, wantStatus)
	}
	allJSON, err := json.Marshal(all)
	if err != nil {
		t.Fatalf("marshal all tokens: %v", err)
	}
	for _, plain := range []string{issued.Token, custom.Token, expiring.Token, revoked.Token} {
		if strings.Contains(string(allJSON), plain) {
			t.Fatalf("token list JSON leaked plaintext token %q", plain)
		}
	}
}

func TestNeverExpiringEnrollmentToken(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	issued, err := st.CreateEnrollmentToken(ctx, "admin", NeverExpiresTokenTTL)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken never expires: %v", err)
	}
	if issued.Token == "" || issued.ID == "" {
		t.Fatalf("issued never-expiring token = %+v, want id and plaintext", issued)
	}
	if issued.ExpiresAt != 0 {
		t.Fatalf("never-expiring expires_at = %d, want 0", issued.ExpiresAt)
	}
	if issued.Status != EnrollmentStatusActive {
		t.Fatalf("never-expiring status = %q, want active", issued.Status)
	}

	// Never-expiring tokens stay active in list and detail regardless of age.
	listed, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != issued.ID || listed[0].ExpiresAt != 0 || listed[0].Status != EnrollmentStatusActive {
		t.Fatalf("listed never-expiring tokens = %+v, want active expires_at=0", listed)
	}
	got, err := st.GetEnrollmentToken(ctx, issued.ID)
	if err != nil || got.Status != EnrollmentStatusActive || got.ExpiresAt != 0 {
		t.Fatalf("GetEnrollmentToken never expires = %+v, %v", got, err)
	}

	revokable, err := st.CreateEnrollmentToken(ctx, "admin", NeverExpiresTokenTTL)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken revocable never expires: %v", err)
	}
	if err := st.RevokeEnrollmentToken(ctx, revokable.ID); err != nil {
		t.Fatalf("RevokeEnrollmentToken never expires: %v", err)
	}
	revoked, err := st.GetEnrollmentToken(ctx, revokable.ID)
	if err != nil || revoked.Status != EnrollmentStatusRevoked || revoked.RevokedAt <= 0 {
		t.Fatalf("revoked never-expiring token = %+v, %v; want revoked", revoked, err)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{
		Token: revokable.Token, Hostname: "host-rev", Version: "v1",
	}); !errors.Is(err, ErrEnrollTokenRevoked) {
		t.Fatalf("consume revoked never-expiring token error = %v, want ErrEnrollTokenRevoked", err)
	}

	// A never-expiring token can still be enrolled once, then becomes used.
	enrolled, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{
		Token: issued.Token, Hostname: "host-never", Version: "v1", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("consume never-expiring token: %v", err)
	}
	if enrolled.Server.ID == "" || enrolled.AgentToken == "" {
		t.Fatalf("enroll result = %+v", enrolled)
	}
	used, err := st.GetEnrollmentToken(ctx, issued.ID)
	if err != nil || used.Status != EnrollmentStatusUsed || used.UsedAt <= 0 || used.UsedByServerID != enrolled.Server.ID {
		t.Fatalf("used never-expiring token = %+v, %v; want used", used, err)
	}
	if _, err := st.ConsumeEnrollmentToken(ctx, EnrollInput{
		Token: issued.Token, Hostname: "host-2", Version: "v1",
	}); !errors.Is(err, ErrEnrollTokenUsed) {
		t.Fatalf("reuse never-expiring token error = %v, want ErrEnrollTokenUsed", err)
	}
}
