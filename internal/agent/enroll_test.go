package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/fugare/fugare/internal/agent/state"
)

func TestEnrollWritesCredentialsAndSendsRequest(t *testing.T) {
	var got struct {
		Token    string `json:"token"`
		Hostname string `json:"hostname"`
		Version  string `json:"version"`
		OS       string `json:"os"`
		Arch     string `json:"arch"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/agent/enroll" {
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read enroll request: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("decode enroll request: %v", err)
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"server_id":"srv-1","agent_token":"agent-token-1"}`)
	}))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "agent-credentials.json")
	err := Enroll(context.Background(), EnrollOptions{
		CenterURL: srv.URL,
		Token:     "one-time-token",
		TokenFile: tokenFile,
		Hostname:  "web-01",
		Version:   "1.2.3",
		OS:        "linux",
		Arch:      "amd64",
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if got.Token != "one-time-token" || got.Hostname != "web-01" || got.Version != "1.2.3" || got.OS != "linux" || got.Arch != "amd64" {
		t.Fatalf("enroll request = %+v", got)
	}
	creds, err := state.ReadCredentials(tokenFile)
	if err != nil {
		t.Fatalf("ReadCredentials: %v", err)
	}
	if creds.ServerID != "srv-1" || creds.AgentToken != "agent-token-1" {
		t.Fatalf("credentials = %+v", creds)
	}
}

func TestEnrollSurfacesCenterError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"code":"ENROLL_TOKEN_INVALID","message":"invalid token"}}`)
	}))
	defer srv.Close()

	err := Enroll(context.Background(), EnrollOptions{
		CenterURL: srv.URL,
		Token:     "bad-token",
		TokenFile: filepath.Join(t.TempDir(), "agent-credentials.json"),
		Hostname:  "web-01",
	})
	if err == nil {
		t.Fatal("Enroll succeeded on 401 response")
	}
	want := "center returned 401 ENROLL_TOKEN_INVALID: invalid token"
	if err.Error() != want {
		t.Fatalf("Enroll err = %q, want %q", err.Error(), want)
	}
}

func TestEnrollValidatesRequiredOptions(t *testing.T) {
	cases := []EnrollOptions{
		{Token: "t", TokenFile: "f"},
		{CenterURL: "http://example.com", TokenFile: "f"},
		{CenterURL: "http://example.com", Token: "t"},
	}
	for i, opts := range cases {
		if err := Enroll(context.Background(), opts); err == nil {
			t.Fatalf("case %d: Enroll(%+v) succeeded, want validation error", i, opts)
		}
	}
}
