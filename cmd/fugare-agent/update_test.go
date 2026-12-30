package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

func writeAgentConfigForUpdate(t *testing.T, dir, centerURL string) string {
	t.Helper()
	path := filepath.Join(dir, "agent.json")
	content := fmt.Sprintf(`{
  "center_url": %q,
  "token_file": %q,
  "db_path": %q
}`, centerURL, filepath.Join(dir, "agent-credentials.json"), filepath.Join(dir, "agent.db"))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func newAgentAssetServer(t *testing.T, payload []byte, advertisedSum string) *httptest.Server {
	t.Helper()
	arch := goruntime.GOARCH
	asset := "/download/fugare-agent-linux-" + arch
	if advertisedSum == "" {
		sum := sha256.Sum256(payload)
		advertisedSum = hex.EncodeToString(sum[:])
	}
	mux := http.NewServeMux()
	mux.HandleFunc(asset+".sha256", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, advertisedSum)
	})
	mux.HandleFunc(asset, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestRunAgentUpdateReplacesBinaryAndRestarts(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("new-agent-binary-v2")
	srv := newAgentAssetServer(t, payload, "")
	configPath := writeAgentConfigForUpdate(t, dir, srv.URL)
	binaryPath := filepath.Join(dir, "fugare-agent")
	if err := os.WriteFile(binaryPath, []byte("old-agent-binary-v1"), 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	restarts := 0
	var out bytes.Buffer
	err := runAgentUpdate(context.Background(), agentUpdateOptions{
		ConfigPath: configPath,
		BinaryPath: binaryPath,
		Restart:    true,
		RestartFn: func() error {
			restarts++
			return nil
		},
	}, &out)
	if err != nil {
		t.Fatalf("runAgentUpdate: %v (output: %s)", err, out.String())
	}
	got, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("read updated binary: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("binary = %q, want %q", got, payload)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatalf("stat binary: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("binary mode = %o, want 755", info.Mode().Perm())
	}
	if restarts != 1 {
		t.Fatalf("restart calls = %d, want 1", restarts)
	}
	if !strings.Contains(out.String(), "fugare-agent updated") {
		t.Fatalf("output = %q, want update message", out.String())
	}
	// No temporary files must remain beside the binary.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".fugare-agent-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}

	// Second run sees identical hashes and must not restart.
	out.Reset()
	restarts = 0
	if err := runAgentUpdate(context.Background(), agentUpdateOptions{
		ConfigPath: configPath,
		BinaryPath: binaryPath,
		Restart:    true,
		RestartFn: func() error {
			restarts++
			return nil
		},
	}, &out); err != nil {
		t.Fatalf("second runAgentUpdate: %v", err)
	}
	if restarts != 0 {
		t.Fatalf("restart calls on up-to-date run = %d, want 0", restarts)
	}
	if !strings.Contains(out.String(), "up to date") {
		t.Fatalf("output = %q, want up-to-date message", out.String())
	}
}

func TestRunAgentUpdateCheckDoesNotModifyBinary(t *testing.T) {
	dir := t.TempDir()
	srv := newAgentAssetServer(t, []byte("new-agent-binary"), "")
	configPath := writeAgentConfigForUpdate(t, dir, srv.URL)
	binaryPath := filepath.Join(dir, "fugare-agent")
	old := []byte("old-agent-binary")
	if err := os.WriteFile(binaryPath, old, 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	var out bytes.Buffer
	restarts := 0
	if err := runAgentUpdate(context.Background(), agentUpdateOptions{
		ConfigPath: configPath,
		BinaryPath: binaryPath,
		Check:      true,
		Restart:    true,
		RestartFn: func() error {
			restarts++
			return nil
		},
	}, &out); err != nil {
		t.Fatalf("runAgentUpdate check: %v", err)
	}
	if !strings.Contains(out.String(), "update available") {
		t.Fatalf("output = %q, want update available", out.String())
	}
	got, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("check modified binary: %q", got)
	}
	if restarts != 0 {
		t.Fatalf("restart calls = %d, want 0", restarts)
	}
}

func TestRunAgentUpdateChecksumMismatchKeepsOldBinary(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("new-agent-binary")
	srv := newAgentAssetServer(t, payload, strings.Repeat("ab", 32))
	configPath := writeAgentConfigForUpdate(t, dir, srv.URL)
	binaryPath := filepath.Join(dir, "fugare-agent")
	old := []byte("old-agent-binary")
	if err := os.WriteFile(binaryPath, old, 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	var out bytes.Buffer
	restarts := 0
	err := runAgentUpdate(context.Background(), agentUpdateOptions{
		ConfigPath: configPath,
		BinaryPath: binaryPath,
		Restart:    true,
		RestartFn: func() error {
			restarts++
			return nil
		},
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("runAgentUpdate err = %v, want checksum mismatch", err)
	}
	got, readErr := os.ReadFile(binaryPath)
	if readErr != nil {
		t.Fatalf("read binary: %v", readErr)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("binary changed after checksum mismatch: %q", got)
	}
	if restarts != 0 {
		t.Fatalf("restart calls = %d, want 0", restarts)
	}
}

func TestRunAgentUpdateRejectsInvalidChecksumResponse(t *testing.T) {
	dir := t.TempDir()
	srv := newAgentAssetServer(t, []byte("new-agent-binary"), "not-a-sha256")
	configPath := writeAgentConfigForUpdate(t, dir, srv.URL)
	binaryPath := filepath.Join(dir, "fugare-agent")
	if err := os.WriteFile(binaryPath, []byte("old"), 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}
	err := runAgentUpdate(context.Background(), agentUpdateOptions{
		ConfigPath: configPath,
		BinaryPath: binaryPath,
	}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "invalid sha256") {
		t.Fatalf("runAgentUpdate err = %v, want invalid sha256", err)
	}
}
