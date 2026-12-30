package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestRunCheckOnlyAndUpdate(t *testing.T) {
	oldData := []byte("old-agent-binary")
	newData := []byte("new-agent-binary-v2")
	mux := http.NewServeMux()
	mux.HandleFunc("/download/fugare-agent-linux-amd64.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sha256Hex(newData) + "\n"))
	})
	mux.HandleFunc("/download/fugare-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newData)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	binaryPath := filepath.Join(t.TempDir(), "fugare-agent")
	if err := os.WriteFile(binaryPath, oldData, 0o755); err != nil {
		t.Fatal(err)
	}

	// CheckOnly reports an available difference without replacing the binary.
	res, err := Run(context.Background(), Options{
		CenterURL:  srv.URL,
		Arch:       "amd64",
		BinaryPath: binaryPath,
		HTTPClient: srv.Client(),
		CheckOnly:  true,
	})
	if err != nil {
		t.Fatalf("Run check-only: %v", err)
	}
	if res.Updated || res.UpToDate || res.LocalSHA256 != sha256Hex(oldData) || res.RemoteSHA256 != sha256Hex(newData) {
		t.Fatalf("check-only result = %+v", res)
	}
	if got, _ := os.ReadFile(binaryPath); string(got) != string(oldData) {
		t.Fatal("check-only modified binary")
	}
	assertNoTempFiles(t, filepath.Dir(binaryPath), binaryPath)

	// A real run downloads, verifies, and atomically replaces the binary.
	res, err = Run(context.Background(), Options{
		CenterURL:  srv.URL,
		Arch:       "amd64",
		BinaryPath: binaryPath,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run update: %v", err)
	}
	if !res.Updated || res.UpToDate {
		t.Fatalf("update result = %+v", res)
	}
	if got, _ := os.ReadFile(binaryPath); string(got) != string(newData) {
		t.Fatalf("binary content = %q, want new data", got)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatalf("stat binary: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("binary mode = %o, want 755", info.Mode().Perm())
	}
	assertNoTempFiles(t, filepath.Dir(binaryPath), binaryPath)

	// Running again is a no-op and reports UpToDate.
	res, err = Run(context.Background(), Options{
		CenterURL:  srv.URL,
		Arch:       "amd64",
		BinaryPath: binaryPath,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run up-to-date: %v", err)
	}
	if !res.UpToDate || res.Updated {
		t.Fatalf("up-to-date result = %+v", res)
	}
}

// TestRunStreamsDownloadToTempFile verifies the binary is written to disk
// incrementally while the response is still in flight instead of being
// buffered in memory until the request completes.
func TestRunStreamsDownloadToTempFile(t *testing.T) {
	oldData := []byte("old-agent-binary")
	newData := []byte("partial-tail")
	release := make(chan struct{})
	partialSent := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/download/fugare-agent-linux-amd64.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sha256Hex(newData) + "\n"))
	})
	mux.HandleFunc("/download/fugare-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("partial-"))
		w.(http.Flusher).Flush()
		close(partialSent)
		<-release
		_, _ = w.Write([]byte("tail"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	binaryPath := filepath.Join(dir, "fugare-agent")
	if err := os.WriteFile(binaryPath, oldData, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, Options{
			CenterURL:  srv.URL,
			Arch:       "amd64",
			BinaryPath: binaryPath,
			HTTPClient: srv.Client(),
		})
		done <- err
	}()

	select {
	case <-partialSent:
	case <-time.After(2 * time.Second):
		t.Fatal("download request did not start")
	}

	// While the response is incomplete, the temporary file must already exist
	// in the target directory and contain the bytes received so far.
	deadline := time.Now().Add(time.Second)
	sawTemp := false
	for time.Now().Before(deadline) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() == "fugare-agent" {
				continue
			}
			if data, err := os.ReadFile(filepath.Join(dir, entry.Name())); err == nil && string(data) == "partial-" {
				sawTemp = true
			}
		}
		if sawTemp {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	if !sawTemp {
		t.Fatal("binary was not streamed to a temporary file in the target directory")
	}
	if err := <-done; err != nil {
		t.Fatalf("Run update: %v", err)
	}
	assertNoTempFiles(t, dir, binaryPath)
	if got, err := os.ReadFile(binaryPath); err != nil || string(got) != string(newData) {
		t.Fatalf("binary content = %q, %v; want new data", got, err)
	}
}

func assertNoTempFiles(t *testing.T, dir, binaryPath string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if filepath.Join(dir, entry.Name()) == binaryPath {
			continue
		}
		t.Fatalf("unexpected leftover file in target directory: %s", entry.Name())
	}
}

func writeOldBinary(t *testing.T, dir string) string {
	t.Helper()
	binaryPath := filepath.Join(dir, "fugare-agent")
	if err := os.WriteFile(binaryPath, []byte("old-agent-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return binaryPath
}

func assertBinaryUnchanged(t *testing.T, binaryPath, want string) {
	t.Helper()
	got, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	if string(got) != want {
		t.Fatalf("binary content = %q, want %q", got, want)
	}
	assertNoTempFiles(t, filepath.Dir(binaryPath), binaryPath)
}

func TestRunChecksumMismatchKeepsOldBinary(t *testing.T) {
	payload := []byte("new-agent-binary")
	mux := http.NewServeMux()
	mux.HandleFunc("/download/fugare-agent-linux-amd64.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("0", 64) + "\n"))
	})
	mux.HandleFunc("/download/fugare-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	binaryPath := writeOldBinary(t, dir)
	_, err := Run(context.Background(), Options{
		CenterURL:  srv.URL,
		Arch:       "amd64",
		BinaryPath: binaryPath,
		HTTPClient: srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Run err = %v, want checksum mismatch", err)
	}
	assertBinaryUnchanged(t, binaryPath, "old-agent-binary")
}

func TestRunOversizedBinaryKeepsOldBinary(t *testing.T) {
	payload := []byte("0123456789")
	mux := http.NewServeMux()
	mux.HandleFunc("/download/fugare-agent-linux-amd64.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sha256Hex(payload) + "\n"))
	})
	mux.HandleFunc("/download/fugare-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	binaryPath := writeOldBinary(t, dir)
	_, err := Run(context.Background(), Options{
		CenterURL:      srv.URL,
		Arch:           "amd64",
		BinaryPath:     binaryPath,
		HTTPClient:     srv.Client(),
		maxBinaryBytes: 8,
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds 8 bytes") {
		t.Fatalf("Run err = %v, want size limit error", err)
	}
	assertBinaryUnchanged(t, binaryPath, "old-agent-binary")
}

func TestRunEmptyBinaryKeepsOldBinary(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/download/fugare-agent-linux-amd64.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sha256Hex(nil) + "\n"))
	})
	mux.HandleFunc("/download/fugare-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	binaryPath := writeOldBinary(t, dir)
	_, err := Run(context.Background(), Options{
		CenterURL:  srv.URL,
		Arch:       "amd64",
		BinaryPath: binaryPath,
		HTTPClient: srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("Run err = %v, want empty binary error", err)
	}
	assertBinaryUnchanged(t, binaryPath, "old-agent-binary")
}

func TestRunCanceledDownloadKeepsOldBinary(t *testing.T) {
	newData := []byte("new-agent-binary")
	started := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/download/fugare-agent-linux-amd64.sha256", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sha256Hex(newData) + "\n"))
	})
	mux.HandleFunc("/download/fugare-agent-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("partial-"))
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	binaryPath := writeOldBinary(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := Run(ctx, Options{
			CenterURL:  srv.URL,
			Arch:       "amd64",
			BinaryPath: binaryPath,
			HTTPClient: srv.Client(),
		})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("download request did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run succeeded after cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
	assertBinaryUnchanged(t, binaryPath, "old-agent-binary")
}
