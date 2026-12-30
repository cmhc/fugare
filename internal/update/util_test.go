package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func TestFetchSHA256AndFileHelpers(t *testing.T) {
	payload := []byte("payload")
	mux := http.NewServeMux()
	mux.HandleFunc("/good", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(sum(payload) + "\n")) })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not-a-sha")) })
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(payload) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	got, err := FetchSHA256(context.Background(), srv.Client(), srv.URL+"/good")
	if err != nil || got != sum(payload) {
		t.Fatalf("FetchSHA256(good) = %q, %v; want %q", got, err, sum(payload))
	}
	if _, err := FetchSHA256(context.Background(), srv.Client(), srv.URL+"/bad"); err == nil {
		t.Fatal("FetchSHA256(bad) expected error")
	}
	dir := t.TempDir()
	dest := filepath.Join(dir, "binary")
	if err := DownloadVerifiedFile(context.Background(), srv.Client(), srv.URL+"/file", dest, sum(payload), 1024); err != nil {
		t.Fatalf("DownloadVerifiedFile: %v", err)
	}
	if got, err := FileSHA256(dest); err != nil || got != sum(payload) {
		t.Fatalf("FileSHA256 = %q, %v; want %q", got, err, sum(payload))
	}
	// Wrong checksum removes the partial file.
	badDest := filepath.Join(dir, "bad")
	if err := DownloadVerifiedFile(context.Background(), srv.Client(), srv.URL+"/file", badDest, strings.Repeat("0", 64), 1024); err == nil {
		t.Fatal("DownloadVerifiedFile mismatch expected error")
	}
	if _, err := os.Stat(badDest); !os.IsNotExist(err) {
		t.Fatalf("partial file was not removed: %v", err)
	}
	// Oversized download is rejected and removed.
	tooBig := filepath.Join(dir, "big")
	if err := DownloadVerifiedFile(context.Background(), srv.Client(), srv.URL+"/file", tooBig, sum(payload), 2); err == nil {
		t.Fatal("DownloadVerifiedFile oversized expected error")
	}
	if _, err := os.Stat(tooBig); !os.IsNotExist(err) {
		t.Fatalf("oversized file was not removed: %v", err)
	}
}

func TestStreamToTempFile(t *testing.T) {
	dir := t.TempDir()
	payload := []byte("streamed-payload")
	path, gotSum, err := StreamToTempFile(strings.NewReader(string(payload)), dir, ".fugare-agent-", 1024, 0o755)
	if err != nil {
		t.Fatalf("StreamToTempFile: %v", err)
	}
	if gotSum != sum(payload) {
		t.Fatalf("sum = %q, want %q", gotSum, sum(payload))
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(payload) {
		t.Fatalf("temp content = %q, %v; want %q", data, err, payload)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat temp: %v", err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("temp mode = %o, want 755", info.Mode().Perm())
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	// Empty input returns ErrEmptyBinary and leaves no file behind.
	if _, _, err := StreamToTempFile(strings.NewReader(""), dir, ".fugare-agent-", 1024, 0o755); !errors.Is(err, ErrEmptyBinary) {
		t.Fatalf("empty StreamToTempFile err = %v, want ErrEmptyBinary", err)
	}
	// Input over the limit returns ErrFileTooLarge and leaves no file behind.
	if _, _, err := StreamToTempFile(strings.NewReader("0123456789"), dir, ".fugare-agent-", 8, 0o755); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("oversized StreamToTempFile err = %v, want ErrFileTooLarge", err)
	}
	// Read errors propagate and leave no file behind.
	readErr := errors.New("boom")
	if _, _, err := StreamToTempFile(io.MultiReader(strings.NewReader("partial"), errReader{err: readErr}), dir, ".fugare-agent-", 1024, 0o755); !errors.Is(err, readErr) {
		t.Fatalf("failing StreamToTempFile err = %v, want %v", err, readErr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("leftover files after failed streams: %v", entries)
	}
}

type errReader struct {
	err error
}

func (r errReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestReplaceFileAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(path, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ReplaceFileAtomic(path, []byte("new"), 0o755); err != nil {
		t.Fatalf("ReplaceFileAtomic: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "new" {
		t.Fatalf("replaced content = %q, %v; want new", data, err)
	}
}
