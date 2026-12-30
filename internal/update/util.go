// This file holds the binary download, checksum, atomic replacement, and
// systemctl helpers shared by the center/ctl updater and the agent
// self-updater.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// FileSHA256 returns the lowercase hex SHA-256 of the file at path.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FetchSHA256 downloads and validates a 64-hex SHA-256 response body.
func FetchSHA256(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: HTTP %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return "", fmt.Errorf("read checksum: %w", err)
	}
	sum := strings.ToLower(strings.TrimSpace(string(body)))
	if len(sum) != sha256.Size*2 {
		return "", fmt.Errorf("invalid sha256 response from %s", rawURL)
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return "", fmt.Errorf("invalid sha256 response from %s: %w", rawURL, err)
	}
	return sum, nil
}

// DownloadVerifiedFile streams rawURL to dest (created exclusively with mode
// 0755), enforces maxBytes, verifies the streamed SHA-256 against expectedSum,
// and removes the partial file on any failure.
func DownloadVerifiedFile(ctx context.Context, client *http.Client, rawURL, dest, expectedSum string, maxBytes int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %d", rawURL, resp.StatusCode)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("create %s: %w", dest, err)
	}
	got, copyErr := streamAndHash(f, resp.Body, maxBytes)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(dest)
		switch {
		case errors.Is(copyErr, ErrEmptyBinary):
			return fmt.Errorf("download %s: empty body", rawURL)
		case errors.Is(copyErr, ErrFileTooLarge):
			return fmt.Errorf("download %s: file exceeds %d bytes", rawURL, maxBytes)
		default:
			return fmt.Errorf("download %s: %w", rawURL, copyErr)
		}
	}
	if syncErr != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("sync %s: %w", dest, syncErr)
	}
	if closeErr != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("close %s: %w", dest, closeErr)
	}
	if got != expectedSum {
		_ = os.Remove(dest)
		return fmt.Errorf("checksum mismatch for %s: expected %s, got %s", rawURL, expectedSum, got)
	}
	if err := os.Chmod(dest, 0o755); err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("chmod %s: %w", dest, err)
	}
	return nil
}

// StreamToTempFile copies r into an exclusively created temporary file in dir
// with the given prefix, hashing bytes with SHA-256 as they are written and
// enforcing maxBytes. It returns the temporary file path and lowercase hex
// digest. On any failure the temporary file is removed. An empty stream returns
// ErrEmptyBinary; a stream longer than maxBytes returns ErrFileTooLarge. The
// caller owns the returned file and must remove or rename it.
func StreamToTempFile(r io.Reader, dir, prefix string, maxBytes int64, mode os.FileMode) (string, string, error) {
	f, err := os.CreateTemp(dir, prefix)
	if err != nil {
		return "", "", fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	path := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}
	sum, copyErr := streamAndHash(f, r, maxBytes)
	if copyErr != nil {
		cleanup()
		return "", "", copyErr
	}
	if err := f.Chmod(mode); err != nil {
		cleanup()
		return "", "", fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", "", fmt.Errorf("close %s: %w", path, err)
	}
	return path, sum, nil
}

// streamAndHash copies at most maxBytes+1 bytes from r into w while computing
// their SHA-256 digest. It returns the lowercase hex digest, ErrEmptyBinary when
// r yields no bytes, ErrFileTooLarge when r yields more than maxBytes, or the
// underlying read/write error.
func streamAndHash(w io.Writer, r io.Reader, maxBytes int64) (string, error) {
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(r, maxBytes+1))
	if err != nil {
		return "", err
	}
	if written == 0 {
		return "", ErrEmptyBinary
	}
	if written > maxBytes {
		return "", ErrFileTooLarge
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ReplaceFileAtomic writes data to a temporary file in the same directory and
// renames it over path, so readers either see the old or the new executable.
func ReplaceFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fugare-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// RunSystemctl runs systemctl with the given arguments and includes its
// combined output in the returned error.
func RunSystemctl(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// ErrEmptyBinary is returned when a downloaded binary body is empty.
var ErrEmptyBinary = errors.New("downloaded binary is empty")

// ErrFileTooLarge is returned when a streamed body exceeds the configured limit.
var ErrFileTooLarge = errors.New("streamed body exceeds size limit")
