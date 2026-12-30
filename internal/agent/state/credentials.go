package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Credential file errors.
var (
	// ErrInsecurePermissions is returned by ReadCredentials when the file is
	// accessible by group or others (mode is not 0600).
	ErrInsecurePermissions = errors.New("state: credentials file permissions must be 0600")
	// ErrInvalidCredentials is returned when credentials are missing required
	// fields or the file is malformed.
	ErrInvalidCredentials = errors.New("state: invalid credentials")
)

// Credentials are the per-agent enrollment result stored on disk. The file is
// always written atomically with mode 0600.
type Credentials struct {
	ServerID   string `json:"server_id"`
	AgentToken string `json:"agent_token"`
}

func (c Credentials) Validate() error {
	if strings.TrimSpace(c.ServerID) == "" {
		return fmt.Errorf("%w: server_id is required", ErrInvalidCredentials)
	}
	if strings.TrimSpace(c.AgentToken) == "" {
		return fmt.Errorf("%w: agent_token is required", ErrInvalidCredentials)
	}
	return nil
}

// WriteCredentials atomically writes creds to path with mode 0600. Missing
// parent directories are created with mode 0700. The data is written and
// synced to a temporary file in the same directory, chmodded to 0600, and
// renamed over path so readers never observe a partial or looser-permission
// file. Any existing file at path is replaced.
func WriteCredentials(path string, creds Credentials) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("state: credentials path is required")
	}
	if err := creds.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("state: marshal credentials: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("state: create credentials directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("state: create temporary credentials file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: chmod temporary credentials file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: write credentials: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: sync credentials: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: close credentials: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("state: replace credentials file: %w", err)
	}
	cleanup = false

	// Best-effort fsync of the parent directory so the rename is durable.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ReadCredentials reads and validates credentials from path. The file must be
// a regular file with mode 0600 (no group or other permission bits);
// otherwise ErrInsecurePermissions is returned.
func ReadCredentials(path string) (Credentials, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return Credentials{}, errors.New("state: credentials path is required")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Credentials{}, fmt.Errorf("state: stat credentials file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Credentials{}, fmt.Errorf("%w: credentials path is not a regular file", ErrInvalidCredentials)
	}
	if info.Mode().Perm() != 0o600 {
		return Credentials{}, fmt.Errorf("%w: got %04o", ErrInsecurePermissions, info.Mode().Perm())
	}
	f, err := os.Open(path)
	if err != nil {
		return Credentials{}, fmt.Errorf("state: open credentials file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return Credentials{}, fmt.Errorf("state: read credentials file: %w", err)
	}
	var creds Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return Credentials{}, fmt.Errorf("%w: decode credentials: %v", ErrInvalidCredentials, err)
	}
	if err := creds.Validate(); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}
