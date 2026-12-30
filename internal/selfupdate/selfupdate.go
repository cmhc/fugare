// Package selfupdate downloads, verifies and installs new fugare-agent binaries
// published by the local fugare-center.
package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/update"
)

const (
	// DefaultTimeout bounds a single HTTP request during self-update.
	DefaultTimeout = 60 * time.Second
	// MaxBinaryBytes bounds the downloaded agent binary size.
	MaxBinaryBytes = 256 << 20
	// ServiceName is the systemd unit restarted after an update.
	ServiceName = "fugare-agent.service"
)

// Options configures one self-update check or apply operation.
type Options struct {
	// CenterURL is the base URL serving /download/fugare-agent-linux-<arch>.
	CenterURL  string
	Arch       string
	BinaryPath string
	HTTPClient *http.Client
	// CheckOnly compares hashes without downloading or replacing the binary.
	CheckOnly bool
	// Restart restarts fugare-agent.service after a successful replacement.
	Restart   bool
	RestartFn func() error
	// maxBinaryBytes overrides MaxBinaryBytes in tests; zero uses the default.
	maxBinaryBytes int64
}

// Result describes the outcome of a self-update operation.
type Result struct {
	Updated      bool
	UpToDate     bool
	LocalSHA256  string
	RemoteSHA256 string
}

// Run compares the local binary with the SHA-256 published by the center,
// downloads and verifies a new binary when it differs, atomically replaces the
// executable, and optionally restarts the systemd service.
func Run(ctx context.Context, opts Options) (Result, error) {
	centerURL := strings.TrimRight(strings.TrimSpace(opts.CenterURL), "/")
	if centerURL == "" {
		return Result{}, errors.New("config center_url is required")
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != "amd64" && arch != "arm64" {
		return Result{}, fmt.Errorf("unsupported architecture %q (supported: amd64, arm64)", arch)
	}
	binaryPath := opts.BinaryPath
	if binaryPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return Result{}, fmt.Errorf("locate executable: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		binaryPath = exe
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: DefaultTimeout}
	}

	asset := "/download/fugare-agent-linux-" + arch
	remoteSum, err := update.FetchSHA256(ctx, client, centerURL+asset+".sha256")
	if err != nil {
		return Result{}, fmt.Errorf("check update: %w", err)
	}
	localSum, err := update.FileSHA256(binaryPath)
	if err != nil {
		return Result{}, fmt.Errorf("hash local binary: %w", err)
	}
	res := Result{LocalSHA256: localSum, RemoteSHA256: remoteSum}
	if localSum == remoteSum {
		res.UpToDate = true
		return res, nil
	}
	if opts.CheckOnly {
		return res, nil
	}
	maxBytes := opts.maxBinaryBytes
	if maxBytes <= 0 {
		maxBytes = MaxBinaryBytes
	}
	tmpPath, gotSum, err := downloadBinary(ctx, client, centerURL+asset, binaryPath, maxBytes)
	if err != nil {
		return res, fmt.Errorf("download update: %w", err)
	}
	if gotSum != remoteSum {
		_ = os.Remove(tmpPath)
		return res, fmt.Errorf("checksum mismatch for %s: expected %s, got %s", asset, remoteSum, gotSum)
	}
	if err := os.Rename(tmpPath, binaryPath); err != nil {
		_ = os.Remove(tmpPath)
		return res, fmt.Errorf("install update: %w", err)
	}
	res.Updated = true
	if opts.Restart {
		restart := opts.RestartFn
		if restart == nil {
			restart = RestartService
		}
		if err := restart(); err != nil {
			return res, fmt.Errorf("restart %s: %w", ServiceName, err)
		}
	}
	return res, nil
}

// downloadBinary streams the binary into an exclusively created temporary file
// beside binaryPath, hashing as it writes, and returns the temporary path and
// its SHA-256. The caller removes or renames the temporary file.
func downloadBinary(ctx context.Context, client *http.Client, rawURL, binaryPath string, maxBytes int64) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GET %s: HTTP %d", rawURL, resp.StatusCode)
	}
	tmpPath, sum, err := update.StreamToTempFile(resp.Body, filepath.Dir(binaryPath), ".fugare-agent-", maxBytes, 0o755)
	if err != nil {
		switch {
		case errors.Is(err, update.ErrEmptyBinary):
			return "", "", errors.New("downloaded agent binary is empty")
		case errors.Is(err, update.ErrFileTooLarge):
			return "", "", fmt.Errorf("downloaded agent binary exceeds %d bytes", maxBytes)
		default:
			return "", "", fmt.Errorf("read binary: %w", err)
		}
	}
	return tmpPath, sum, nil
}

func RestartService() error {
	return update.RunSystemctl(context.Background(), "systemctl", "try-restart", ServiceName)
}
