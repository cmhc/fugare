// Package update implements release checks and binary updates for fugare-center
// and fugarectl. It is shared by the fugarectl CLI and the center HTTP API.
//
// A release directory (see Makefile "release") is laid out as:
//
//	<download-base>/<channel>/SHA256SUMS
//	<download-base>/<channel>/VERSION
//	<download-base>/<channel>/fugare-center-linux-<arch>
//	<download-base>/<channel>/fugarectl-linux-<arch>
//
// Updates compare SHA-256 hashes instead of parsing versions. Downloads are
// staged on the same filesystem as the installed binaries, verified, and
// atomically renamed after the center service is stopped. Any failure after
// replacement rolls back to the previous binaries.
package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/version"
)

const (
	DefaultConfigPath       = "/etc/fugare/update.json"
	DefaultCenterBinaryPath = "/usr/local/bin/fugare-center"
	DefaultCTLBinaryPath    = "/usr/local/bin/fugarectl"
	DefaultHealthURL        = "http://127.0.0.1:8080/api/health"
	CenterServiceName       = "fugare-center.service"
	UpdateServiceName       = "fugare-update.service"

	// DefaultHTTPTimeout bounds metadata requests and response headers. It must
	// not bound the whole binary download: slow links can take several minutes
	// for a 36 MiB center binary.
	DefaultHTTPTimeout     = 30 * time.Second
	DefaultDownloadTimeout = 30 * time.Minute
	DefaultHealthTimeout   = 30 * time.Second
	DefaultHealthInterval  = time.Second

	maxSumBytes   = 1 << 20
	maxAssetBytes = 256 << 20
)

// Config is written by deploy/install-center.sh. It tells the updater where
// releases are published and how to probe the center after a restart.
type Config struct {
	DownloadBase string `json:"download_base"`
	Channel      string `json:"channel"`
	HealthURL    string `json:"health_url"`
}

// LoadConfig reads a JSON update config. A missing file returns an empty
// config and a nil error, so hosts without auto-update configuration remain
// usable.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, errors.New("update config path is required")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read update config %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode update config %q: %w", path, err)
	}
	cfg.DownloadBase = strings.TrimSpace(cfg.DownloadBase)
	cfg.Channel = strings.TrimSpace(cfg.Channel)
	cfg.HealthURL = strings.TrimSpace(cfg.HealthURL)
	return cfg, nil
}

// Options controls a release check or update.
type Options struct {
	DownloadBase   string
	Channel        string
	HealthURL      string
	CenterPath     string
	CTLPath        string
	Arch           string
	HTTPClient     *http.Client
	RunCommand     func(ctx context.Context, name string, args ...string) error
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	// DownloadTimeout bounds downloading the update binaries. Defaults to
	// DefaultDownloadTimeout.
	DownloadTimeout time.Duration
}

type resolvedOptions struct {
	downloadBase    string
	channel         string
	healthURL       string
	centerPath      string
	ctlPath         string
	arch            string
	client          *http.Client
	runCommand      func(ctx context.Context, name string, args ...string) error
	healthTimeout   time.Duration
	healthInterval  time.Duration
	downloadTimeout time.Duration
}

func (o Options) resolve() (resolvedOptions, error) {
	base := strings.TrimRight(strings.TrimSpace(o.DownloadBase), "/")
	if base == "" {
		return resolvedOptions{}, errors.New("download_base is not configured (pass --download-base or set download_base in " + DefaultConfigPath + ")")
	}
	parsed, err := url.Parse(base)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return resolvedOptions{}, fmt.Errorf("download_base must be an http:// or https:// URL (got %q)", base)
	}
	channel := strings.TrimSpace(o.Channel)
	if channel == "" {
		channel = "latest"
	}
	if !validChannel(channel) {
		return resolvedOptions{}, fmt.Errorf("invalid channel %q (allowed: letters, digits, . _ -)", channel)
	}
	arch := strings.TrimSpace(o.Arch)
	if arch == "" {
		arch = goruntime.GOARCH
	}
	if arch != "amd64" && arch != "arm64" {
		return resolvedOptions{}, fmt.Errorf("unsupported architecture %q (supported: amd64, arm64)", arch)
	}
	centerPath := o.CenterPath
	if centerPath == "" {
		centerPath = DefaultCenterBinaryPath
	}
	ctlPath := o.CTLPath
	if ctlPath == "" {
		ctlPath = DefaultCTLBinaryPath
	}
	healthURL := strings.TrimSpace(o.HealthURL)
	if healthURL == "" {
		healthURL = DefaultHealthURL
	}
	if _, err := url.ParseRequestURI(healthURL); err != nil {
		return resolvedOptions{}, fmt.Errorf("invalid health_url %q: %w", healthURL, err)
	}
	client := o.HTTPClient
	if client == nil {
		client = newDefaultHTTPClient()
	}
	runCommand := o.RunCommand
	if runCommand == nil {
		runCommand = RunSystemctl
	}
	healthTimeout := o.HealthTimeout
	if healthTimeout <= 0 {
		healthTimeout = DefaultHealthTimeout
	}
	healthInterval := o.HealthInterval
	if healthInterval <= 0 {
		healthInterval = DefaultHealthInterval
	}
	downloadTimeout := o.DownloadTimeout
	if downloadTimeout <= 0 {
		downloadTimeout = DefaultDownloadTimeout
	}
	return resolvedOptions{
		downloadBase:    base,
		channel:         channel,
		healthURL:       healthURL,
		centerPath:      centerPath,
		ctlPath:         ctlPath,
		arch:            arch,
		client:          client,
		runCommand:      runCommand,
		healthTimeout:   healthTimeout,
		healthInterval:  healthInterval,
		downloadTimeout: downloadTimeout,
	}, nil
}

// newDefaultHTTPClient returns a client with short connect/header timeouts but
// no overall request timeout, so streaming a large release binary over a slow
// link is bounded by the caller context/download timeout instead of 30s.
func newDefaultHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		ResponseHeaderTimeout: DefaultHTTPTimeout,
	}}
}

// CheckResult describes the comparison between installed binaries and the
// release published under <download-base>/<channel>/.
type CheckResult struct {
	CurrentVersion        string `json:"current_version"`
	LatestVersion         string `json:"latest_version,omitempty"`
	Channel               string `json:"channel"`
	DownloadBase          string `json:"download_base"`
	UpdateAvailable       bool   `json:"update_available"`
	CenterUpdateAvailable bool   `json:"center_update_available"`
	CTLUpdateAvailable    bool   `json:"ctl_update_available"`
	CurrentCenterSHA256   string `json:"current_center_sha256,omitempty"`
	LatestCenterSHA256    string `json:"latest_center_sha256,omitempty"`
	CurrentCTLSHA256      string `json:"current_ctl_sha256,omitempty"`
	LatestCTLSHA256       string `json:"latest_ctl_sha256,omitempty"`
	CheckedAt             int64  `json:"checked_at"`
}

type plan struct {
	opts         resolvedOptions
	releaseBase  string
	centerAsset  string
	ctlAsset     string
	wantCenter   string
	wantCTL      string
	localCenter  string
	localCTL     string
	latestVer    string
	updateNeeded bool
}

func prepare(ctx context.Context, opts Options) (plan, error) {
	res, err := opts.resolve()
	if err != nil {
		return plan{}, err
	}
	releaseBase := res.downloadBase + "/" + res.channel
	sums, err := fetchReleaseSums(ctx, res.client, releaseBase+"/SHA256SUMS")
	if err != nil {
		return plan{}, err
	}
	centerAsset := "fugare-center-linux-" + res.arch
	ctlAsset := "fugarectl-linux-" + res.arch
	wantCenter, ok := sums[centerAsset]
	if !ok {
		return plan{}, fmt.Errorf("SHA256SUMS does not contain %s", centerAsset)
	}
	wantCTL, ok := sums[ctlAsset]
	if !ok {
		return plan{}, fmt.Errorf("SHA256SUMS does not contain %s", ctlAsset)
	}
	localCenter, err := FileSHA256(res.centerPath)
	if err != nil {
		return plan{}, fmt.Errorf("hash %s: %w", res.centerPath, err)
	}
	localCTL, err := FileSHA256(res.ctlPath)
	if err != nil {
		return plan{}, fmt.Errorf("hash %s: %w", res.ctlPath, err)
	}
	latestVer := fetchOptionalVersion(ctx, res.client, releaseBase+"/VERSION")
	return plan{
		opts:         res,
		releaseBase:  releaseBase,
		centerAsset:  centerAsset,
		ctlAsset:     ctlAsset,
		wantCenter:   wantCenter,
		wantCTL:      wantCTL,
		localCenter:  localCenter,
		localCTL:     localCTL,
		latestVer:    latestVer,
		updateNeeded: localCenter != wantCenter || localCTL != wantCTL,
	}, nil
}

func (p plan) result() CheckResult {
	return CheckResult{
		CurrentVersion:        version.String(),
		LatestVersion:         p.latestVer,
		Channel:               p.opts.channel,
		DownloadBase:          p.opts.downloadBase,
		UpdateAvailable:       p.updateNeeded,
		CenterUpdateAvailable: p.localCenter != p.wantCenter,
		CTLUpdateAvailable:    p.localCTL != p.wantCTL,
		CurrentCenterSHA256:   p.localCenter,
		LatestCenterSHA256:    p.wantCenter,
		CurrentCTLSHA256:      p.localCTL,
		LatestCTLSHA256:       p.wantCTL,
		CheckedAt:             time.Now().UnixMilli(),
	}
}

// Check fetches release metadata and compares hashes without modifying any
// files.
func Check(ctx context.Context, opts Options) (CheckResult, error) {
	p, err := prepare(ctx, opts)
	if err != nil {
		return CheckResult{}, err
	}
	return p.result(), nil
}

// Apply downloads, verifies, and installs the published release when it
// differs from the installed binaries. It stops fugare-center.service while
// replacing binaries, starts it again, and rolls back when the health check
// fails.
func Apply(ctx context.Context, opts Options, out io.Writer) error {
	if out == nil {
		out = io.Discard
	}
	p, err := prepare(ctx, opts)
	if err != nil {
		return err
	}
	res := p.result()
	if !p.updateNeeded {
		if p.latestVer != "" {
			fmt.Fprintf(out, "fugare-center 已是最新版本（%s）\n", p.latestVer)
		} else {
			fmt.Fprintln(out, "fugare-center 已是最新版本")
		}
		return nil
	}

	resolved := p.opts
	// Stage downloads on the same filesystem as the installed binaries so the
	// final rename is atomic.
	stageDir, err := os.MkdirTemp(filepath.Dir(resolved.centerPath), ".fugare-update-*")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	centerNew := filepath.Join(stageDir, p.centerAsset)
	ctlNew := filepath.Join(stageDir, p.ctlAsset)
	downloadCtx, cancelDownload := context.WithTimeout(ctx, resolved.downloadTimeout)
	defer cancelDownload()
	fmt.Fprintf(out, "下载 %s...\n", p.centerAsset)
	if err := downloadVerifiedFile(downloadCtx, resolved.client, p.releaseBase+"/"+p.centerAsset, centerNew, p.wantCenter); err != nil {
		return err
	}
	fmt.Fprintf(out, "下载 %s...\n", p.ctlAsset)
	if err := downloadVerifiedFile(downloadCtx, resolved.client, p.releaseBase+"/"+p.ctlAsset, ctlNew, p.wantCTL); err != nil {
		return err
	}
	backupCenter := filepath.Join(stageDir, "previous-fugare-center")
	backupCTL := filepath.Join(stageDir, "previous-fugarectl")
	if err := copyFileMode(resolved.centerPath, backupCenter, 0o755); err != nil {
		return fmt.Errorf("backup %s: %w", resolved.centerPath, err)
	}
	if err := copyFileMode(resolved.ctlPath, backupCTL, 0o755); err != nil {
		return fmt.Errorf("backup %s: %w", resolved.ctlPath, err)
	}

	if err := resolved.runCommand(ctx, "systemctl", "stop", CenterServiceName); err != nil {
		return fmt.Errorf("stop %s: %w", CenterServiceName, err)
	}
	rollback := func(cause error) error {
		restoreCenterErr := os.Rename(backupCenter, resolved.centerPath)
		restoreCTLErr := os.Rename(backupCTL, resolved.ctlPath)
		_ = os.Chmod(resolved.centerPath, 0o755)
		_ = os.Chmod(resolved.ctlPath, 0o755)
		if restoreCenterErr != nil || restoreCTLErr != nil {
			return fmt.Errorf("%v; rollback failed (center: %v, fugarectl: %v); restore binaries manually from %s", cause, restoreCenterErr, restoreCTLErr, stageDir)
		}
		if restartErr := resolved.runCommand(ctx, "systemctl", "restart", CenterServiceName); restartErr != nil {
			return fmt.Errorf("%v; rollback restart of %s failed: %w", cause, CenterServiceName, restartErr)
		}
		return fmt.Errorf("%v; rolled back to previous binaries", cause)
	}

	if err := os.Rename(centerNew, resolved.centerPath); err != nil {
		return rollback(fmt.Errorf("install %s: %w", resolved.centerPath, err))
	}
	if err := os.Rename(ctlNew, resolved.ctlPath); err != nil {
		return rollback(fmt.Errorf("install %s: %w", resolved.ctlPath, err))
	}
	if err := resolved.runCommand(ctx, "systemctl", "start", CenterServiceName); err != nil {
		return rollback(fmt.Errorf("start %s: %w", CenterServiceName, err))
	}
	if err := waitForCenterHealth(ctx, resolved.client, resolved.healthURL, resolved.healthTimeout, resolved.healthInterval); err != nil {
		return rollback(err)
	}
	if p.latestVer != "" {
		fmt.Fprintf(out, "fugare-center 已更新到 %s（%s -> %s）\n", p.latestVer, ShortHash(res.CurrentCenterSHA256), ShortHash(res.LatestCenterSHA256))
	} else {
		fmt.Fprintf(out, "fugare-center 已更新（%s -> %s）\n", ShortHash(res.CurrentCenterSHA256), ShortHash(res.LatestCenterSHA256))
	}
	return nil
}

func validChannel(channel string) bool {
	if channel == "" {
		return false
	}
	for _, r := range channel {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// ShortHash returns the first 12 characters of a hex checksum for display.
func ShortHash(sum string) string {
	if len(sum) <= 12 {
		return sum
	}
	return sum[:12]
}

func fetchReleaseSums(ctx context.Context, client *http.Client, rawURL string) (map[string]string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, DefaultHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch SHA256SUMS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch SHA256SUMS: HTTP %d from %s", resp.StatusCode, rawURL)
	}
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, maxSumBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), maxSumBytes)
	sums := make(map[string]string)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		if len(sum) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid SHA256SUMS line for %s", name)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("invalid SHA256SUMS hash for %s: %w", name, err)
		}
		sums[name] = sum
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read SHA256SUMS: %w", err)
	}
	if len(sums) == 0 {
		return nil, fmt.Errorf("SHA256SUMS from %s is empty", rawURL)
	}
	return sums, nil
}

func fetchOptionalVersion(ctx context.Context, client *http.Client, rawURL string) string {
	reqCtx, cancel := context.WithTimeout(ctx, DefaultHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func downloadVerifiedFile(ctx context.Context, client *http.Client, rawURL, dest, expectedSum string) error {
	return DownloadVerifiedFile(ctx, client, rawURL, dest, expectedSum, maxAssetBytes)
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Chmod(dst, mode)
}

func waitForCenterHealth(ctx context.Context, client *http.Client, healthURL string, timeout, interval time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, nil)
		if err == nil {
			resp, reqErr := client.Do(req)
			if reqErr == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				cancel()
				if resp.StatusCode == http.StatusOK && strings.Contains(string(body), `"status"`) {
					return nil
				}
			} else {
				cancel()
			}
		} else {
			cancel()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("center did not become healthy at %s within %s", healthURL, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}
