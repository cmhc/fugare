package update

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/fugare/fugare/internal/version"
)

const (
	// DefaultCacheTTL bounds how often the panel triggers an outbound release
	// check when it polls GET /api/update/status.
	DefaultCacheTTL = 5 * time.Minute
	// DefaultCheckTimeout bounds a single release check request.
	DefaultCheckTimeout = 20 * time.Second
	// DefaultTriggerPath is written by the unprivileged center process when an
	// administrator confirms an update. fugare-update.path watches it and
	// starts fugare-update.service in its own systemd unit, so the update can
	// stop and replace fugare-center without granting center direct systemctl
	// privileges.
	DefaultTriggerPath = "/var/lib/fugare/update-requested"

	// applyMarkerTTL bounds how long "applying" is reported when the process
	// does not restart (for example when the update service failed early).
	applyMarkerTTL = 5 * time.Minute
	// serviceProbeGrace avoids querying systemd before the started unit has
	// had a chance to enter its activating state.
	serviceProbeGrace = 5 * time.Second
)

var (
	// ErrNotConfigured is returned when no download_base is configured.
	ErrNotConfigured = errors.New("update source is not configured")
	// ErrNoUpdate is returned when StartApply is called but binaries already
	// match the published release.
	ErrNoUpdate = errors.New("no update is available")
	// ErrApplyInProgress is returned when another update was just started.
	ErrApplyInProgress = errors.New("an update is already in progress")
)

// Status is the JSON payload returned by the panel update API. Configured is
// false on hosts that were not installed with an update config (for example
// local development builds).
type Status struct {
	Configured bool `json:"configured"`
	CheckResult
	Applying bool   `json:"applying"`
	Error    string `json:"error,omitempty"`
}

// ManagerOptions configures a Manager. Zero values select production defaults.
type ManagerOptions struct {
	ConfigPath   string
	CenterPath   string
	CTLPath      string
	Arch         string
	HTTPClient   *http.Client
	CacheTTL     time.Duration
	CheckTimeout time.Duration
	Now          func() time.Time
	// TriggerPath is written to request a panel-confirmed update. Defaults to
	// DefaultTriggerPath.
	TriggerPath string
	// StartUpdate overrides how the privileged update service is triggered. By
	// default the manager writes TriggerPath and fugare-update.path starts
	// fugare-update.service.
	StartUpdate func(ctx context.Context) error
	// ServiceState returns the ActiveState of fugare-update.service while an
	// update is reported as applying. It is used to surface early failures when
	// the center process did not restart. Defaults to querying systemctl.
	ServiceState func(ctx context.Context) (string, error)
}

// Manager caches release checks and triggers the update service when an
// administrator confirms an update in the panel.
type Manager struct {
	opts ManagerOptions

	applyMu   sync.Mutex
	mu        sync.Mutex
	cached    Status
	cachedAt  time.Time
	hasCache  bool
	applying  bool
	appliedAt time.Time
}

// NewManager creates a Manager with production defaults.
func NewManager(opts ManagerOptions) *Manager {
	if strings.TrimSpace(opts.ConfigPath) == "" {
		opts.ConfigPath = DefaultConfigPath
	}
	if strings.TrimSpace(opts.CenterPath) == "" {
		opts.CenterPath = DefaultCenterBinaryPath
	}
	if strings.TrimSpace(opts.CTLPath) == "" {
		opts.CTLPath = DefaultCTLBinaryPath
	}
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = DefaultCacheTTL
	}
	if opts.CheckTimeout <= 0 {
		opts.CheckTimeout = DefaultCheckTimeout
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	triggerPath := strings.TrimSpace(opts.TriggerPath)
	if triggerPath == "" {
		triggerPath = DefaultTriggerPath
	}
	if opts.StartUpdate == nil {
		opts.StartUpdate = func(context.Context) error {
			return WriteUpdateTrigger(triggerPath)
		}
	}
	if opts.ServiceState == nil {
		opts.ServiceState = SystemdUpdateServiceState
	}
	return &Manager{opts: opts}
}

func (m *Manager) now() time.Time {
	return m.opts.Now()
}

// Status returns the cached release status. When refresh is true or the cache
// is missing/expired it fetches the release metadata from the configured
// download base. Network and config errors are reported in Status.Error so the
// panel can display them without failing the request.
func (m *Manager) Status(ctx context.Context, refresh bool) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if !refresh && m.hasCache && now.Sub(m.cachedAt) < m.opts.CacheTTL {
		return m.statusLocked(ctx, now)
	}

	status := Status{CheckResult: CheckResult{CurrentVersion: version.String()}}
	cfg, err := LoadConfig(m.opts.ConfigPath)
	if err != nil {
		status.Error = err.Error()
	} else if strings.TrimSpace(cfg.DownloadBase) == "" {
		// No update source configured (missing file or empty download_base).
	} else {
		status.Configured = true
		status.Channel = cfg.Channel
		if status.Channel == "" {
			status.Channel = "latest"
		}
		status.DownloadBase = cfg.DownloadBase
		checkCtx, cancel := context.WithTimeout(ctx, m.opts.CheckTimeout)
		res, checkErr := Check(checkCtx, Options{
			DownloadBase: cfg.DownloadBase,
			Channel:      cfg.Channel,
			HealthURL:    cfg.HealthURL,
			CenterPath:   m.opts.CenterPath,
			CTLPath:      m.opts.CTLPath,
			Arch:         m.opts.Arch,
			HTTPClient:   m.opts.HTTPClient,
		})
		cancel()
		if checkErr != nil {
			status.Error = checkErr.Error()
			status.CheckedAt = now.UnixMilli()
		} else {
			status.CheckResult = res
		}
	}
	m.cached = status
	m.cachedAt = now
	m.hasCache = true
	return m.statusLocked(ctx, now)
}

func (m *Manager) statusLocked(ctx context.Context, now time.Time) Status {
	status := m.cached
	if !m.applying {
		return status
	}
	status.Applying = true
	if now.Sub(m.appliedAt) > serviceProbeGrace && m.opts.ServiceState != nil {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		state, err := m.opts.ServiceState(probeCtx)
		cancel()
		if err == nil {
			switch strings.TrimSpace(state) {
			case "active", "activating", "reloading", "deactivating":
				// The update service is still downloading or installing.
				// Downloads can take minutes on slow links, so do not expire
				// the applying state while systemd reports the unit alive.
				status.Error = ""
				return status
			default:
				m.applying = false
				msg := "更新服务已结束但 center 未重启，可能更新失败或已回滚；请查看 journalctl -u " + UpdateServiceName
				m.cached.Error = msg
				status.Error = msg
				status.Applying = false
				return status
			}
		}
	}
	if now.Sub(m.appliedAt) >= applyMarkerTTL {
		m.applying = false
		status.Applying = false
		return status
	}
	status.Error = ""
	return status
}

// StartApply verifies that an update is available and triggers the update
// service asynchronously. The HTTP handler returns 202 immediately; the panel
// then polls /api/health and /api/update/status until the center restarts with
// the new version or reports a failure.
func (m *Manager) StartApply(ctx context.Context) error {
	// Serialize the whole check-and-start sequence so two concurrent apply
	// requests cannot both trigger the privileged updater.
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	m.mu.Lock()
	now := m.now()
	if m.applying && now.Sub(m.appliedAt) < applyMarkerTTL {
		m.mu.Unlock()
		return ErrApplyInProgress
	}
	m.mu.Unlock()

	status := m.Status(ctx, false)
	if !status.Configured {
		if status.Error != "" {
			return fmt.Errorf("%w: %s", ErrNotConfigured, status.Error)
		}
		return ErrNotConfigured
	}
	if status.Error != "" && !status.UpdateAvailable {
		return fmt.Errorf("update check failed: %s", status.Error)
	}
	if !status.UpdateAvailable {
		return ErrNoUpdate
	}
	if status.Applying {
		return ErrApplyInProgress
	}
	if err := m.opts.StartUpdate(ctx); err != nil {
		return fmt.Errorf("trigger %s: %w", UpdateServiceName, err)
	}
	m.mu.Lock()
	m.applying = true
	m.appliedAt = m.now()
	m.mu.Unlock()
	return nil
}

// WriteUpdateTrigger creates a fresh trigger file watched by fugare-update.path.
// Any stale file is removed first so systemd always observes a new creation.
func WriteUpdateTrigger(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale trigger %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return fmt.Errorf("write trigger %s: %w", path, err)
	}
	_, writeErr := fmt.Fprintf(f, "%d\n", time.Now().UnixMilli())
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write trigger %s: %w", path, writeErr)
	}
	if syncErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("sync trigger %s: %w", path, syncErr)
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close trigger %s: %w", path, closeErr)
	}
	return nil
}

// SystemdUpdateServiceState queries systemd for the ActiveState of
// fugare-update.service.
func SystemdUpdateServiceState(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-p", "ActiveState", "--value", UpdateServiceName).CombinedOutput()
	if err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return "", fmt.Errorf("%w: %s", err, msg)
		}
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// PathExists is a small helper used by callers that want to explain missing
// installed binaries before enabling the update UI.
func PathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
