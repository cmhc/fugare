package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type managerFixture struct {
	dir           string
	configPath    string
	centerPath    string
	ctlPath       string
	centerOld     []byte
	ctlOld        []byte
	centerNew     []byte
	ctlNew        []byte
	requestsCount atomic.Int32
}

func newManagerFixture(t *testing.T) *managerFixture {
	t.Helper()
	dir := t.TempDir()
	f := &managerFixture{
		dir:        dir,
		configPath: filepath.Join(dir, "update.json"),
		centerPath: filepath.Join(dir, "fugare-center"),
		ctlPath:    filepath.Join(dir, "fugarectl"),
		centerOld:  []byte("center-v1"),
		ctlOld:     []byte("ctl-v1"),
		centerNew:  []byte("center-v2"),
		ctlNew:     []byte("ctl-v2"),
	}
	for path, data := range map[string][]byte{f.centerPath: f.centerOld, f.ctlPath: f.ctlOld} {
		if err := os.WriteFile(path, data, 0o755); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	return f
}

func (f *managerFixture) writeConfig(t *testing.T, downloadBase, channel string) {
	t.Helper()
	data, err := json.Marshal(Config{DownloadBase: downloadBase, Channel: channel, HealthURL: "http://127.0.0.1:8080/api/health"})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(f.configPath, data, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func (f *managerFixture) releaseServer(t *testing.T) *httptest.Server {
	t.Helper()
	arch := goruntime.GOARCH
	centerSum := sha256.Sum256(f.centerNew)
	ctlSum := sha256.Sum256(f.ctlNew)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.requestsCount.Add(1)
		switch r.URL.Path {
		case "/latest/SHA256SUMS":
			fmt.Fprintf(w, "%s  fugare-center-linux-%s\n%s  fugarectl-linux-%s\n",
				hex.EncodeToString(centerSum[:]), arch,
				hex.EncodeToString(ctlSum[:]), arch)
		case "/latest/VERSION":
			fmt.Fprintln(w, "v2.0.0")
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func (f *managerFixture) manager(starter func(context.Context) error, now func() time.Time) *Manager {
	return NewManager(ManagerOptions{
		ConfigPath:  f.configPath,
		CenterPath:  f.centerPath,
		CTLPath:     f.ctlPath,
		Arch:        goruntime.GOARCH,
		CacheTTL:    time.Minute,
		Now:         now,
		StartUpdate: starter,
	})
}

func TestManagerStatusNotConfigured(t *testing.T) {
	f := newManagerFixture(t)
	m := f.manager(nil, nil)
	status := m.Status(context.Background(), false)
	if status.Configured {
		t.Fatalf("Configured = true without config, status = %+v", status)
	}
	if status.UpdateAvailable || status.CurrentVersion == "" {
		t.Fatalf("status = %+v, want no update and current version", status)
	}
	if err := m.StartApply(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("StartApply err = %v, want ErrNotConfigured", err)
	}
}

func TestManagerStatusDetectsUpdateAndCaches(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	now := time.Unix(1000, 0)
	m := f.manager(nil, func() time.Time { return now })

	status := m.Status(context.Background(), false)
	if !status.Configured || status.Error != "" {
		t.Fatalf("status = %+v, want configured without error", status)
	}
	if !status.UpdateAvailable || !status.CenterUpdateAvailable || !status.CTLUpdateAvailable {
		t.Fatalf("status = %+v, want both binaries updatable", status)
	}
	if status.LatestVersion != "v2.0.0" || status.Channel != "latest" || status.DownloadBase != release.URL {
		t.Fatalf("status metadata = %+v", status)
	}
	if status.CurrentVersion == "" || status.CheckedAt == 0 {
		t.Fatalf("status missing version/checked_at: %+v", status)
	}
	firstCount := f.requestsCount.Load()
	if firstCount == 0 {
		t.Fatal("expected release requests")
	}

	// Cached response before TTL does not hit the release server again.
	_ = m.Status(context.Background(), false)
	if got := f.requestsCount.Load(); got != firstCount {
		t.Fatalf("cached status made extra requests: got %d, want %d", got, firstCount)
	}
	// Explicit refresh bypasses the cache.
	_ = m.Status(context.Background(), true)
	if got := f.requestsCount.Load(); got <= firstCount {
		t.Fatalf("refresh status did not query release server: count = %d", got)
	}
	// Expired cache refreshes automatically.
	now = now.Add(2 * time.Minute)
	countBefore := f.requestsCount.Load()
	_ = m.Status(context.Background(), false)
	if got := f.requestsCount.Load(); got <= countBefore {
		t.Fatalf("expired cache did not refresh: count = %d", got)
	}
}

func TestManagerStatusUpToDateAndStartApply(t *testing.T) {
	f := newManagerFixture(t)
	if err := os.WriteFile(f.centerPath, f.centerNew, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.ctlPath, f.ctlNew, 0o755); err != nil {
		t.Fatal(err)
	}
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	started := 0
	now := time.Unix(2000, 0)
	m := f.manager(func(context.Context) error {
		started++
		return nil
	}, func() time.Time { return now })

	status := m.Status(context.Background(), false)
	if status.UpdateAvailable || status.CenterUpdateAvailable || status.CTLUpdateAvailable {
		t.Fatalf("status = %+v, want up to date", status)
	}
	if err := m.StartApply(context.Background()); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("StartApply err = %v, want ErrNoUpdate", err)
	}
	if started != 0 {
		t.Fatalf("starter calls = %d, want 0", started)
	}
}

func TestManagerStartApplyStartsOnceAndTracksApplying(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	started := 0
	now := time.Unix(3000, 0)
	m := f.manager(func(context.Context) error {
		started++
		return nil
	}, func() time.Time { return now })
	if status := m.Status(context.Background(), false); !status.UpdateAvailable {
		t.Fatalf("status = %+v, want update", status)
	}
	if err := m.StartApply(context.Background()); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	if started != 1 {
		t.Fatalf("starter calls = %d, want 1", started)
	}
	status := m.Status(context.Background(), false)
	if !status.Applying {
		t.Fatalf("Applying = false after StartApply; status = %+v", status)
	}
	if err := m.StartApply(context.Background()); !errors.Is(err, ErrApplyInProgress) {
		t.Fatalf("second StartApply err = %v, want ErrApplyInProgress", err)
	}
	if started != 1 {
		t.Fatalf("starter calls after second StartApply = %d, want 1", started)
	}
	now = now.Add(applyMarkerTTL + time.Second)
	if status := m.Status(context.Background(), false); status.Applying {
		t.Fatalf("Applying still true after marker TTL: %+v", status)
	}
}

func TestManagerStartApplySurfacesStarterError(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	m := f.manager(func(context.Context) error {
		return errors.New("systemd unavailable")
	}, nil)
	err := m.StartApply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "systemd unavailable") || !strings.Contains(err.Error(), UpdateServiceName) {
		t.Fatalf("StartApply err = %v, want systemd error mentioning %s", err, UpdateServiceName)
	}
	if status := m.Status(context.Background(), false); status.Applying {
		t.Fatalf("Applying = true after starter error: %+v", status)
	}
}

func TestManagerStatusReportsCheckError(t *testing.T) {
	f := newManagerFixture(t)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(bad.Close)
	f.writeConfig(t, bad.URL, "latest")
	m := f.manager(nil, nil)
	status := m.Status(context.Background(), false)
	if !status.Configured {
		t.Fatalf("Configured = false, status = %+v", status)
	}
	if status.Error == "" || status.UpdateAvailable {
		t.Fatalf("status = %+v, want check error and no update", status)
	}
	if status.CheckedAt == 0 {
		t.Fatalf("CheckedAt = 0 on check error")
	}
}

func TestCheckReportsPerBinaryAvailability(t *testing.T) {
	f := newManagerFixture(t)
	// Only fugarectl differs from the remote release.
	if err := os.WriteFile(f.centerPath, f.centerNew, 0o755); err != nil {
		t.Fatal(err)
	}
	release := f.releaseServer(t)
	res, err := Check(context.Background(), Options{
		DownloadBase: release.URL,
		Channel:      "latest",
		CenterPath:   f.centerPath,
		CTLPath:      f.ctlPath,
		Arch:         goruntime.GOARCH,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !res.UpdateAvailable || res.CenterUpdateAvailable || !res.CTLUpdateAvailable {
		t.Fatalf("Check result = %+v, want only ctl update", res)
	}
}

func TestWriteUpdateTriggerCreatesFreshFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "update-requested")
	if err := WriteUpdateTrigger(path); err != nil {
		t.Fatalf("WriteUpdateTrigger: %v", err)
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read trigger: %v", err)
	}
	if len(first) == 0 || !strings.HasSuffix(string(first), "\n") {
		t.Fatalf("trigger content = %q", first)
	}
	// A stale trigger must be replaced so systemd path units observe a new
	// creation even when the previous file was left behind.
	if err := WriteUpdateTrigger(path); err != nil {
		t.Fatalf("second WriteUpdateTrigger: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("trigger missing after rewrite: %v", err)
	}
	if err := WriteUpdateTrigger(filepath.Join(t.TempDir(), "missing", "trigger")); err == nil {
		t.Fatal("WriteUpdateTrigger into missing directory succeeded, want error")
	}
}

func TestManagerDefaultStartUpdateWritesTriggerFile(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	trigger := filepath.Join(t.TempDir(), "update-requested")
	m := NewManager(ManagerOptions{
		ConfigPath:  f.configPath,
		CenterPath:  f.centerPath,
		CTLPath:     f.ctlPath,
		Arch:        goruntime.GOARCH,
		TriggerPath: trigger,
	})
	if status := m.Status(context.Background(), false); !status.UpdateAvailable {
		t.Fatalf("status = %+v, want update", status)
	}
	if err := m.StartApply(context.Background()); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	data, err := os.ReadFile(trigger)
	if err != nil {
		t.Fatalf("trigger file not written: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("trigger file is empty")
	}
	if status := m.Status(context.Background(), false); !status.Applying {
		t.Fatalf("Applying = false after trigger; status = %+v", status)
	}
}

func TestManagerStatusDetectsEarlyServiceFailure(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	now := time.Unix(4000, 0)
	state := "activating"
	probes := 0
	m := NewManager(ManagerOptions{
		ConfigPath: f.configPath,
		CenterPath: f.centerPath,
		CTLPath:    f.ctlPath,
		Arch:       goruntime.GOARCH,
		Now:        func() time.Time { return now },
		StartUpdate: func(context.Context) error {
			return nil
		},
		ServiceState: func(context.Context) (string, error) {
			probes++
			return state, nil
		},
	})
	if status := m.Status(context.Background(), false); !status.UpdateAvailable {
		t.Fatalf("status = %+v, want update", status)
	}
	if err := m.StartApply(context.Background()); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	// Within the grace period no probe is performed yet.
	now = now.Add(2 * time.Second)
	if status := m.Status(context.Background(), false); !status.Applying || probes != 0 {
		t.Fatalf("status = %+v probes = %d, want applying without probe", status, probes)
	}
	now = now.Add(5 * time.Second)
	if status := m.Status(context.Background(), false); !status.Applying || probes != 1 {
		t.Fatalf("status = %+v probes = %d, want still applying (activating)", status, probes)
	}
	// The service exited without replacing center: report the failure instead
	// of keeping the panel stuck on \"updating\" for the full marker TTL.
	state = "failed"
	status := m.Status(context.Background(), false)
	if status.Applying {
		t.Fatalf("Applying = true after failed service: %+v", status)
	}
	if !strings.Contains(status.Error, "未重启") || !strings.Contains(status.Error, UpdateServiceName) {
		t.Fatalf("status.Error = %q, want early failure explanation", status.Error)
	}
	if probes != 2 {
		t.Fatalf("probes = %d, want 2", probes)
	}
}

func TestManagerApplyingStaysActiveWhileServiceStillRunning(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	now := time.Unix(6000, 0)
	state := "active"
	m := NewManager(ManagerOptions{
		ConfigPath: f.configPath,
		CenterPath: f.centerPath,
		CTLPath:    f.ctlPath,
		Arch:       goruntime.GOARCH,
		Now:        func() time.Time { return now },
		StartUpdate: func(context.Context) error {
			return nil
		},
		ServiceState: func(context.Context) (string, error) {
			return state, nil
		},
	})
	if status := m.Status(context.Background(), false); !status.UpdateAvailable {
		t.Fatalf("status = %+v, want update", status)
	}
	if err := m.StartApply(context.Background()); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	// A slow download can exceed the old 5-minute marker TTL while the update
	// service is still active; it must remain "applying".
	now = now.Add(applyMarkerTTL + time.Minute)
	if status := m.Status(context.Background(), false); !status.Applying || status.Error != "" {
		t.Fatalf("status while service active = %+v, want applying without error", status)
	}
	// Once the service ends without restarting center, report the failure.
	state = "failed"
	if status := m.Status(context.Background(), false); status.Applying || !strings.Contains(status.Error, "未重启") {
		t.Fatalf("status after service failed = %+v, want early failure explanation", status)
	}
}

func TestManagerStatusIgnoresServiceProbeErrors(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	now := time.Unix(5000, 0)
	m := NewManager(ManagerOptions{
		ConfigPath: f.configPath,
		CenterPath: f.centerPath,
		CTLPath:    f.ctlPath,
		Arch:       goruntime.GOARCH,
		Now:        func() time.Time { return now },
		StartUpdate: func(context.Context) error {
			return nil
		},
		ServiceState: func(context.Context) (string, error) {
			return "", errors.New("dbus unavailable")
		},
	})
	if err := m.StartApply(context.Background()); err != nil {
		t.Fatalf("StartApply: %v", err)
	}
	now = now.Add(10 * time.Second)
	if status := m.Status(context.Background(), false); !status.Applying || status.Error != "" {
		t.Fatalf("status = %+v, want applying without error when probe fails", status)
	}
}

func TestManagerConcurrentStartApplyTriggersOnce(t *testing.T) {
	f := newManagerFixture(t)
	release := f.releaseServer(t)
	f.writeConfig(t, release.URL, "latest")
	var started atomic.Int32
	m := f.manager(func(context.Context) error {
		started.Add(1)
		time.Sleep(20 * time.Millisecond)
		return nil
	}, nil)

	const workers = 5
	errs := make(chan error, workers)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		go func() {
			<-start
			errs <- m.StartApply(context.Background())
		}()
	}
	close(start)
	successes := 0
	inProgress := 0
	for i := 0; i < workers; i++ {
		switch err := <-errs; {
		case err == nil:
			successes++
		case errors.Is(err, ErrApplyInProgress):
			inProgress++
		default:
			t.Fatalf("StartApply unexpected error: %v", err)
		}
	}
	if successes != 1 || inProgress != workers-1 || started.Load() != 1 {
		t.Fatalf("successes=%d inProgress=%d started=%d, want 1/%d/1", successes, inProgress, started.Load(), workers-1)
	}
}
