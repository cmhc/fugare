package update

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
	"time"
)

type centerUpdateFixture struct {
	dir        string
	centerPath string
	ctlPath    string
	centerNew  []byte
	ctlNew     []byte
	centerOld  []byte
	ctlOld     []byte
}

func newCenterUpdateFixture(t *testing.T) centerUpdateFixture {
	t.Helper()
	dir := t.TempDir()
	f := centerUpdateFixture{
		dir:        dir,
		centerPath: filepath.Join(dir, "fugare-center"),
		ctlPath:    filepath.Join(dir, "fugarectl"),
		centerNew:  []byte("new-center-binary-v2"),
		ctlNew:     []byte("new-ctl-binary-v2"),
		centerOld:  []byte("old-center-binary-v1"),
		ctlOld:     []byte("old-ctl-binary-v1"),
	}
	if err := os.WriteFile(f.centerPath, f.centerOld, 0o755); err != nil {
		t.Fatalf("write old center: %v", err)
	}
	if err := os.WriteFile(f.ctlPath, f.ctlOld, 0o755); err != nil {
		t.Fatalf("write old ct: %v", err)
	}
	return f
}

func (f centerUpdateFixture) server(t *testing.T, centerSumOverride string) *httptest.Server {
	t.Helper()
	arch := goruntime.GOARCH
	centerSum := sha256.Sum256(f.centerNew)
	ctlSum := sha256.Sum256(f.ctlNew)
	centerHex := hex.EncodeToString(centerSum[:])
	if centerSumOverride != "" {
		centerHex = centerSumOverride
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/latest/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  fugare-center-linux-%s\n%s  fugarectl-linux-%s\n", centerHex, arch, hex.EncodeToString(ctlSum[:]), arch)
	})
	mux.HandleFunc("/latest/VERSION", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "v2.0.0")
	})
	mux.HandleFunc("/latest/fugare-center-linux-"+arch, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(f.centerNew)
	})
	mux.HandleFunc("/latest/fugarectl-linux-"+arch, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(f.ctlNew)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func healthyServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"ok"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f centerUpdateFixture) options(releaseURL, healthURL string, calls *[]string) RunOptions {
	return RunOptions{
		ConfigPath:   filepath.Join(f.dir, "update.json"),
		DownloadBase: releaseURL,
		Channel:      "latest",
		HealthURL:    healthURL,
		CenterPath:   f.centerPath,
		CTLPath:      f.ctlPath,
		Arch:         goruntime.GOARCH,
		RunCommand: func(ctx context.Context, name string, args ...string) error {
			*calls = append(*calls, strings.Join(append([]string{name}, args...), " "))
			return nil
		},
		HealthTimeout:  200 * time.Millisecond,
		HealthInterval: 10 * time.Millisecond,
	}
}

func TestRunCenterUpdateReplacesBinariesAndRestarts(t *testing.T) {
	f := newCenterUpdateFixture(t)
	release := f.server(t, "")
	health := healthyServer(t)
	var calls []string
	var out bytes.Buffer
	if err := Run(context.Background(), f.options(release.URL, health.URL, &calls), &out); err != nil {
		t.Fatalf("Run: %v (output: %s)", err, out.String())
	}
	gotCenter, err := os.ReadFile(f.centerPath)
	if err != nil {
		t.Fatalf("read center: %v", err)
	}
	gotCTL, err := os.ReadFile(f.ctlPath)
	if err != nil {
		t.Fatalf("read ct: %v", err)
	}
	if !bytes.Equal(gotCenter, f.centerNew) || !bytes.Equal(gotCTL, f.ctlNew) {
		t.Fatalf("binaries not updated: center=%q ct=%q", gotCenter, gotCTL)
	}
	for _, path := range []string{f.centerPath, f.ctlPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("%s mode = %o, want 755", path, info.Mode().Perm())
		}
	}
	wantCalls := []string{
		"systemctl stop fugare-center.service",
		"systemctl start fugare-center.service",
	}
	if strings.Join(calls, "|") != strings.Join(wantCalls, "|") {
		t.Fatalf("systemctl calls = %v, want %v", calls, wantCalls)
	}
	if !strings.Contains(out.String(), "v2.0.0") || !strings.Contains(out.String(), "已更新") {
		t.Fatalf("output = %q, want updated version message", out.String())
	}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".fugare-update-") {
			t.Fatalf("staging directory left behind: %s", entry.Name())
		}
	}
}

func TestRunCenterUpdateUpToDateDoesNotRestart(t *testing.T) {
	f := newCenterUpdateFixture(t)
	if err := os.WriteFile(f.centerPath, f.centerNew, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.ctlPath, f.ctlNew, 0o755); err != nil {
		t.Fatal(err)
	}
	release := f.server(t, "")
	health := healthyServer(t)
	var calls []string
	var out bytes.Buffer
	if err := Run(context.Background(), f.options(release.URL, health.URL, &calls), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("systemctl calls = %v, want none", calls)
	}
	if !strings.Contains(out.String(), "已是最新版本") {
		t.Fatalf("output = %q, want up-to-date message", out.String())
	}
}

func TestRunCenterUpdateCheckDoesNotModifyFiles(t *testing.T) {
	f := newCenterUpdateFixture(t)
	release := f.server(t, "")
	health := healthyServer(t)
	opts := f.options(release.URL, health.URL, new([]string))
	opts.Check = true
	var out bytes.Buffer
	if err := Run(context.Background(), opts, &out); err != nil {
		t.Fatalf("Run check: %v", err)
	}
	if !strings.Contains(out.String(), "发现新版本 v2.0.0") {
		t.Fatalf("output = %q, want available version", out.String())
	}
	gotCenter, _ := os.ReadFile(f.centerPath)
	gotCTL, _ := os.ReadFile(f.ctlPath)
	if !bytes.Equal(gotCenter, f.centerOld) || !bytes.Equal(gotCTL, f.ctlOld) {
		t.Fatalf("check modified binaries")
	}
}

func TestRunCenterUpdateRollsBackWhenHealthFails(t *testing.T) {
	f := newCenterUpdateFixture(t)
	release := f.server(t, "")
	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not ready", http.StatusInternalServerError)
	}))
	t.Cleanup(unhealthy.Close)
	var calls []string
	var out bytes.Buffer
	err := Run(context.Background(), f.options(release.URL, unhealthy.URL, &calls), &out)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("Run err = %v, want rolled back error", err)
	}
	gotCenter, _ := os.ReadFile(f.centerPath)
	gotCTL, _ := os.ReadFile(f.ctlPath)
	if !bytes.Equal(gotCenter, f.centerOld) || !bytes.Equal(gotCTL, f.ctlOld) {
		t.Fatalf("rollback did not restore binaries: center=%q ct=%q", gotCenter, gotCTL)
	}
	wantCalls := []string{
		"systemctl stop fugare-center.service",
		"systemctl start fugare-center.service",
		"systemctl restart fugare-center.service",
	}
	if strings.Join(calls, "|") != strings.Join(wantCalls, "|") {
		t.Fatalf("systemctl calls = %v, want %v", calls, wantCalls)
	}
}

func TestRunCenterUpdateChecksumMismatchDoesNotStopService(t *testing.T) {
	f := newCenterUpdateFixture(t)
	release := f.server(t, strings.Repeat("ab", 32))
	health := healthyServer(t)
	var calls []string
	var out bytes.Buffer
	err := Run(context.Background(), f.options(release.URL, health.URL, &calls), &out)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("Run err = %v, want checksum mismatch", err)
	}
	if len(calls) != 0 {
		t.Fatalf("systemctl calls = %v, want none", calls)
	}
	gotCenter, _ := os.ReadFile(f.centerPath)
	if !bytes.Equal(gotCenter, f.centerOld) {
		t.Fatalf("binary changed after checksum mismatch")
	}
}
