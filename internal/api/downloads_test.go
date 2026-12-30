package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fugare/fugare/internal/protocol"
)

func TestDownloadRoutes(t *testing.T) {
	amd64 := []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef}
	arm64 := []byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00, 0xca, 0xfe, 0xba, 0xbe}
	script := []byte("#!/bin/sh\necho install-fixture\n")
	fsys := fstest.MapFS{
		"index.html":                         &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
		"downloads/fugare-agent-linux-amd64": &fstest.MapFile{Data: amd64},
		"downloads/fugare-agent-linux-arm64": &fstest.MapFile{Data: arm64},
		"install.sh":                         &fstest.MapFile{Data: script},
	}
	h, _ := newTestHandler(t, fsys)

	cases := []struct {
		name        string
		route       string
		contentType string
		want        []byte
	}{
		{"amd64", DownloadPathAgentAMD64, "application/octet-stream", amd64},
		{"arm64", DownloadPathAgentARM64, "application/octet-stream", arm64},
		{"install.sh", InstallScriptPath, "text/x-shellscript; charset=utf-8", script},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Public endpoint: no session cookie or CSRF token is required.
			rec := doRequest(t, h, http.MethodGet, tc.route, nil, nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200; body = %s", tc.route, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != tc.contentType {
				t.Fatalf("GET %s Content-Type = %q, want %q", tc.route, got, tc.contentType)
			}
			if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(tc.want)) {
				t.Fatalf("GET %s Content-Length = %q, want %d", tc.route, got, len(tc.want))
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", tc.route, got)
			}
			if !bytes.Equal(rec.Body.Bytes(), tc.want) {
				t.Fatalf("GET %s body = %x, want %x", tc.route, rec.Body.Bytes(), tc.want)
			}
		})
	}

	// HEAD returns the same headers with an empty body.
	head := doRequest(t, h, http.MethodHead, DownloadPathAgentAMD64, nil, nil, nil)
	if head.Code != http.StatusOK {
		t.Fatalf("HEAD %s status = %d, want 200", DownloadPathAgentAMD64, head.Code)
	}
	if got := head.Header().Get("Content-Length"); got != strconv.Itoa(len(amd64)) {
		t.Fatalf("HEAD %s Content-Length = %q, want %d", DownloadPathAgentAMD64, got, len(amd64))
	}
	if head.Body.Len() != 0 {
		t.Fatalf("HEAD %s body = %x, want empty", DownloadPathAgentAMD64, head.Body.Bytes())
	}

	// Missing artifacts return 404 DOWNLOAD_NOT_BUILT with the standard JSON
	// error envelope. A partially built dist serves present artifacts and
	// reports only the missing ones as not built.
	partial := fstest.MapFS{
		"index.html":                         &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
		"downloads/fugare-agent-linux-amd64": &fstest.MapFile{Data: amd64},
	}
	hPartial, _ := newTestHandler(t, partial)
	missingCases := []struct {
		route string
		fsys  http.Handler
	}{
		{DownloadPathAgentARM64, hPartial},
		{InstallScriptPath, hPartial},
	}
	for _, tc := range missingCases {
		rec := doRequest(t, tc.fsys, http.MethodGet, tc.route, nil, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404; body = %s", tc.route, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("GET %s Content-Type = %q, want application/json", tc.route, ct)
		}
		var env protocol.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("GET %s decode error body %q: %v", tc.route, rec.Body.String(), err)
		}
		if env.Error.Code != protocol.ErrCodeDownloadNotBuilt {
			t.Fatalf("GET %s error code = %q, want %q", tc.route, env.Error.Code, protocol.ErrCodeDownloadNotBuilt)
		}
		if env.Error.Message == "" {
			t.Fatalf("GET %s error message is empty", tc.route)
		}
	}

	// The present artifact still serves from the same partial filesystem.
	present := doRequest(t, hPartial, http.MethodGet, DownloadPathAgentAMD64, nil, nil, nil)
	if present.Code != http.StatusOK || !bytes.Equal(present.Body.Bytes(), amd64) {
		t.Fatalf("GET %s with partial dist status = %d body = %x", DownloadPathAgentAMD64, present.Code, present.Body.Bytes())
	}

	// An empty static filesystem reports every download route as not built.
	hEmpty, _ := newTestHandler(t, fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
	})
	for _, route := range []string{DownloadPathAgentAMD64, DownloadPathAgentARM64, InstallScriptPath} {
		rec := doRequest(t, hEmpty, http.MethodGet, route, nil, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s (empty fs) status = %d, want 404; body = %s", route, rec.Code, rec.Body.String())
		}
		var env protocol.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("GET %s (empty fs) decode error body %q: %v", route, rec.Body.String(), err)
		}
		if env.Error.Code != protocol.ErrCodeDownloadNotBuilt {
			t.Fatalf("GET %s (empty fs) error code = %q, want %q", route, env.Error.Code, protocol.ErrCodeDownloadNotBuilt)
		}
	}
}

func TestDownloadSHA256Routes(t *testing.T) {
	amd64 := []byte{0x7f, 'E', 'L', 'F', 0x01, 0x02, 0x03}
	arm64 := []byte{0x7f, 'E', 'L', 'F', 0x04, 0x05, 0x06}
	fsys := fstest.MapFS{
		"index.html":                         &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
		"downloads/fugare-agent-linux-amd64": &fstest.MapFile{Data: amd64},
		"downloads/fugare-agent-linux-arm64": &fstest.MapFile{Data: arm64},
	}
	h, _ := newTestHandler(t, fsys)

	cases := []struct {
		route string
		data  []byte
	}{
		{DownloadPathAgentAMD64SHA256, amd64},
		{DownloadPathAgentARM64SHA256, arm64},
	}
	for _, tc := range cases {
		sum := sha256.Sum256(tc.data)
		want := hex.EncodeToString(sum[:]) + "\n"
		rec := doRequest(t, h, http.MethodGet, tc.route, nil, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200; body = %s", tc.route, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Fatalf("GET %s Content-Type = %q", tc.route, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Fatalf("GET %s Cache-Control = %q, want no-cache", tc.route, got)
		}
		if rec.Body.String() != want {
			t.Fatalf("GET %s body = %q, want %q", tc.route, rec.Body.String(), want)
		}

		head := doRequest(t, h, http.MethodHead, tc.route, nil, nil, nil)
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Fatalf("HEAD %s status = %d body = %q", tc.route, head.Code, head.Body.String())
		}
		if got := head.Header().Get("Content-Length"); got != strconv.Itoa(len(want)) {
			t.Fatalf("HEAD %s Content-Length = %q, want %d", tc.route, got, len(want))
		}
	}

	// Missing agent binaries return the same DOWNLOAD_NOT_BUILT error as the
	// binary download routes.
	hEmpty, _ := newTestHandler(t, fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
	})
	rec := doRequest(t, hEmpty, http.MethodGet, DownloadPathAgentAMD64SHA256, nil, nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET %s (missing asset) status = %d, want 404", DownloadPathAgentAMD64SHA256, rec.Code)
	}
	var env protocol.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if env.Error.Code != protocol.ErrCodeDownloadNotBuilt {
		t.Fatalf("error code = %q, want %q", env.Error.Code, protocol.ErrCodeDownloadNotBuilt)
	}
}

func TestInstallScript(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..")
	scriptPath := filepath.Join(repoRoot, "deploy", "install.sh")
	script, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("read %s: %v", scriptPath, err)
	}

	// The installer must be a POSIX sh script and pass a syntax check.
	if !strings.HasPrefix(string(script), "#!/bin/sh\n") {
		t.Fatalf("%s must start with #!/bin/sh", scriptPath)
	}
	if out, err := exec.Command("sh", "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("sh -n %s failed: %v\n%s", scriptPath, err, out)
	}

	text := string(script)
	required := []string{
		"--center-url",
		"--token",
		"--arch",
		"--uninstall",
		"uname -m",
		"x86_64",
		"aarch64",
		"/download/fugare-agent-linux-",
		"/usr/local/bin/fugare-agent",
		"chmod 755",
		`chmod 755 "$CONFIG_DIR"`,
		"/etc/fugare/agent.json",
		"/etc/fugare/agent-credentials.json",
		"/var/log/auth.log",
		"/var/log/secure",
		"/var/log/nginx/access.log",
		"enroll",
		"chmod 600",
		"/etc/systemd/system/fugare-agent.service",
		"Restart=always",
		"systemctl daemon-reload",
		"enable --now",
		"mktemp",
		"trap cleanup 0",
		"rm -f",
	}
	for _, want := range required {
		if !strings.Contains(text, want) {
			t.Errorf("deploy/install.sh missing required behavior text %q", want)
		}
	}
	// Guard against bash-only syntax slipping into the POSIX sh installer.
	for _, forbidden := range []string{"#!/bin/bash", "set -o pipefail", "[[", `chmod 700 "$CONFIG_DIR"`} {
		if strings.Contains(text, forbidden) {
			t.Errorf("deploy/install.sh must be POSIX sh, found %q", forbidden)
		}
	}

	// The reference systemd unit must match the installed service behavior.
	unitPath := filepath.Join(repoRoot, "deploy", "fugare-agent.service")
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("read %s: %v", unitPath, err)
	}
	unitText := string(unit)
	unitRequired := []string{
		"[Unit]",
		"[Service]",
		"ExecStart=/usr/local/bin/fugare-agent run --config /etc/fugare/agent.json",
		"Restart=always",
		"User=root",
		"[Install]",
		"WantedBy=multi-user.target",
	}
	for _, want := range unitRequired {
		if !strings.Contains(unitText, want) {
			t.Errorf("deploy/fugare-agent.service missing required text %q", want)
		}
	}

	// The real deploy/install.sh is served from the injected StaticFS with the
	// expected Content-Type, Content-Length, and exact bytes.
	fsys := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<!doctype html>fugare")},
		"install.sh": &fstest.MapFile{Data: script},
	}
	h, _ := newTestHandler(t, fsys)
	rec := doRequest(t, h, http.MethodGet, InstallScriptPath, nil, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, want 200; body = %s", InstallScriptPath, rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "text/x-shellscript; charset=utf-8" {
		t.Fatalf("GET %s Content-Type = %q, want text/x-shellscript; charset=utf-8", InstallScriptPath, got)
	}
	if got := rec.Header().Get("Content-Length"); got != fmt.Sprint(len(script)) {
		t.Fatalf("GET %s Content-Length = %q, want %d", InstallScriptPath, got, len(script))
	}
	if !bytes.Equal(rec.Body.Bytes(), script) {
		t.Fatalf("GET %s body does not match deploy/install.sh", InstallScriptPath)
	}
}
