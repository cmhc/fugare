package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
	"github.com/fugare/fugare/internal/update"
	"github.com/fugare/fugare/internal/version"
)

type fakeUpdateManager struct {
	status          update.Status
	statusRefreshes []bool
	startErr        error
	startCalls      int
}

func (f *fakeUpdateManager) Status(_ context.Context, refresh bool) update.Status {
	f.statusRefreshes = append(f.statusRefreshes, refresh)
	return f.status
}

func (f *fakeUpdateManager) StartApply(context.Context) error {
	f.startCalls++
	return f.startErr
}

func newUpdateTestHandler(t *testing.T, manager *fakeUpdateManager) (http.Handler, *store.Store) {
	t.Helper()
	h, st, _ := newUpdateTestHandlerWithDB(t, manager)
	return h, st
}

func newUpdateTestHandlerWithDB(t *testing.T, manager *fakeUpdateManager) (http.Handler, *store.Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "center.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("store.Close: %v", err)
		}
	})
	if _, err := application.NewAdminBootstrapService(st, nil).BootstrapAdmin(context.Background(), testAdminUser, testAdminPass, nil); err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	srv, err := New(newTestServices(st, nil), testAPIConfig(testStaticFS()))
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	var service UpdateService
	if manager != nil {
		service = application.NewUpdateService(manager, application.NewAuditService(st, nil), nil)
	}
	srv.RegisterUpdateAPI(service)
	return srv.Handler(), st, dbPath
}

func TestUpdateStatusRequiresSession(t *testing.T) {
	h, _ := newUpdateTestHandler(t, nil)
	rec := doRequest(t, h, http.MethodGet, "/api/update/status", nil, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/update/status status = %d, want 401", rec.Code)
	}
	rec = doRequest(t, h, http.MethodPost, "/api/update/apply", map[string]any{}, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /api/update/apply status = %d, want 401", rec.Code)
	}
}

func TestUpdateStatusReturnsServiceStatusAndRefreshFlag(t *testing.T) {
	fake := &fakeUpdateManager{status: update.Status{
		Configured: true,
		CheckResult: update.CheckResult{
			CurrentVersion:        "v1.0.0",
			LatestVersion:         "v2.0.0",
			Channel:               "latest",
			DownloadBase:          "https://dl.example.com/fugare",
			UpdateAvailable:       true,
			CenterUpdateAvailable: true,
			CTLUpdateAvailable:    true,
			CurrentCenterSHA256:   strings.Repeat("a", 64),
			LatestCenterSHA256:    strings.Repeat("b", 64),
			CheckedAt:             1234,
		},
		Applying: false,
	}}
	h, _ := newUpdateTestHandler(t, fake)
	cookie, _, _ := loginForTest(t, h)

	rec := doRequest(t, h, http.MethodGet, "/api/update/status", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var status update.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.CurrentVersion != "v1.0.0" || status.LatestVersion != "v2.0.0" || !status.UpdateAvailable || !status.Configured {
		t.Fatalf("status = %+v", status)
	}
	if len(fake.statusRefreshes) != 1 || fake.statusRefreshes[0] {
		t.Fatalf("refresh flags = %v, want [false]", fake.statusRefreshes)
	}

	rec = doRequest(t, h, http.MethodGet, "/api/update/status?refresh=1", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d", rec.Code)
	}
	if len(fake.statusRefreshes) != 2 || !fake.statusRefreshes[1] {
		t.Fatalf("refresh flags = %v, want second true", fake.statusRefreshes)
	}
}

func TestUpdateStatusNotConfigured(t *testing.T) {
	h, _ := newUpdateTestHandler(t, nil)
	cookie, _, _ := loginForTest(t, h)
	rec := doRequest(t, h, http.MethodGet, "/api/update/status", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var status update.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if status.Configured || status.CurrentVersion != version.String() {
		t.Fatalf("status = %+v, want unconfigured with current version", status)
	}
}

func TestUpdateApplyRequiresCSRFAndAudits(t *testing.T) {
	fake := &fakeUpdateManager{status: update.Status{
		Configured:  true,
		CheckResult: update.CheckResult{CurrentVersion: "v1.0.0", LatestVersion: "v2.0.0", Channel: "latest", UpdateAvailable: true},
	}}
	h, st := newUpdateTestHandler(t, fake)
	cookie, csrf, _ := loginForTest(t, h)

	// Missing CSRF token is rejected before starting the update.
	rec := doRequest(t, h, http.MethodPost, "/api/update/apply", map[string]any{}, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF status = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
	if decodeError(t, rec).Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("error = %+v, want CSRF_INVALID", decodeError(t, rec).Error)
	}
	if fake.startCalls != 0 {
		t.Fatalf("StartApply called without CSRF: %d", fake.startCalls)
	}

	rec = doRequest(t, h, http.MethodPost, "/api/update/apply", map[string]any{}, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST status = %d, want 202; body = %s", rec.Code, rec.Body.String())
	}
	var resp updateApplyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Status != "updating" || resp.TargetVersion != "v2.0.0" || resp.CurrentVersion != version.String() {
		t.Fatalf("response = %+v", resp)
	}
	if fake.startCalls != 1 {
		t.Fatalf("StartApply calls = %d, want 1", fake.startCalls)
	}
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{Action: audit.AuditActionUpdateApply})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("update audit entries = %d, want 1", len(entries))
	}
	if entries[0].Actor != testAdminUser || entries[0].TargetType != audit.AuditTargetSystem || !strings.Contains(entries[0].Detail, "v2.0.0") {
		t.Fatalf("audit entry = %+v", entries[0])
	}
	if entries[0].RemoteIP != "192.0.2.1" {
		t.Fatalf("audit remote ip = %q, want 192.0.2.1", entries[0].RemoteIP)
	}
}

func TestUpdateApplyAuditFailureStillAccepted(t *testing.T) {
	fake := &fakeUpdateManager{status: update.Status{
		Configured:  true,
		CheckResult: update.CheckResult{LatestVersion: "v2.0.0", Channel: "latest", UpdateAvailable: true},
	}}
	h, st, dbPath := newUpdateTestHandlerWithDB(t, fake)
	cookie, csrf, _ := loginForTest(t, h)

	restore := hideAuditLog(t, dbPath)
	rec := doRequest(t, h, http.MethodPost, "/api/update/apply", map[string]any{}, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf})
	restore()
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST with audit failure status = %d, want 202; body = %s", rec.Code, rec.Body.String())
	}
	if fake.startCalls != 1 {
		t.Fatalf("StartApply calls = %d, want 1", fake.startCalls)
	}
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{Action: audit.AuditActionUpdateApply})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("update audit entries = %d, want 0 after failed audit write", len(entries))
	}
}

func TestUpdateApplyErrorMapping(t *testing.T) {
	cases := []struct {
		name     string
		startErr error
		wantCode int
		wantBody string
	}{
		{"no update", update.ErrNoUpdate, http.StatusConflict, protocol.ErrCodeUpdateNotAvailable},
		{"in progress", update.ErrApplyInProgress, http.StatusConflict, protocol.ErrCodeUpdateInProgress},
		{"not configured", update.ErrNotConfigured, http.StatusConflict, protocol.ErrCodeUpdateNotAvailable},
		{"starter failure", errors.New("systemctl: unit not found"), http.StatusInternalServerError, protocol.ErrCodeUpdateFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeUpdateManager{status: update.Status{Configured: true}, startErr: tc.startErr}
			h, _ := newUpdateTestHandler(t, fake)
			cookie, csrf, _ := loginForTest(t, h)
			rec := doRequest(t, h, http.MethodPost, "/api/update/apply", map[string]any{}, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf})
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if env := decodeError(t, rec); env.Error.Code != tc.wantBody {
				t.Fatalf("error code = %q, want %q", env.Error.Code, tc.wantBody)
			}
		})
	}

	// Without an update service configured, POST reports no update available.
	h, _ := newUpdateTestHandler(t, nil)
	cookie, csrf, _ := loginForTest(t, h)
	rec := doRequest(t, h, http.MethodPost, "/api/update/apply", map[string]any{}, []*http.Cookie{cookie}, map[string]string{CSRFHeader: csrf})
	if rec.Code != http.StatusConflict || decodeError(t, rec).Error.Code != protocol.ErrCodeUpdateNotAvailable {
		t.Fatalf("unconfigured apply status = %d, body = %s", rec.Code, rec.Body.String())
	}
}
