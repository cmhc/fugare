package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

func logSourcesLocalStatus() *protocol.LogSourcesStatus {
	return &protocol.LogSourcesStatus{
		Managed:  false,
		Revision: 0,
		Status:   protocol.LogSourcesStatusApplied,
		Sources: []protocol.LogSource{{
			Type: protocol.LogSourceTypeFile,
			Path: "/tmp/fugare-local.log",
		}},
	}
}

func logSourcesRouteSourcesA() []protocol.LogSource {
	return []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}
}

func logSourcesRouteSourcesB() []protocol.LogSource {
	return []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/www/wwwlogs/*.log", Format: "auto", Exclude: []string{"/www/wwwlogs/error.log"}},
	}
}

func reportLogSourcesRouteState(t *testing.T, st *store.Store, serverID, hostname string, online bool, status *protocol.LogSourcesStatus) {
	t.Helper()
	err := st.UpdateServerState(context.Background(), serverID, protocol.ReportState{
		Online:              online,
		Version:             "1.0.0",
		Hostname:            hostname,
		EnforcerMode:        protocol.EnforcerMemory,
		LogSourcesSupported: status != nil,
		LogSources:          status,
	})
	if err != nil {
		t.Fatalf("UpdateServerState(%s): %v", serverID, err)
	}
}

func enrollLogSourcesRouteServer(t *testing.T, st *store.Store, hostname string, online bool, status *protocol.LogSourcesStatus) string {
	t.Helper()
	ctx := context.Background()
	issued, err := st.CreateEnrollmentToken(ctx, testAdminUser, time.Hour)
	if err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	res, err := st.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token: issued.Token, Hostname: hostname, Version: "1.0.0", OS: "linux", Arch: "amd64",
	})
	if err != nil {
		t.Fatalf("ConsumeEnrollmentToken: %v", err)
	}
	if online {
		if err := st.UpdateServerHello(ctx, res.Server.ID, protocol.AgentHello{
			Hostname: hostname, Version: "1.0.0", OS: "linux", Arch: "amd64", EnforcerMode: protocol.EnforcerMemory,
		}); err != nil {
			t.Fatalf("UpdateServerHello: %v", err)
		}
	}
	reportLogSourcesRouteState(t, st, res.Server.ID, hostname, online, status)
	return res.Server.ID
}

func logSourcesRouteAuditEntries(t *testing.T, st *store.Store, serverID string) []store.AuditEntry {
	t.Helper()
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{
		TargetType: audit.AuditTargetServer,
		TargetID:   serverID,
		Limit:      store.MaxAuditLimit,
	})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	var out []store.AuditEntry
	for _, entry := range entries {
		if entry.Action == audit.AuditActionLogSourcesUpdate {
			out = append(out, entry)
		}
	}
	return out
}

func logSourcesRouteView(t *testing.T, h http.Handler, cookie *http.Cookie, serverID string) application.LogSourceView {
	t.Helper()
	rec := doRequest(t, h, http.MethodGet, "/api/servers/"+serverID+"/log-sources", nil, []*http.Cookie{cookie}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET log-sources status = %d, body = %s", rec.Code, rec.Body.String())
	}
	return decodeBusinessResponse[application.LogSourceView](t, rec)
}

func TestLogSourcesRouteAuthCSRFAndNotFound(t *testing.T) {
	h, _, fake := newBusinessTestHandler(t)

	if rec := doRequest(t, h, http.MethodGet, "/api/servers/srv-1/log-sources", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET log-sources status = %d, want 401", rec.Code)
	} else if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated GET error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}
	if rec := doRequest(t, h, http.MethodPut, "/api/servers/srv-1/log-sources", map[string]any{"sources": []protocol.LogSource{}}, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PUT log-sources status = %d, want 401", rec.Code)
	} else if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeUnauthenticated {
		t.Fatalf("unauthenticated PUT error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeUnauthenticated)
	}

	cookie, csrf, _ := loginForTest(t, h)

	noCSRF := doRequest(t, h, http.MethodPut, "/api/servers/srv-1/log-sources", map[string]any{"sources": logSourcesRouteSourcesA()}, []*http.Cookie{cookie}, nil)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("PUT log-sources without CSRF status = %d, want 403", noCSRF.Code)
	}
	if errResp := decodeError(t, noCSRF); errResp.Error.Code != protocol.ErrCodeCSRFInvalid {
		t.Fatalf("missing CSRF error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeCSRFInvalid)
	}
	if got := fake.logSourcesPublishIDs(); len(got) != 0 {
		t.Fatalf("PublishLogSources calls after CSRF rejection = %v, want none", got)
	}

	missingGET := doRequest(t, h, http.MethodGet, "/api/servers/missing-server/log-sources", nil, []*http.Cookie{cookie}, nil)
	if missingGET.Code != http.StatusNotFound {
		t.Fatalf("GET missing server log-sources status = %d, want 404", missingGET.Code)
	}
	if errResp := decodeError(t, missingGET); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("GET missing server error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}

	missingPUT := doRequest(t, h, http.MethodPut, "/api/servers/missing-server/log-sources", map[string]any{"sources": logSourcesRouteSourcesA()}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if missingPUT.Code != http.StatusNotFound {
		t.Fatalf("PUT missing server log-sources status = %d, want 404", missingPUT.Code)
	}
	if errResp := decodeError(t, missingPUT); errResp.Error.Code != protocol.ErrCodeNotFound {
		t.Fatalf("PUT missing server error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeNotFound)
	}
	if got := fake.logSourcesPublishIDs(); len(got) != 0 {
		t.Fatalf("PublishLogSources calls after missing server = %v, want none", got)
	}
}

func TestLogSourcesRouteOldAgentRejected(t *testing.T) {
	h, st, fake := newBusinessTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	serverID := enrollLogSourcesRouteServer(t, st, "old-agent", true, nil)

	before := logSourcesRouteView(t, h, cookie, serverID)
	if before.ServerID != serverID || before.Supported || !before.Online || before.State != application.LogSourceStateUnsupported ||
		before.DesiredRevision != 0 || len(before.DesiredSources) != 0 || before.EffectiveManaged || len(before.EffectiveSources) != 0 {
		t.Fatalf("old agent GET view = %+v", before)
	}

	rec := doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources", map[string]any{"sources": logSourcesRouteSourcesA()}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusConflict {
		t.Fatalf("old agent PUT status = %d, want 409; body = %s", rec.Code, rec.Body.String())
	}
	if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeLogSourcesUnsupported {
		t.Fatalf("old agent PUT error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeLogSourcesUnsupported)
	}

	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 0 || len(stored.LogSourcesDesired) != 0 {
		t.Fatalf("old agent server desired = rev %d %+v, want unchanged empty", stored.LogSourcesDesiredRevision, stored.LogSourcesDesired)
	}
	if entries := logSourcesRouteAuditEntries(t, st, serverID); len(entries) != 0 {
		t.Fatalf("old agent audit entries = %+v, want none", entries)
	}
	if got := fake.logSourcesPublishIDs(); len(got) != 0 {
		t.Fatalf("old agent PublishLogSources calls = %v, want none", got)
	}
}

func TestLogSourcesRouteValidation(t *testing.T) {
	h, st, fake := newBusinessTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	serverID := enrollLogSourcesRouteServer(t, st, "validating", true, logSourcesLocalStatus())

	cases := map[string]map[string]any{
		"outside whitelist": {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/tmp/not-allowed.log"}}},
		"root ssh key":      {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/root/.ssh/id_rsa", Format: "raw"}}},
		"etc shadow":        {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/etc/shadow", Format: "raw"}}},
		"parent segment":    {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/../etc/passwd"}}},
		"relative path":     {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "var/log/nginx/access.log"}}},
		"control character": {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log\n"}}},
		"bad format":        {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "json"}}},
		"exclude non-glob":  {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Exclude: []string{"*.gz"}}}},
		"bad exclude":       {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/etc/passwd"}}}},
		"bad unit":          {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeJournald, Unit: "nginx;rm -rf"}}},
		"bad type":          {"sources": []protocol.LogSource{{Type: "socket", Path: "/var/log/x.log"}}},
		"duplicate source":  {"sources": []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/a.log"}, {Type: protocol.LogSourceTypeFile, Path: "/var/log/a.log"}}},
		"missing sources":   {},
		"null sources":      {"sources": nil},
	}
	for name, body := range cases {
		rec := doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources", body, []*http.Cookie{cookie}, csrfHeaders(csrf))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400; body = %s", name, rec.Code, rec.Body.String())
		}
		if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeValidationError {
			t.Fatalf("%s: error code = %q, want %q", name, errResp.Error.Code, protocol.ErrCodeValidationError)
		}
	}

	// Malformed bodies are validation errors too.
	rec := doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources", nil, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty body status = %d, want 400", rec.Code)
	}
	if errResp := decodeError(t, rec); errResp.Error.Code != protocol.ErrCodeValidationError {
		t.Fatalf("empty body error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeValidationError)
	}

	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 0 || len(stored.LogSourcesDesired) != 0 {
		t.Fatalf("rejected saves changed desired = rev %d %+v", stored.LogSourcesDesiredRevision, stored.LogSourcesDesired)
	}
	if entries := logSourcesRouteAuditEntries(t, st, serverID); len(entries) != 0 {
		t.Fatalf("rejected saves wrote audit entries: %+v", entries)
	}
	if got := fake.logSourcesPublishIDs(); len(got) != 0 {
		t.Fatalf("rejected saves called PublishLogSources: %v", got)
	}
}

func TestLogSourcesRouteSaveAuditAndPublish(t *testing.T) {
	h, st, fake := newBusinessTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	serverID := enrollLogSourcesRouteServer(t, st, "save-server", true, logSourcesLocalStatus())

	before := logSourcesRouteView(t, h, cookie, serverID)
	if !before.Supported || !before.Online || before.State != application.LogSourceStateUnmanaged ||
		before.DesiredRevision != 0 || before.EffectiveManaged ||
		!reflect.DeepEqual(before.EffectiveSources, logSourcesLocalStatus().Sources) {
		t.Fatalf("initial GET view = %+v", before)
	}

	sourcesA := logSourcesRouteSourcesA()
	rec := doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources", map[string]any{"sources": sourcesA}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT log-sources status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw view: %v", err)
	}
	for _, key := range []string{
		"server_id", "supported", "online", "state", "desired_revision", "desired_sources",
		"reported_revision", "reported_status", "error_code", "error", "effective_managed", "effective_sources",
	} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("PUT view missing key %q: %s", key, rec.Body.String())
		}
	}
	if len(raw) != 12 {
		t.Fatalf("PUT view keys = %d, want 12: %s", len(raw), rec.Body.String())
	}
	saved := decodeBusinessResponse[application.LogSourceView](t, rec)
	if saved.ServerID != serverID || !saved.Supported || !saved.Online || saved.State != application.LogSourceStatePending ||
		saved.DesiredRevision != 1 || !reflect.DeepEqual(saved.DesiredSources, sourcesA) ||
		saved.ReportedRevision != 0 || saved.ReportedStatus != protocol.LogSourcesStatusApplied ||
		saved.EffectiveManaged != false || !reflect.DeepEqual(saved.EffectiveSources, logSourcesLocalStatus().Sources) ||
		saved.ErrorCode != "" || saved.Error != "" {
		t.Fatalf("saved view = %+v", saved)
	}
	if got := fake.logSourcesPublishIDs(); !reflect.DeepEqual(got, []string{serverID}) {
		t.Fatalf("PublishLogSources calls = %v, want [%s]", got, serverID)
	}

	entries := logSourcesRouteAuditEntries(t, st, serverID)
	if len(entries) != 1 || entries[0].Actor != testAdminUser || entries[0].RemoteIP != "192.0.2.1" ||
		entries[0].TargetType != audit.AuditTargetServer ||
		entries[0].TargetID != serverID || entries[0].Detail != "revision=1 sources=2" {
		t.Fatalf("audit entries after first save = %+v", entries)
	}

	// A second save increments revision, audits, and publishes again.
	sourcesB := logSourcesRouteSourcesB()
	rec = doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources", map[string]any{"sources": sourcesB}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusOK {
		t.Fatalf("second PUT status = %d, body = %s", rec.Code, rec.Body.String())
	}
	saved = decodeBusinessResponse[application.LogSourceView](t, rec)
	if saved.DesiredRevision != 2 || !reflect.DeepEqual(saved.DesiredSources, sourcesB) || saved.State != application.LogSourceStatePending {
		t.Fatalf("second saved view = %+v", saved)
	}
	entries = logSourcesRouteAuditEntries(t, st, serverID)
	if len(entries) != 2 {
		t.Fatalf("audit entries after second save = %+v, want 2", entries)
	}
	details := map[string]bool{}
	for _, entry := range entries {
		if entry.Actor != testAdminUser || entry.RemoteIP != "192.0.2.1" ||
			entry.TargetType != audit.AuditTargetServer || entry.TargetID != serverID {
			t.Fatalf("unexpected audit entry = %+v", entry)
		}
		details[entry.Detail] = true
	}
	if !details["revision=1 sources=2"] || !details["revision=2 sources=1"] {
		t.Fatalf("audit details = %v, want revision=1 sources=2 and revision=2 sources=1", details)
	}

	// An empty array is valid and stops all managed sources while bumping revision.
	rec = doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources", map[string]any{"sources": []protocol.LogSource{}}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusOK {
		t.Fatalf("empty PUT status = %d, body = %s", rec.Code, rec.Body.String())
	}
	cleared := decodeBusinessResponse[application.LogSourceView](t, rec)
	if cleared.DesiredRevision != 3 || cleared.DesiredSources == nil || len(cleared.DesiredSources) != 0 ||
		cleared.State != application.LogSourceStatePending {
		t.Fatalf("cleared view = %+v", cleared)
	}
	entries = logSourcesRouteAuditEntries(t, st, serverID)
	if len(entries) != 3 {
		t.Fatalf("audit entries after clear = %d, want 3", len(entries))
	}
	foundClearAudit := false
	for _, entry := range entries {
		if entry.Detail == "revision=3 sources=0" {
			foundClearAudit = true
		}
	}
	if !foundClearAudit {
		t.Fatalf("audit entries after clear = %+v, want revision=3 sources=0", entries)
	}

	// GET returns the same view after the saves.
	after := logSourcesRouteView(t, h, cookie, serverID)
	if !reflect.DeepEqual(after, cleared) {
		t.Fatalf("GET after saves = %+v, want %+v", after, cleared)
	}
	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 3 || stored.LogSourcesDesired == nil || len(stored.LogSourcesDesired) != 0 {
		t.Fatalf("stored server after saves = rev %d %+v", stored.LogSourcesDesiredRevision, stored.LogSourcesDesired)
	}
	if got := fake.logSourcesPublishIDs(); len(got) != 3 {
		t.Fatalf("PublishLogSources calls = %v, want 3", got)
	}
	for _, id := range fake.logSourcesPublishIDs() {
		if id != serverID {
			t.Fatalf("PublishLogSources called with %q, want %q", id, serverID)
		}
	}
}

func TestLogSourcesRoutePublishFailureAndAuditRollback(t *testing.T) {
	h, st, fake, dbPath := newBusinessTestHandlerWithDB(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	serverID := enrollLogSourcesRouteServer(t, st, "publish-fail-server", true, logSourcesLocalStatus())
	sourcesA := logSourcesRouteSourcesA()

	// A publish failure is logged and still returns success with the saved
	// desired log sources and audit persisted.
	fake.mu.Lock()
	fake.publishLogSourcesErr = errors.New("publish log sources exploded")
	fake.mu.Unlock()

	rec := doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources",
		map[string]any{"sources": sourcesA}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT log-sources with publish failure status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	view := decodeBusinessResponse[application.LogSourceView](t, rec)
	if view.DesiredRevision != 1 || !reflect.DeepEqual(view.DesiredSources, sourcesA) {
		t.Fatalf("PUT view with publish failure = %+v", view)
	}
	if got := fake.logSourcesPublishIDs(); !reflect.DeepEqual(got, []string{serverID}) {
		t.Fatalf("PublishLogSources calls = %v, want [%s]", got, serverID)
	}
	stored, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer after publish failure: %v", err)
	}
	if stored.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(stored.LogSourcesDesired, sourcesA) {
		t.Fatalf("stored log sources after publish failure = rev %d %+v", stored.LogSourcesDesiredRevision, stored.LogSourcesDesired)
	}
	entries := logSourcesRouteAuditEntries(t, st, serverID)
	if len(entries) != 1 || entries[0].Actor != testAdminUser || entries[0].RemoteIP != "192.0.2.1" ||
		entries[0].TargetType != audit.AuditTargetServer || entries[0].TargetID != serverID ||
		entries[0].Detail != "revision=1 sources=2" {
		t.Fatalf("log_sources.update audit after publish failure = %+v", entries)
	}

	// An audit failure returns 500 and rolls the server log sources back
	// without publishing.
	sourcesB := logSourcesRouteSourcesB()
	restore := hideAuditLog(t, dbPath)
	failRec := doRequest(t, h, http.MethodPut, "/api/servers/"+serverID+"/log-sources",
		map[string]any{"sources": sourcesB}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	restore()
	if failRec.Code != http.StatusInternalServerError {
		t.Fatalf("PUT log-sources with audit failure status = %d, want 500; body = %s", failRec.Code, failRec.Body.String())
	}
	if errResp := decodeError(t, failRec); errResp.Error.Code != protocol.ErrCodeInternal {
		t.Fatalf("PUT log-sources audit failure error code = %q, want %q", errResp.Error.Code, protocol.ErrCodeInternal)
	}
	if got := fake.logSourcesPublishIDs(); !reflect.DeepEqual(got, []string{serverID}) {
		t.Fatalf("PublishLogSources calls after audit failure = %v, want [%s]", got, serverID)
	}
	storedAfter, err := st.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer after audit failure: %v", err)
	}
	if storedAfter.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(storedAfter.LogSourcesDesired, sourcesA) {
		t.Fatalf("stored log sources after audit failure = rev %d %+v, want rollback to revision 1 sources A",
			storedAfter.LogSourcesDesiredRevision, storedAfter.LogSourcesDesired)
	}
	entriesAfter := logSourcesRouteAuditEntries(t, st, serverID)
	if len(entriesAfter) != 1 {
		t.Fatalf("log_sources.update audit after audit failure = %+v, want 1", entriesAfter)
	}
}

func TestLogSourcesRouteStateMatrix(t *testing.T) {
	h, st, fake := newBusinessTestHandler(t)
	cookie, csrf, _ := loginForTest(t, h)
	ctx := context.Background()

	// unsupported: old agent capability bit is false.
	unsupportedID := enrollLogSourcesRouteServer(t, st, "unsupported", true, nil)

	// unmanaged: supported but no desired revision has ever been saved.
	unmanagedID := enrollLogSourcesRouteServer(t, st, "unmanaged", true, logSourcesLocalStatus())

	// pending online: desired rev1 saved, agent reported a newer revision that
	// does not match the desired revision.
	pendingOnlineID := enrollLogSourcesRouteServer(t, st, "pending-online", true, logSourcesLocalStatus())
	// pending offline: desired rev1 saved while the agent is offline.
	pendingOfflineID := enrollLogSourcesRouteServer(t, st, "pending-offline", false, logSourcesLocalStatus())
	for _, id := range []string{pendingOnlineID, pendingOfflineID} {
		if _, err := st.SaveServerLogSources(ctx, id, logSourcesRouteSourcesA()); err != nil {
			t.Fatalf("SaveServerLogSources(%s): %v", id, err)
		}
	}
	reportLogSourcesRouteState(t, st, pendingOnlineID, "pending-online", true, &protocol.LogSourcesStatus{
		Managed:  true,
		Revision: 2,
		Status:   protocol.LogSourcesStatusApplied,
		Sources:  logSourcesRouteSourcesA(),
	})

	// applied: desired rev1 matched by reported applied rev1 with managed=true.
	appliedID := enrollLogSourcesRouteServer(t, st, "applied", true, logSourcesLocalStatus())
	if _, err := st.SaveServerLogSources(ctx, appliedID, logSourcesRouteSourcesA()); err != nil {
		t.Fatalf("SaveServerLogSources(applied): %v", err)
	}
	reportLogSourcesRouteState(t, st, appliedID, "applied", true, &protocol.LogSourcesStatus{
		Managed:  true,
		Revision: 1,
		Status:   protocol.LogSourcesStatusApplied,
		Sources:  logSourcesRouteSourcesA(),
	})

	// failed on first managed apply: reported failed rev1 with managed=false
	// still shows failed.
	failedFirstID := enrollLogSourcesRouteServer(t, st, "failed-first", true, logSourcesLocalStatus())
	if _, err := st.SaveServerLogSources(ctx, failedFirstID, logSourcesRouteSourcesA()); err != nil {
		t.Fatalf("SaveServerLogSources(failed-first): %v", err)
	}
	reportLogSourcesRouteState(t, st, failedFirstID, "failed-first", true, &protocol.LogSourcesStatus{
		Managed:   false,
		Revision:  1,
		Status:    protocol.LogSourcesStatusFailed,
		ErrorCode: protocol.ErrCodeValidationError,
		Error:     "invalid managed source",
		Sources:   logSourcesLocalStatus().Sources,
	})

	// failed on a second modification: reported failed rev2 with managed=true
	// (the previous managed sources are still effective) shows failed.
	failedSecondID := enrollLogSourcesRouteServer(t, st, "failed-second", true, logSourcesLocalStatus())
	if _, err := st.SaveServerLogSources(ctx, failedSecondID, logSourcesRouteSourcesA()); err != nil {
		t.Fatalf("SaveServerLogSources(failed-second rev1): %v", err)
	}
	reportLogSourcesRouteState(t, st, failedSecondID, "failed-second", true, &protocol.LogSourcesStatus{
		Managed:  true,
		Revision: 1,
		Status:   protocol.LogSourcesStatusApplied,
		Sources:  logSourcesRouteSourcesA(),
	})
	if _, err := st.SaveServerLogSources(ctx, failedSecondID, logSourcesRouteSourcesB()); err != nil {
		t.Fatalf("SaveServerLogSources(failed-second rev2): %v", err)
	}
	reportLogSourcesRouteState(t, st, failedSecondID, "failed-second", true, &protocol.LogSourcesStatus{
		Managed:   true,
		Revision:  2,
		Status:    protocol.LogSourcesStatusFailed,
		ErrorCode: protocol.ErrCodeValidationError,
		Error:     "second apply failed",
		Sources:   logSourcesRouteSourcesA(),
	})

	// failed report with a stale revision is pending, not failed.
	staleFailedID := enrollLogSourcesRouteServer(t, st, "stale-failed", true, logSourcesLocalStatus())
	if _, err := st.SaveServerLogSources(ctx, staleFailedID, logSourcesRouteSourcesA()); err != nil {
		t.Fatalf("SaveServerLogSources(stale-failed rev1): %v", err)
	}
	if _, err := st.SaveServerLogSources(ctx, staleFailedID, logSourcesRouteSourcesB()); err != nil {
		t.Fatalf("SaveServerLogSources(stale-failed rev2): %v", err)
	}
	reportLogSourcesRouteState(t, st, staleFailedID, "stale-failed", true, &protocol.LogSourcesStatus{
		Managed:   true,
		Revision:  1,
		Status:    protocol.LogSourcesStatusFailed,
		ErrorCode: protocol.ErrCodeValidationError,
		Error:     "older revision failed",
		Sources:   logSourcesRouteSourcesA(),
	})

	unsupported := logSourcesRouteView(t, h, cookie, unsupportedID)
	if unsupported.State != application.LogSourceStateUnsupported || unsupported.Supported || !unsupported.Online {
		t.Fatalf("unsupported view = %+v", unsupported)
	}

	unmanaged := logSourcesRouteView(t, h, cookie, unmanagedID)
	if unmanaged.State != application.LogSourceStateUnmanaged || !unmanaged.Supported || !unmanaged.Online ||
		unmanaged.DesiredRevision != 0 || unmanaged.EffectiveManaged ||
		!reflect.DeepEqual(unmanaged.EffectiveSources, logSourcesLocalStatus().Sources) {
		t.Fatalf("unmanaged view = %+v", unmanaged)
	}

	pendingOnline := logSourcesRouteView(t, h, cookie, pendingOnlineID)
	if pendingOnline.State != application.LogSourceStatePending || !pendingOnline.Online ||
		pendingOnline.DesiredRevision != 1 || pendingOnline.ReportedRevision != 2 ||
		!pendingOnline.EffectiveManaged {
		t.Fatalf("pending online view = %+v", pendingOnline)
	}

	pendingOffline := logSourcesRouteView(t, h, cookie, pendingOfflineID)
	if pendingOffline.State != application.LogSourceStatePending || pendingOffline.Online ||
		pendingOffline.DesiredRevision != 1 || pendingOffline.ReportedRevision != 0 ||
		pendingOffline.EffectiveManaged {
		t.Fatalf("pending offline view = %+v", pendingOffline)
	}

	// A PUT to an offline supported server still saves and triggers publish; the
	// view reports online=false and pending.
	offlinePut := doRequest(t, h, http.MethodPut, "/api/servers/"+pendingOfflineID+"/log-sources", map[string]any{"sources": logSourcesRouteSourcesB()}, []*http.Cookie{cookie}, csrfHeaders(csrf))
	if offlinePut.Code != http.StatusOK {
		t.Fatalf("offline PUT status = %d, body = %s", offlinePut.Code, offlinePut.Body.String())
	}
	offlinePutView := decodeBusinessResponse[application.LogSourceView](t, offlinePut)
	if offlinePutView.Online || offlinePutView.State != application.LogSourceStatePending || offlinePutView.DesiredRevision != 2 {
		t.Fatalf("offline PUT view = %+v", offlinePutView)
	}
	published := fake.logSourcesPublishIDs()
	if len(published) != 1 || published[0] != pendingOfflineID {
		t.Fatalf("PublishLogSources calls after offline PUT = %v, want [%s]", published, pendingOfflineID)
	}

	applied := logSourcesRouteView(t, h, cookie, appliedID)
	if applied.State != application.LogSourceStateApplied || !applied.Supported || !applied.Online ||
		applied.DesiredRevision != 1 || applied.ReportedRevision != 1 ||
		applied.ReportedStatus != protocol.LogSourcesStatusApplied ||
		!applied.EffectiveManaged || !reflect.DeepEqual(applied.EffectiveSources, logSourcesRouteSourcesA()) {
		t.Fatalf("applied view = %+v", applied)
	}

	failedFirst := logSourcesRouteView(t, h, cookie, failedFirstID)
	if failedFirst.State != application.LogSourceStateFailed || failedFirst.DesiredRevision != 1 ||
		failedFirst.ReportedRevision != 1 || failedFirst.ReportedStatus != protocol.LogSourcesStatusFailed ||
		failedFirst.ErrorCode != protocol.ErrCodeValidationError || failedFirst.Error != "invalid managed source" ||
		failedFirst.EffectiveManaged || !reflect.DeepEqual(failedFirst.EffectiveSources, logSourcesLocalStatus().Sources) {
		t.Fatalf("failed-first view = %+v", failedFirst)
	}

	failedSecond := logSourcesRouteView(t, h, cookie, failedSecondID)
	if failedSecond.State != application.LogSourceStateFailed || failedSecond.DesiredRevision != 2 ||
		failedSecond.ReportedRevision != 2 || failedSecond.ReportedStatus != protocol.LogSourcesStatusFailed ||
		failedSecond.ErrorCode != protocol.ErrCodeValidationError || failedSecond.Error != "second apply failed" ||
		!failedSecond.EffectiveManaged || !reflect.DeepEqual(failedSecond.EffectiveSources, logSourcesRouteSourcesA()) {
		t.Fatalf("failed-second view = %+v", failedSecond)
	}

	staleFailed := logSourcesRouteView(t, h, cookie, staleFailedID)
	if staleFailed.State != application.LogSourceStatePending || staleFailed.DesiredRevision != 2 ||
		staleFailed.ReportedRevision != 1 || staleFailed.ReportedStatus != protocol.LogSourcesStatusFailed {
		t.Fatalf("stale failed view = %+v", staleFailed)
	}
}
