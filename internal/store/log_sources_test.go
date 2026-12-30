package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func createV6ServerDB(t *testing.T, path string) {
	t.Helper()
	ctx := context.Background()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close v6 db: %v", err)
		}
	}()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin v6 tx: %v", err)
	}
	for _, m := range migrations {
		if m.version > 6 {
			continue
		}
		for _, stmt := range m.statements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("apply migration %d: %v", m.version, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=6`); err != nil {
		t.Fatalf("set user_version=6: %v", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO servers
		(id, hostname, version, os, arch, enforcer_mode, agent_token_hash, online, last_seen_at, queue_depth, active_bans, paused_rules, nginx_logs, nginx_logs_hash, agent_update_supported, created_at)
		VALUES ('old-server', 'old-host', '0.9.0', 'linux', 'amd64', 'memory', 'old-hash', 1, 1700000000000, 2, '["203.0.113.9"]', '["rule-1"]', '[{"path":"/var/log/nginx/access.log"}]', 'nginx-hash', 1, 1600000000000)`)
	if err != nil {
		t.Fatalf("insert v6 server: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit v6 db: %v", err)
	}
}

func TestServerLogSourcesMigrationFromV6(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v6.db")
	createV6ServerDB(t, path)

	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open v6 db: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	var version int
	if err := st.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		t.Fatalf("read user_version: %v", err)
	}
	wantVersion := migrations[len(migrations)-1].version
	if version != wantVersion {
		t.Fatalf("user_version = %d, want %d", version, wantVersion)
	}

	srv, err := st.GetServer(ctx, "old-server")
	if err != nil {
		t.Fatalf("GetServer after v6 upgrade: %v", err)
	}
	if srv.Hostname != "old-host" || srv.Version != "0.9.0" || !srv.AgentUpdateSupported ||
		!reflect.DeepEqual(srv.ActiveBans, []string{"203.0.113.9"}) ||
		!reflect.DeepEqual(srv.PausedRules, []string{"rule-1"}) || srv.NginxLogsHash != "nginx-hash" {
		t.Fatalf("existing v6 server fields changed by migration: %+v", srv)
	}
	if srv.LogSourcesSupported || srv.LogSourcesDesiredRevision != 0 ||
		srv.LogSourcesReportedManaged || srv.LogSourcesReportedRevision != 0 ||
		srv.LogSourcesReportedStatus != "" || srv.LogSourcesReportedErrorCode != "" ||
		srv.LogSourcesReportedError != "" {
		t.Fatalf("v7 scalar defaults not zero: %+v", srv)
	}
	if srv.LogSourcesDesired == nil || len(srv.LogSourcesDesired) != 0 {
		t.Fatalf("log_sources_desired = %#v, want empty non-nil slice", srv.LogSourcesDesired)
	}
	if srv.LogSourcesReportedSources == nil || len(srv.LogSourcesReportedSources) != 0 {
		t.Fatalf("log_sources_reported_sources = %#v, want empty non-nil slice", srv.LogSourcesReportedSources)
	}

	var desired, reported string
	if err := st.db.QueryRowContext(ctx,
		`SELECT log_sources_desired, log_sources_reported_sources FROM servers WHERE id = ?`, "old-server").
		Scan(&desired, &reported); err != nil {
		t.Fatalf("query migrated columns: %v", err)
	}
	if desired != "[]" || reported != "[]" {
		t.Fatalf("migrated JSON defaults = %q / %q, want [] / []", desired, reported)
	}
}

func TestServerLogSourcesDefaults(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	res := enrollTestServer(t, st, "fresh-host", "1.0.0")

	srv := res.Server
	if srv.LogSourcesDesired == nil || srv.LogSourcesReportedSources == nil {
		t.Fatalf("enrolled server log source slices must be non-nil: %#v / %#v", srv.LogSourcesDesired, srv.LogSourcesReportedSources)
	}
	got, err := st.GetServer(ctx, srv.ID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.LogSourcesSupported || got.LogSourcesDesiredRevision != 0 ||
		got.LogSourcesReportedManaged || got.LogSourcesReportedRevision != 0 ||
		got.LogSourcesReportedStatus != "" || got.LogSourcesReportedErrorCode != "" ||
		got.LogSourcesReportedError != "" {
		t.Fatalf("fresh server log source defaults = %+v", got)
	}
	if got.LogSourcesDesired == nil || len(got.LogSourcesDesired) != 0 ||
		got.LogSourcesReportedSources == nil || len(got.LogSourcesReportedSources) != 0 {
		t.Fatalf("fresh server arrays = %#v / %#v, want empty non-nil", got.LogSourcesDesired, got.LogSourcesReportedSources)
	}
}

func TestServerLogSourcesSaveRevision(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "log-sources.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	res := enrollTestServer(t, st, "save-host", "1.0.0")
	id := res.Server.ID

	// nil and empty slices both persist as an explicit empty JSON array.
	srv, err := st.SaveServerLogSources(ctx, id, nil)
	if err != nil {
		t.Fatalf("SaveServerLogSources nil: %v", err)
	}
	if srv.LogSourcesDesiredRevision != 1 {
		t.Fatalf("desired revision = %d, want 1", srv.LogSourcesDesiredRevision)
	}
	if srv.LogSourcesDesired == nil || len(srv.LogSourcesDesired) != 0 {
		t.Fatalf("desired after nil save = %#v, want empty non-nil", srv.LogSourcesDesired)
	}
	var desiredJSON string
	var desiredRev int64
	if err := st.db.QueryRowContext(ctx,
		`SELECT log_sources_desired, log_sources_desired_revision FROM servers WHERE id = ?`, id).
		Scan(&desiredJSON, &desiredRev); err != nil {
		t.Fatalf("query desired columns: %v", err)
	}
	if desiredJSON != "[]" || desiredRev != 1 {
		t.Fatalf("stored desired = %q rev=%d, want [] rev=1", desiredJSON, desiredRev)
	}

	sources := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"},
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/*.log", Exclude: []string{"/var/log/nginx/error.log"}},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}
	srv, err = st.SaveServerLogSources(ctx, id, sources)
	if err != nil {
		t.Fatalf("SaveServerLogSources sources: %v", err)
	}
	if srv.LogSourcesDesiredRevision != 2 || !reflect.DeepEqual(srv.LogSourcesDesired, sources) {
		t.Fatalf("saved server = rev %d desired %#v, want rev 2 %#v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sources)
	}
	// A subsequent update increments atomically from the persisted revision.
	srv, err = st.SaveServerLogSources(ctx, id, sources[:1])
	if err != nil {
		t.Fatalf("SaveServerLogSources second update: %v", err)
	}
	if srv.LogSourcesDesiredRevision != 3 || !reflect.DeepEqual(srv.LogSourcesDesired, sources[:1]) {
		t.Fatalf("second save = rev %d desired %#v, want rev 3 %#v", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired, sources[:1])
	}
	srv, err = st.SaveServerLogSources(ctx, id, []protocol.LogSource{})
	if err != nil {
		t.Fatalf("SaveServerLogSources clear: %v", err)
	}
	if srv.LogSourcesDesiredRevision != 4 || srv.LogSourcesDesired == nil || len(srv.LogSourcesDesired) != 0 {
		t.Fatalf("cleared save = rev %d desired %#v, want rev 4 empty non-nil", srv.LogSourcesDesiredRevision, srv.LogSourcesDesired)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT log_sources_desired FROM servers WHERE id = ?`, id).Scan(&desiredJSON); err != nil {
		t.Fatalf("query cleared desired: %v", err)
	}
	if desiredJSON != "[]" {
		t.Fatalf("cleared desired JSON = %q, want []", desiredJSON)
	}

	// Saved desired configuration survives reopening the database.
	if err := st.Close(); err != nil {
		t.Fatalf("Close before reopen: %v", err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatalf("reopen Open: %v", err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	got, err := st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after reopen: %v", err)
	}
	if got.LogSourcesDesiredRevision != 4 || got.LogSourcesDesired == nil || len(got.LogSourcesDesired) != 0 {
		t.Fatalf("reopened server = rev %d desired %#v, want rev 4 empty non-nil", got.LogSourcesDesiredRevision, got.LogSourcesDesired)
	}
	list, err := st.ListServers(ctx)
	if err != nil || len(list) != 1 || list[0].LogSourcesDesiredRevision != 4 {
		t.Fatalf("ListServers after reopen = %+v, %v", list, err)
	}
}

func TestServerLogSourcesValidation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	res := enrollTestServer(t, st, "validate-host", "1.0.0")
	id := res.Server.ID

	valid := []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log"}}
	if _, err := st.SaveServerLogSources(ctx, id, valid); err != nil {
		t.Fatalf("SaveServerLogSources valid: %v", err)
	}

	maxSources := make([]protocol.LogSource, protocol.MaxLogSources)
	for i := range maxSources {
		maxSources[i] = protocol.LogSource{Type: protocol.LogSourceTypeFile, Path: "/var/log/app-" + string(rune('a'+i%26)) + "-" + strings.Repeat("x", i) + ".log"}
	}
	invalid := []struct {
		name    string
		sources []protocol.LogSource
	}{
		{"outside whitelist", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/tmp/app.log"}}},
		{"root ssh key", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/root/.ssh/id_rsa", Format: "raw"}}},
		{"etc shadow", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/etc/shadow", Format: "raw"}}},
		{"relative path", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "var/log/app.log"}}},
		{"dotdot", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/../etc/passwd"}}},
		{"invalid glob", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/["}}},
		{"journald bad unit", []protocol.LogSource{{Type: protocol.LogSourceTypeJournald, Unit: "nginx;id"}}},
		{"duplicate file", []protocol.LogSource{
			{Type: protocol.LogSourceTypeFile, Path: "/var/log/a.log"},
			{Type: protocol.LogSourceTypeFile, Path: "/var/log/a.log"},
		}},
		{"duplicate journald", []protocol.LogSource{
			{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
			{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
		}},
		{"file with unit", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/a.log", Unit: "nginx.service"}}},
		{"invalid format", []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/a.log", Format: "xml"}}},
		{"too many sources", append(append([]protocol.LogSource{}, maxSources...), protocol.LogSource{Type: protocol.LogSourceTypeFile, Path: "/var/log/extra.log"})},
	}
	for _, tc := range invalid {
		if _, err := st.SaveServerLogSources(ctx, id, tc.sources); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
	got, err := st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(got.LogSourcesDesired, valid) {
		t.Fatalf("invalid saves changed desired config: rev=%d desired=%#v", got.LogSourcesDesiredRevision, got.LogSourcesDesired)
	}
	if _, err := st.SaveServerLogSources(ctx, "missing", valid); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("SaveServerLogSources missing error = %v, want sql.ErrNoRows", err)
	}
	if _, err := st.SaveServerLogSources(ctx, "", valid); err == nil {
		t.Fatal("SaveServerLogSources empty server id: expected error")
	}
}

func TestServerLogSourcesStateReporting(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	res := enrollTestServer(t, st, "report-host", "1.0.0")
	id := res.Server.ID

	desired := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"},
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}
	saved, err := st.SaveServerLogSources(ctx, id, desired)
	if err != nil {
		t.Fatalf("SaveServerLogSources: %v", err)
	}
	if saved.LogSourcesDesiredRevision != 1 {
		t.Fatalf("desired revision = %d, want 1", saved.LogSourcesDesiredRevision)
	}

	reportedSources := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/opt/app/app.log", Format: "auto"},
	}
	state := protocol.ReportState{
		Online:              true,
		Version:             "1.0.0",
		Hostname:            "report-host",
		EnforcerMode:        protocol.EnforcerMemory,
		LogSourcesSupported: true,
		LogSources: &protocol.LogSourcesStatus{
			Managed:  true,
			Revision: 1,
			Status:   protocol.LogSourcesStatusApplied,
			Sources:  reportedSources,
		},
	}
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState applied: %v", err)
	}
	got, err := st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after applied: %v", err)
	}
	if !got.LogSourcesSupported || got.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(got.LogSourcesDesired, desired) {
		t.Fatalf("desired config changed by status report: supported=%v rev=%d desired=%#v", got.LogSourcesSupported, got.LogSourcesDesiredRevision, got.LogSourcesDesired)
	}
	if !got.LogSourcesReportedManaged || got.LogSourcesReportedRevision != 1 ||
		got.LogSourcesReportedStatus != protocol.LogSourcesStatusApplied ||
		got.LogSourcesReportedErrorCode != "" || got.LogSourcesReportedError != "" ||
		!reflect.DeepEqual(got.LogSourcesReportedSources, reportedSources) {
		t.Fatalf("reported log sources state = %+v, want applied managed rev1 sources %#v", got, reportedSources)
	}

	// A failed apply attempt keeps managed=false with a non-zero revision and
	// persists the error details plus the still-effective sources.
	failedSources := []protocol.LogSource{{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"}}
	failed := state
	failed.LogSources = &protocol.LogSourcesStatus{
		Managed:   false,
		Revision:  2,
		Status:    protocol.LogSourcesStatusFailed,
		ErrorCode: protocol.ErrCodeValidationError,
		Error:     "invalid log source config",
		Sources:   failedSources,
	}
	if err := st.UpdateServerState(ctx, id, failed); err != nil {
		t.Fatalf("UpdateServerState failed managed=false: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after failed: %v", err)
	}
	if got.LogSourcesReportedManaged || got.LogSourcesReportedRevision != 2 ||
		got.LogSourcesReportedStatus != protocol.LogSourcesStatusFailed ||
		got.LogSourcesReportedErrorCode != protocol.ErrCodeValidationError ||
		got.LogSourcesReportedError != "invalid log source config" ||
		!reflect.DeepEqual(got.LogSourcesReportedSources, failedSources) {
		t.Fatalf("failed report state = %+v, want managed=false rev2 failed error and sources %#v", got, failedSources)
	}
	if got.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(got.LogSourcesDesired, desired) {
		t.Fatalf("desired config changed by failed report: rev=%d desired=%#v", got.LogSourcesDesiredRevision, got.LogSourcesDesired)
	}

	// Older agents omit log_sources_supported and log_sources entirely: the
	// capability bit updates while previously reported status is preserved.
	var oldState protocol.ReportState
	raw := `{"online":true,"version":"0.9.0","hostname":"report-host","enforcer_mode":"memory","active_bans":[],"paused_rules":[],"queue_depth":3}`
	if err := json.Unmarshal([]byte(raw), &oldState); err != nil {
		t.Fatalf("unmarshal old report_state: %v", err)
	}
	if err := st.UpdateServerState(ctx, id, oldState); err != nil {
		t.Fatalf("UpdateServerState old agent: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after old report_state: %v", err)
	}
	if got.LogSourcesSupported {
		t.Fatal("log_sources_supported should reflect old agent capability false")
	}
	if got.LogSourcesReportedManaged || got.LogSourcesReportedRevision != 2 ||
		got.LogSourcesReportedStatus != protocol.LogSourcesStatusFailed ||
		got.LogSourcesReportedErrorCode != protocol.ErrCodeValidationError ||
		got.LogSourcesReportedError != "invalid log source config" ||
		!reflect.DeepEqual(got.LogSourcesReportedSources, failedSources) {
		t.Fatalf("old report_state changed reported fields: %+v", got)
	}
	if got.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(got.LogSourcesDesired, desired) {
		t.Fatalf("old report_state changed desired fields: rev=%d desired=%#v", got.LogSourcesDesiredRevision, got.LogSourcesDesired)
	}

	// An applied local (unmanaged) status clears error fields and accepts
	// sources outside the managed whitelist; desired config stays untouched.
	local := protocol.ReportState{
		Online:              true,
		Version:             "1.0.0",
		Hostname:            "report-host",
		EnforcerMode:        protocol.EnforcerMemory,
		LogSourcesSupported: true,
		LogSources: &protocol.LogSourcesStatus{
			Managed:  false,
			Revision: 0,
			Status:   protocol.LogSourcesStatusApplied,
			Sources:  reportedSources,
		},
	}
	if err := st.UpdateServerState(ctx, id, local); err != nil {
		t.Fatalf("UpdateServerState local applied: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after local applied: %v", err)
	}
	if !got.LogSourcesSupported || got.LogSourcesReportedManaged || got.LogSourcesReportedRevision != 0 ||
		got.LogSourcesReportedStatus != protocol.LogSourcesStatusApplied ||
		got.LogSourcesReportedErrorCode != "" || got.LogSourcesReportedError != "" ||
		!reflect.DeepEqual(got.LogSourcesReportedSources, reportedSources) {
		t.Fatalf("local applied state = %+v, want applied unmanaged rev0 cleared errors", got)
	}
	if got.LogSourcesDesiredRevision != 1 || !reflect.DeepEqual(got.LogSourcesDesired, desired) {
		t.Fatalf("local applied status changed desired config: rev=%d desired=%#v", got.LogSourcesDesiredRevision, got.LogSourcesDesired)
	}
}

func TestServerLogSourcesEmptyArrayPersistence(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	res := enrollTestServer(t, st, "empty-host", "1.0.0")
	id := res.Server.ID

	state := protocol.ReportState{
		Online:              true,
		Version:             "1.0.0",
		Hostname:            "empty-host",
		EnforcerMode:        protocol.EnforcerMemory,
		LogSourcesSupported: true,
		LogSources: &protocol.LogSourcesStatus{
			Managed:  true,
			Revision: 1,
			Status:   protocol.LogSourcesStatusApplied,
			Sources:  []protocol.LogSource{},
		},
	}
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState empty sources: %v", err)
	}
	got, err := st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if got.LogSourcesReportedSources == nil || len(got.LogSourcesReportedSources) != 0 {
		t.Fatalf("reported sources = %#v, want empty non-nil", got.LogSourcesReportedSources)
	}
	var reportedJSON string
	if err := st.db.QueryRowContext(ctx, `SELECT log_sources_reported_sources FROM servers WHERE id = ?`, id).Scan(&reportedJSON); err != nil {
		t.Fatalf("query reported_sources: %v", err)
	}
	if reportedJSON != "[]" {
		t.Fatalf("reported sources JSON = %q, want []", reportedJSON)
	}

	// A nil sources slice in a non-nil status also normalizes to [].
	state.LogSources.Sources = nil
	if err := st.UpdateServerState(ctx, id, state); err != nil {
		t.Fatalf("UpdateServerState nil sources: %v", err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT log_sources_reported_sources FROM servers WHERE id = ?`, id).Scan(&reportedJSON); err != nil {
		t.Fatalf("query nil reported_sources: %v", err)
	}
	if reportedJSON != "[]" {
		t.Fatalf("nil reported sources JSON = %q, want []", reportedJSON)
	}

	// Even a legacy null value scans as an empty non-nil slice.
	if _, err := st.db.ExecContext(ctx,
		`UPDATE servers SET log_sources_desired = 'null', log_sources_reported_sources = 'null' WHERE id = ?`, id); err != nil {
		t.Fatalf("set null arrays: %v", err)
	}
	got, err = st.GetServer(ctx, id)
	if err != nil {
		t.Fatalf("GetServer after null arrays: %v", err)
	}
	if got.LogSourcesDesired == nil || len(got.LogSourcesDesired) != 0 ||
		got.LogSourcesReportedSources == nil || len(got.LogSourcesReportedSources) != 0 {
		t.Fatalf("null columns scanned as desired=%#v reported=%#v, want empty non-nil", got.LogSourcesDesired, got.LogSourcesReportedSources)
	}
}
