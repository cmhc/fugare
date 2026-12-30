package application

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
	_ "modernc.org/sqlite"
)

func sqliteBusyError(t *testing.T) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "busy.db")
	setup, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open setup: %v", err)
	}
	defer setup.Close()
	if _, err := setup.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	locker, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open locker: %v", err)
	}
	defer locker.Close()
	locker.SetMaxOpenConns(1)
	if _, err := locker.Exec(`PRAGMA busy_timeout=0`); err != nil {
		t.Fatalf("locker busy_timeout: %v", err)
	}
	tx, err := locker.Begin()
	if err != nil {
		t.Fatalf("locker Begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO t (v) VALUES ('lock')`); err != nil {
		t.Fatalf("locker insert: %v", err)
	}

	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open other: %v", err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	if _, err := other.Exec(`PRAGMA busy_timeout=0`); err != nil {
		t.Fatalf("other busy_timeout: %v", err)
	}
	_, err = other.Exec(`INSERT INTO t (v) VALUES ('busy')`)
	if err == nil {
		t.Fatal("expected busy error from second writer")
	}
	if !store.IsBusy(err) {
		t.Fatalf("second writer error = %v, want SQLite busy", err)
	}
	return err
}

func TestMapStoreErrorKeepsInternalCodeForBusy(t *testing.T) {
	err := sqliteBusyError(t)
	mapped := mapStoreError(err)
	if got := apperr.Code(mapped); got != protocol.ErrCodeInternal {
		t.Fatalf("mapStoreError(busy) code = %q, want %q", got, protocol.ErrCodeInternal)
	}
	if !IsSQLiteBusy(mapped) {
		t.Fatal("mapStoreError(busy) no longer reports SQLite busy to transport callers")
	}
	if got := apperr.Code(mapDecisionCommandError("create decision", mapped)); got != protocol.ErrCodeSQLiteBusy {
		t.Fatalf("mapDecisionCommandError(busy) code = %q, want %q", got, protocol.ErrCodeSQLiteBusy)
	}
}
