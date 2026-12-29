package store

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteEngineVersionConstantsMatchWASMRuntime(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "engine-check.db")
	st, err := Open(ctx, Config{Path: dbPath})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	var gotSQLiteVer string
	if err := st.reader.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&gotSQLiteVer); err != nil {
		t.Fatalf("SELECT sqlite_version(): %v", err)
	}
	if gotSQLiteVer != SQLiteEngineVersion {
		t.Fatalf("SQLiteEngineVersion constant = %q, live WASM sqlite_version() = %q", SQLiteEngineVersion, gotSQLiteVer)
	}

	gotVecVer, err := st.VecVersion(ctx)
	if err != nil {
		t.Fatalf("VecVersion: %v", err)
	}
	if gotVecVer != SQLiteVecVersion {
		t.Fatalf("SQLiteVecVersion constant = %q, live WASM vec_version() = %q", SQLiteVecVersion, gotVecVer)
	}
}

func TestProbeSchemaReadOnly_ZeroSideEffectsAndForwardSkew(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	// 1. Missing directory + file: must NOT create directory or file.
	missingDir := filepath.Join(root, "never-created")
	missingDB := filepath.Join(missingDir, "store.db")
	pMissing := ProbeSchemaReadOnly(ctx, missingDB)
	if pMissing.Status != DBStatusNotInitialized || pMissing.SchemaVersion != nil {
		t.Fatalf("missing DB probe = %+v, want status=%q nil version", pMissing, DBStatusNotInitialized)
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ProbeSchemaReadOnly must not create parent dir %q", missingDir)
	}

	// 2. Empty 0-byte file.
	emptyDB := filepath.Join(root, "empty.db")
	if err := os.WriteFile(emptyDB, nil, 0o600); err != nil {
		t.Fatalf("write empty db: %v", err)
	}
	pEmpty := ProbeSchemaReadOnly(ctx, emptyDB)
	if pEmpty.Status != DBStatusEmpty {
		t.Fatalf("empty DB probe = %+v, want status=%q", pEmpty, DBStatusEmpty)
	}

	// 3. Corrupt non-SQLite file -> unreadable (exit-0 safe).
	corruptDB := filepath.Join(root, "corrupt.db")
	if err := os.WriteFile(corruptDB, []byte("not an sqlite3 header at all!"), 0o600); err != nil {
		t.Fatalf("write corrupt db: %v", err)
	}
	pCorrupt := ProbeSchemaReadOnly(ctx, corruptDB)
	if pCorrupt.Status != DBStatusUnreadable {
		t.Fatalf("corrupt DB probe = %+v, want status=%q", pCorrupt, DBStatusUnreadable)
	}

	// 4. Cleanly closed DB on read-only 0555 directory / 0444 file -> direct 100-byte header read
	// creating ZERO -wal or -shm files!
	roDir := filepath.Join(root, "readonly-store")
	roDB := filepath.Join(roDir, "store.db")
	st, err := Open(ctx, Config{Path: roDB})
	if err != nil {
		t.Fatalf("Open(roDB): %v", err)
	}
	if _, err := st.writer.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("wal_checkpoint: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close(roDB): %v", err)
	}
	_ = os.Remove(roDB + "-wal")
	_ = os.Remove(roDB + "-shm")

	if err := os.Chmod(roDB, 0o444); err != nil {
		t.Fatalf("chmod 0444 roDB: %v", err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatalf("chmod 0555 roDir: %v", err)
	}
	defer func() {
		_ = os.Chmod(roDir, 0o700)
		_ = os.Chmod(roDB, 0o600)
	}()

	pHeader := ProbeSchemaReadOnly(ctx, roDB)
	if pHeader.Status != DBStatusOK || pHeader.ProbeSource != ProbeSourceSQLiteHeader {
		t.Fatalf("read-only header probe = %+v, want ok via sqlite_header", pHeader)
	}
	if pHeader.SchemaVersion == nil || *pHeader.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("header schema_version = %v, want %d", pHeader.SchemaVersion, CurrentSchemaVersion)
	}
	if _, err := os.Stat(roDB + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("header probe unexpectedly created -wal file in read-only directory")
	}
	if _, err := os.Stat(roDB + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("header probe unexpectedly created -shm file in read-only directory")
	}

	// 5. Live uncheckpointed -wal with bumped user_version=7 -> falls back to sqlite_ro and reports forward_skew.
	walDB := filepath.Join(root, "live-wal", "store.db")
	stWal, err := Open(ctx, Config{Path: walDB})
	if err != nil {
		t.Fatalf("Open(walDB): %v", err)
	}
	defer stWal.Close()
	if _, err := stWal.writer.ExecContext(ctx, `PRAGMA wal_autocheckpoint = 0`); err != nil {
		t.Fatalf("disable autocheckpoint: %v", err)
	}
	if _, err := stWal.writer.ExecContext(ctx, `PRAGMA user_version = 7`); err != nil {
		t.Fatalf("bump user_version in WAL: %v", err)
	}
	if walFi, err := os.Stat(walDB + "-wal"); err != nil || walFi.Size() == 0 {
		t.Fatalf("expected non-empty -wal file, stat err=%v", err)
	}
	pWal := ProbeSchemaReadOnly(ctx, walDB)
	if pWal.ProbeSource != ProbeSourceSQLiteRO || pWal.Status != DBStatusForwardSkew {
		t.Fatalf("live WAL probe = %+v, want forward_skew via sqlite_ro", pWal)
	}
	if pWal.SchemaVersion == nil || *pWal.SchemaVersion != 7 {
		t.Fatalf("live WAL schema_version = %v, want 7", pWal.SchemaVersion)
	}

	// 6. Forward-skew guard in store.Open: binary MUST fail closed with ErrSchemaForwardSkew on v99,
	// while ProbeSchemaReadOnly reports forward_skew cleanly without error!
	skewDB := filepath.Join(root, "skew", "store.db")
	stSkew, err := Open(ctx, Config{Path: skewDB})
	if err != nil {
		t.Fatalf("Open(skewDB): %v", err)
	}
	if _, err := stSkew.writer.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatalf("checkpoint skewDB: %v", err)
	}
	if err := stSkew.Close(); err != nil {
		t.Fatalf("Close(skewDB): %v", err)
	}
	_ = os.Remove(skewDB + "-wal")

	// Stamp user_version = 99 directly at SQLite header offset 60..64.
	rawSkew, err := os.ReadFile(skewDB)
	if err != nil {
		t.Fatalf("ReadFile(skewDB): %v", err)
	}
	binary.BigEndian.PutUint32(rawSkew[60:64], 99)
	if err := os.WriteFile(skewDB, rawSkew, 0o600); err != nil {
		t.Fatalf("WriteFile(skewDB): %v", err)
	}

	if _, err := Open(ctx, Config{Path: skewDB}); !errors.Is(err, ErrSchemaForwardSkew) {
		t.Fatalf("expected store.Open on user_version=99 to fail with ErrSchemaForwardSkew, got: %v", err)
	}
	pSkew := ProbeSchemaReadOnly(ctx, skewDB)
	if pSkew.Status != DBStatusForwardSkew || pSkew.SchemaVersion == nil || *pSkew.SchemaVersion != 99 {
		t.Fatalf("expected ProbeSchemaReadOnly on user_version=99 to report forward_skew(99), got: %+v", pSkew)
	}
}
