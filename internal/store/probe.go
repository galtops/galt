package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Diagnostic status labels returned by ProbeSchemaReadOnly for `galt version`.
const (
	DBStatusOK               = "ok"
	DBStatusForwardSkew      = "forward_skew"
	DBStatusMigrationPending = "migration_pending"
	DBStatusNotInitialized   = "not_initialized"
	DBStatusEmpty            = "empty"
	DBStatusLocked           = "locked"
	DBStatusUnreadable       = "unreadable"

	ProbeSourceNone         = "none"
	ProbeSourceSQLiteHeader = "sqlite_header"
	ProbeSourceSQLiteRO     = "sqlite_ro"

	sqliteHeaderSize       = 100
	sqliteUserVersionStart = 60
	sqliteUserVersionEnd   = 64
)

var sqliteFileMagic = []byte("SQLite format 3\x00")

// SchemaProbeResult summarizes a zero-side-effect read-only inspection of store.db.
type SchemaProbeResult struct {
	Status              string
	SchemaVersion       *int
	BinarySchemaVersion int
	ProbeSource         string
}

// ProbeSchemaReadOnly inspects dbPath without creating directories, acquiring write
// locks, mutating -wal/-shm files, or crashing on forward schema skew:
//  1. Stat dbPath first (returning "not_initialized" or "empty" with zero mutations).
//  2. When <dbPath>-wal is absent or 0 bytes, read PRAGMA user_version directly
//     from SQLite's 100-byte file header at big-endian byte offset 60..64 (zero
//     locks, zero -shm creation, zero WASM overhead, works on read-only FS).
//  3. Only when a non-empty <dbPath>-wal exists, query via SQLite read-only mode
//     with a 150ms busy_timeout; on lock/error return "locked" or "unreadable".
func ProbeSchemaReadOnly(ctx context.Context, dbPath string) SchemaProbeResult {
	res := SchemaProbeResult{
		Status:              DBStatusNotInitialized,
		BinarySchemaVersion: CurrentSchemaVersion,
		ProbeSource:         ProbeSourceNone,
	}
	cleanPath := strings.TrimSpace(dbPath)
	if cleanPath == "" {
		return res
	}

	fi, err := os.Stat(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			res.Status = DBStatusNotInitialized
		} else {
			res.Status = DBStatusUnreadable
		}
		return res
	}
	if fi.IsDir() {
		res.Status = DBStatusUnreadable
		return res
	}
	if fi.Size() == 0 {
		res.Status = DBStatusEmpty
		return res
	}

	walInfo, walErr := os.Stat(cleanPath + "-wal")
	walNonEmpty := walErr == nil && !walInfo.IsDir() && walInfo.Size() > 0
	if !walNonEmpty {
		return probeSQLiteHeaderOffset60(cleanPath)
	}

	return probeSQLiteReadOnlyWithWAL(ctx, cleanPath)
}

func probeSQLiteHeaderOffset60(cleanPath string) SchemaProbeResult {
	res := SchemaProbeResult{
		BinarySchemaVersion: CurrentSchemaVersion,
		ProbeSource:         ProbeSourceSQLiteHeader,
	}
	f, err := os.Open(cleanPath)
	if err != nil {
		res.Status = DBStatusUnreadable
		return res
	}
	defer f.Close()

	var hdr [sqliteHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		res.Status = DBStatusUnreadable
		return res
	}
	if !bytes.Equal(hdr[:len(sqliteFileMagic)], sqliteFileMagic) {
		res.Status = DBStatusUnreadable
		return res
	}

	rawVer := int(int32(binary.BigEndian.Uint32(hdr[sqliteUserVersionStart:sqliteUserVersionEnd])))
	return classifySchemaVersion(rawVer, ProbeSourceSQLiteHeader)
}

func probeSQLiteReadOnlyWithWAL(ctx context.Context, cleanPath string) SchemaProbeResult {
	res := SchemaProbeResult{
		BinarySchemaVersion: CurrentSchemaVersion,
		ProbeSource:         ProbeSourceSQLiteRO,
	}
	if ctx == nil {
		ctx = context.Background()
	}
	qCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()

	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		res.Status = DBStatusUnreadable
		return res
	}
	dsn := buildFileURI(absPath, []string{
		"mode=ro",
		"_pragma=busy_timeout(150)",
		"_pragma=query_only(ON)",
	})
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		res.Status = classifySQLiteOpenOrQueryErr(err)
		return res
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	var userVer int
	if err := db.QueryRowContext(qCtx, `PRAGMA user_version`).Scan(&userVer); err != nil {
		res.Status = classifySQLiteOpenOrQueryErr(err)
		return res
	}

	var metaVer int
	if mErr := db.QueryRowContext(qCtx, `SELECT schema_version FROM meta WHERE id = 1`).Scan(&metaVer); mErr == nil && metaVer > userVer {
		userVer = metaVer
	}
	return classifySchemaVersion(userVer, ProbeSourceSQLiteRO)
}

func classifySchemaVersion(ver int, source string) SchemaProbeResult {
	res := SchemaProbeResult{
		BinarySchemaVersion: CurrentSchemaVersion,
		ProbeSource:         source,
	}
	if ver <= 0 {
		v := 0
		res.SchemaVersion = &v
		res.Status = DBStatusEmpty
		return res
	}
	v := ver
	res.SchemaVersion = &v
	switch {
	case ver > CurrentSchemaVersion:
		res.Status = DBStatusForwardSkew
	case ver < CurrentSchemaVersion:
		res.Status = DBStatusMigrationPending
	default:
		res.Status = DBStatusOK
	}
	return res
}

func classifySQLiteOpenOrQueryErr(err error) string {
	if err == nil {
		return DBStatusOK
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return DBStatusLocked
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "locked") || strings.Contains(lower, "busy") {
		return DBStatusLocked
	}
	return DBStatusUnreadable
}
