// Package store implements Galt's zero-CGO SQLite hybrid cache, provider
// registry, execution telemetry log, and clean-room provenance guards.
//
// Architectural highlights:
//   - Zero-CGO WASM SQLite: Importing sqlite-vec-go-bindings/ncruces embeds a
//     SQLite 3.47.0 + sqlite-vec v0.1.6 WASM build into ncruces/go-sqlite3
//     (pinned to v0.20.3 for exact WASM host-import ABI compatibility). Do NOT
//     import github.com/ncruces/go-sqlite3/embed alongside it.
//   - Split Writer/Reader Pools: A single-connection writer pool (_txlock=immediate)
//     eliminates SQLite DEFERRED->IMMEDIATE snapshot-upgrade deadlocks while
//     respecting context.Context cancellation. A 4-connection query_only reader
//     pool serves consistent MVCC read snapshots for hybrid FTS5 + vec0 RRF search.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	sqlite_vec "github.com/asg017/sqlite-vec-go-bindings/ncruces"
	_ "github.com/ncruces/go-sqlite3/driver"

	"github.com/galtops/galt/internal/provenance"
)

//go:embed migrations/001_initial.sql
var initialMigrationSQL string

//go:embed migrations/002_phase2_calibration.sql
var phase2CalibrationMigrationSQL string

//go:embed migrations/003_phase3_eval_critic.sql
var phase3EvalCriticMigrationSQL string

//go:embed migrations/004_commercial_cartridge.sql
var phase4CommercialMigrationSQL string

//go:embed migrations/005_telemetry_outbox.sql
var phase5TelemetryOutboxMigrationSQL string

//go:embed migrations/006_provenance_v6.sql
var phase6ProvenanceMigrationSQL string

const (
	// CurrentSchemaVersion is the Track-4 SQLite schema integer supported by this binary.
	CurrentSchemaVersion = 6
	currentSchemaVersion = CurrentSchemaVersion

	// SQLiteEngineVersion and SQLiteVecVersion describe the embedded zero-CGO WASM SQLite runtime.
	SQLiteEngineVersion = "3.47.0"
	SQLiteVecVersion    = "v0.1.6"

	maxEmbedDim    = 8192
	rrfK           = 60.0
	timeFormatUTC  = "2006-01-02T15:04:05Z"
	monthFormatUTC = "2006-01"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("store: record not found")

	// ErrEmbedMismatch is returned when Config.EmbedModel or Config.EmbedDim
	// conflicts with the embedding space persisted in the database's meta table.
	ErrEmbedMismatch = errors.New("store: embedding model or dimension mismatch")

	// ErrInvalidVector is returned when an embedding has the wrong length,
	// contains NaN/Inf, or has zero L2 norm (undefined cosine distance).
	ErrInvalidVector = errors.New("store: invalid embedding vector")

	// ErrSchemaForwardSkew is returned when store.db was created or migrated by a
	// newer Galt binary whose schema version exceeds CurrentSchemaVersion.
	ErrSchemaForwardSkew = errors.New("store: database schema version is newer than this galt binary")
)

// SQLite manages concurrent read/write access to an Galt SQLite database file.
type SQLite struct {
	path          string
	embedModel    string
	embedDim      int
	writer        *sql.DB
	reader        *sql.DB
	policyMu      sync.RWMutex
	licensePolicy provenance.Policy
}

// Open initializes or opens an existing zero-CGO SQLite hybrid store on disk.
func Open(ctx context.Context, cfg Config) (*SQLite, error) {
	cleanPath := strings.TrimSpace(cfg.Path)
	if cleanPath == "" || cleanPath == ":memory:" || strings.HasPrefix(cleanPath, "file::memory:") {
		return nil, errors.New("store: file-backed path required (in-memory DBs do not share state across reader/writer pools)")
	}
	absPath, err := filepath.Abs(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("resolve store path %q: %w", cleanPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create store directory: %w", err)
	}

	writerDSN := buildFileURI(absPath, []string{
		"_txlock=immediate",
		"_pragma=busy_timeout(5000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=foreign_keys(ON)",
	})
	writer, err := sql.Open("sqlite3", writerDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)

	st := &SQLite{
		path:          absPath,
		writer:        writer,
		licensePolicy: cfg.LicensePolicy.Clone(),
	}

	if err := st.migrateAndValidateMeta(ctx, cfg); err != nil {
		_ = writer.Close()
		return nil, err
	}

	readerDSN := buildFileURI(absPath, []string{
		"_txlock=deferred",
		"_pragma=busy_timeout(5000)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=foreign_keys(ON)",
		"_pragma=query_only(ON)",
	})
	reader, err := sql.Open("sqlite3", readerDSN)
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open sqlite reader: %w", err)
	}
	reader.SetMaxOpenConns(4)
	reader.SetMaxIdleConns(4)
	st.reader = reader

	if err := st.reader.PingContext(ctx); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("ping sqlite reader: %w", err)
	}
	return st, nil
}

func buildFileURI(absPath string, queryParams []string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: strings.Join(queryParams, "&"),
	}
	return u.String()
}

// LicensePolicy returns a snapshot of the configured open-weight model license overrides.
func (s *SQLite) LicensePolicy() provenance.Policy {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return s.licensePolicy.Clone()
}

// SetLicensePolicy updates the store's open-weight model license overrides at runtime.
func (s *SQLite) SetLicensePolicy(pol provenance.Policy) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.licensePolicy = pol.Clone()
}

// Close releases both reader and writer SQLite connection pools.
func (s *SQLite) Close() error {
	var errs []error
	if s.reader != nil {
		if err := s.reader.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close reader: %w", err))
		}
	}
	if s.writer != nil {
		if err := s.writer.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close writer: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (s *SQLite) migrateAndValidateMeta(ctx context.Context, cfg Config) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var userVer int
	if err := tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&userVer); err != nil {
		return fmt.Errorf("read user_version: %w", err)
	}

	switch userVer {
	case 0:
		embedModel := strings.TrimSpace(cfg.EmbedModel)
		if embedModel == "" {
			embedModel = "nomic-embed-text"
		}
		embedDim := cfg.EmbedDim
		if embedDim == 0 {
			embedDim = 768
		}
		if embedDim < 1 || embedDim > maxEmbedDim {
			return fmt.Errorf("store: embed_dim %d out of supported range [1, %d]", embedDim, maxEmbedDim)
		}

		if _, err := tx.ExecContext(ctx, initialMigrationSQL); err != nil {
			return fmt.Errorf("apply 001_initial.sql: %w", err)
		}

		vecDDL := fmt.Sprintf(
			`CREATE VIRTUAL TABLE recipes_vec USING vec0(rowid INTEGER PRIMARY KEY, embedding float[%d] distance_metric=cosine);`,
			embedDim,
		)
		if _, err := tx.ExecContext(ctx, vecDDL); err != nil {
			return fmt.Errorf("create recipes_vec (dim=%d): %w", embedDim, err)
		}
		if _, err := tx.ExecContext(ctx, phase2CalibrationMigrationSQL); err != nil {
			return fmt.Errorf("apply 002_phase2_calibration.sql: %w", err)
		}
		if _, err := tx.ExecContext(ctx, phase3EvalCriticMigrationSQL); err != nil {
			return fmt.Errorf("apply 003_phase3_eval_critic.sql: %w", err)
		}
		if err := applyCommercialV4MigrationTx(ctx, tx); err != nil {
			return fmt.Errorf("apply 004_commercial_cartridge.sql: %w", err)
		}
		if _, err := tx.ExecContext(ctx, phase5TelemetryOutboxMigrationSQL); err != nil {
			return fmt.Errorf("apply 005_telemetry_outbox.sql: %w", err)
		}
		if err := applyProvenanceV6MigrationTx(ctx, tx); err != nil {
			return fmt.Errorf("apply 006_provenance_v6.sql: %w", err)
		}

		nowStr := formatUTC(time.Now())
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO meta (id, schema_version, embed_model, embed_dim, created_at, updated_at) VALUES (1, ?, ?, ?, ?, ?)`,
			currentSchemaVersion, embedModel, embedDim, nowStr, nowStr,
		); err != nil {
			return fmt.Errorf("seed meta row: %w", err)
		}

		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, currentSchemaVersion)); err != nil {
			return fmt.Errorf("set user_version: %w", err)
		}

		s.embedModel = embedModel
		s.embedDim = embedDim

	case 1, 2, 3, 4, 5, currentSchemaVersion:
		var dbSchemaVer int
		var dbModel string
		var dbDim int
		if err := tx.QueryRowContext(ctx, `SELECT schema_version, embed_model, embed_dim FROM meta WHERE id = 1`).Scan(&dbSchemaVer, &dbModel, &dbDim); err != nil {
			return fmt.Errorf("read meta table: %w", err)
		}
		if dbSchemaVer > currentSchemaVersion {
			return fmt.Errorf(
				"%w: store.db meta.schema_version=%d (binary supports up to v%d); upgrade galt",
				ErrSchemaForwardSkew, dbSchemaVer, currentSchemaVersion,
			)
		}
		if cfg.EmbedDim != 0 && cfg.EmbedDim != dbDim {
			return fmt.Errorf("%w: config embed_dim=%d != db embed_dim=%d", ErrEmbedMismatch, cfg.EmbedDim, dbDim)
		}
		if reqModel := strings.TrimSpace(cfg.EmbedModel); reqModel != "" && reqModel != dbModel {
			return fmt.Errorf("%w: config embed_model=%q != db embed_model=%q", ErrEmbedMismatch, reqModel, dbModel)
		}
		if userVer < 2 {
			if _, err := tx.ExecContext(ctx, phase2CalibrationMigrationSQL); err != nil {
				return fmt.Errorf("upgrade v1->v2 (002_phase2_calibration.sql): %w", err)
			}
		}
		if userVer < 3 {
			if _, err := tx.ExecContext(ctx, phase3EvalCriticMigrationSQL); err != nil {
				return fmt.Errorf("upgrade v2->v3 (003_phase3_eval_critic.sql): %w", err)
			}
		}
		if userVer < 4 {
			if err := applyCommercialV4MigrationTx(ctx, tx); err != nil {
				return fmt.Errorf("upgrade v3->v4 (004_commercial_cartridge.sql): %w", err)
			}
		}
		if userVer < 5 {
			if _, err := tx.ExecContext(ctx, phase5TelemetryOutboxMigrationSQL); err != nil {
				return fmt.Errorf("upgrade v4->v5 (005_telemetry_outbox.sql): %w", err)
			}
		}
		if userVer < 6 {
			if err := applyProvenanceV6MigrationTx(ctx, tx); err != nil {
				return fmt.Errorf("upgrade v5->v6 (006_provenance_v6.sql): %w", err)
			}
		}
		if userVer < currentSchemaVersion {
			nowStr := formatUTC(time.Now())
			if _, err := tx.ExecContext(ctx,
				`UPDATE meta SET schema_version = ?, updated_at = ? WHERE id = 1`,
				currentSchemaVersion, nowStr,
			); err != nil {
				return fmt.Errorf("bump meta schema_version to v%d: %w", currentSchemaVersion, err)
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, currentSchemaVersion)); err != nil {
				return fmt.Errorf("set user_version=%d: %w", currentSchemaVersion, err)
			}
		}
		s.embedModel = dbModel
		s.embedDim = dbDim

	default:
		if userVer > currentSchemaVersion {
			return fmt.Errorf(
				"%w: store.db user_version=%d (binary supports up to v%d); upgrade galt",
				ErrSchemaForwardSkew, userVer, currentSchemaVersion,
			)
		}
		return fmt.Errorf("store: unsupported schema user_version %d (binary supports %d)", userVer, currentSchemaVersion)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration tx: %w", err)
	}
	return nil
}

func applyCommercialV4MigrationTx(ctx context.Context, tx *sql.Tx) error {
	cols := []struct {
		table string
		col   string
		ddl   string
	}{
		{"executions", "commercial_cartridge_ref", `ALTER TABLE executions ADD COLUMN commercial_cartridge_ref TEXT NOT NULL DEFAULT ''`},
		{"executions", "commercial_bundle_serial", `ALTER TABLE executions ADD COLUMN commercial_bundle_serial TEXT NOT NULL DEFAULT ''`},
		{"recipes", "commercial_cartridge_ref", `ALTER TABLE recipes ADD COLUMN commercial_cartridge_ref TEXT NOT NULL DEFAULT ''`},
		{"recipes", "commercial_bundle_serial", `ALTER TABLE recipes ADD COLUMN commercial_bundle_serial TEXT NOT NULL DEFAULT ''`},
	}
	for _, c := range cols {
		exists, err := sqliteColumnExistsTx(ctx, tx, c.table, c.col)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, c.ddl); err != nil {
				return err
			}
		}
	}
	_, err := tx.ExecContext(ctx, phase4CommercialMigrationSQL)
	return err
}

func applyProvenanceV6MigrationTx(ctx context.Context, tx *sql.Tx) error {
	cols := []struct {
		table string
		col   string
		ddl   string
	}{
		{"executions", "origin_class", `ALTER TABLE executions ADD COLUMN origin_class TEXT NOT NULL DEFAULT 'unknown'`},
		{"executions", "billing_privacy_tier", `ALTER TABLE executions ADD COLUMN billing_privacy_tier TEXT NOT NULL DEFAULT 'unknown'`},
		{"executions", "requested_model", `ALTER TABLE executions ADD COLUMN requested_model TEXT NOT NULL DEFAULT ''`},
		{"executions", "served_model_version", `ALTER TABLE executions ADD COLUMN served_model_version TEXT NOT NULL DEFAULT ''`},
		{"executions", "license_ref", `ALTER TABLE executions ADD COLUMN license_ref TEXT NOT NULL DEFAULT ''`},
		{"executions", "judge_tainted", `ALTER TABLE executions ADD COLUMN judge_tainted INTEGER NOT NULL DEFAULT 0`},
		{"executions", "training_eligible", `ALTER TABLE executions ADD COLUMN training_eligible INTEGER NOT NULL DEFAULT 0`},
		{"executions", "training_judge_eligible", `ALTER TABLE executions ADD COLUMN training_judge_eligible INTEGER NOT NULL DEFAULT 0`},
		{"recipes", "origin_execution_id", `ALTER TABLE recipes ADD COLUMN origin_execution_id TEXT NOT NULL DEFAULT ''`},
		{"recipes", "origin_class", `ALTER TABLE recipes ADD COLUMN origin_class TEXT NOT NULL DEFAULT 'unknown'`},
		{"recipes", "billing_privacy_tier", `ALTER TABLE recipes ADD COLUMN billing_privacy_tier TEXT NOT NULL DEFAULT 'unknown'`},
		{"recipes", "requested_model", `ALTER TABLE recipes ADD COLUMN requested_model TEXT NOT NULL DEFAULT ''`},
		{"recipes", "served_model_version", `ALTER TABLE recipes ADD COLUMN served_model_version TEXT NOT NULL DEFAULT ''`},
		{"recipes", "license_ref", `ALTER TABLE recipes ADD COLUMN license_ref TEXT NOT NULL DEFAULT ''`},
		{"recipes", "judge_tainted", `ALTER TABLE recipes ADD COLUMN judge_tainted INTEGER NOT NULL DEFAULT 0`},
		{"recipes", "training_eligible", `ALTER TABLE recipes ADD COLUMN training_eligible INTEGER NOT NULL DEFAULT 0`},
		{"recipes", "training_judge_eligible", `ALTER TABLE recipes ADD COLUMN training_judge_eligible INTEGER NOT NULL DEFAULT 0`},
	}
	for _, c := range cols {
		exists, err := sqliteColumnExistsTx(ctx, tx, c.table, c.col)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, c.ddl); err != nil {
				return err
			}
		}
	}

	// Non-destructively backfill existing rows so legacy clean-room local records
	// remain consistent with v6 triggers while paid/CLI/unknown rows fail closed.
	backfillStatements := []string{
		`UPDATE executions
		 SET origin_class = CASE
		     WHEN (SELECT kind FROM providers WHERE id = executions.provider_id) = 'local' THEN 'local_ollama'
		     WHEN (SELECT kind FROM providers WHERE id = executions.provider_id) = 'subscription_cli' THEN
		         CASE WHEN LOWER(provider_id) LIKE '%agy%' THEN 'agy_subagent' ELSE 'cli_subagent' END
		     WHEN (SELECT kind FROM providers WHERE id = executions.provider_id) = 'metered_api' THEN
		         CASE
		             WHEN LOWER(provider_id) LIKE '%openrouter%' AND tos_class = 'open_permissive' THEN 'openrouter_openweight'
		             WHEN LOWER(provider_id) LIKE '%openrouter%' THEN 'openrouter_closed'
		             ELSE 'paid_api_first_party'
		         END
		     WHEN tos_class = 'user_local' THEN 'user_authored'
		     ELSE 'unknown'
		 END
		 WHERE origin_class = 'unknown' OR origin_class = ''`,
		`UPDATE executions
		 SET billing_privacy_tier = CASE
		     WHEN origin_class IN ('local_ollama', 'user_authored', 'cartridge_seed') THEN 'local'
		     WHEN origin_class = 'openrouter_openweight' THEN 'paid_zdr'
		     WHEN origin_class IN ('agy_subagent', 'cli_subagent')
		       OR LOWER(model_name) = 'openrouter/free'
		       OR LOWER(model_name) LIKE '%:free' THEN 'unpaid_consumer'
		     WHEN origin_class IN ('paid_api_first_party', 'openrouter_closed') THEN 'paid_standard'
		     ELSE 'unknown'
		 END
		 WHERE billing_privacy_tier = 'unknown' OR billing_privacy_tier = ''`,
		`UPDATE executions
		 SET requested_model = CASE WHEN requested_model = '' THEN model_name ELSE requested_model END,
		     served_model_version = CASE WHEN served_model_version = '' THEN model_name ELSE served_model_version END,
		     license_ref = CASE
		         WHEN license_ref <> '' THEN license_ref
		         WHEN source_license = 'Apache-2.0' THEN 'SPDX:Apache-2.0'
		         WHEN source_license = 'MIT' THEN 'SPDX:MIT'
		         WHEN source_license = 'CC0-1.0' THEN 'SPDX:CC0-1.0'
		         WHEN source_license = 'User-Authored' THEN 'local:user-authored'
		         WHEN source_license = 'GaltOps-Commercial' THEN 'galtops:commercial-notrain'
		         ELSE 'restricted:notrain'
		     END,
		     training_eligible = CASE
		         WHEN trainable = 1 AND judge_tainted = 0 AND verified_pass = 1 AND proprietary_lineage = 0
		          AND commercial_cartridge_ref = '' AND source_license <> 'GaltOps-Commercial'
		          AND origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		          AND billing_privacy_tier IN ('local', 'paid_zdr') THEN 1
		         ELSE 0
		     END,
		     training_judge_eligible = CASE
		         WHEN proprietary_lineage = 0 AND judge_tainted = 0
		          AND commercial_cartridge_ref = '' AND source_license <> 'GaltOps-Commercial'
		          AND source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
		          AND origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		          AND billing_privacy_tier IN ('local', 'paid_zdr') THEN 1
		         ELSE 0
		     END`,
		`UPDATE executions SET trainable = training_eligible WHERE trainable <> training_eligible`,
		`UPDATE recipes
		 SET origin_class = CASE
		     WHEN origin_provider = 'system:cartridge_seed' THEN 'cartridge_seed'
		     WHEN origin_provider = 'system:user_local' OR tos_class = 'user_local' THEN 'user_authored'
		     WHEN (SELECT kind FROM providers WHERE id = recipes.origin_provider) = 'local' THEN 'local_ollama'
		     WHEN (SELECT kind FROM providers WHERE id = recipes.origin_provider) = 'subscription_cli' THEN
		         CASE WHEN LOWER(origin_provider) LIKE '%agy%' THEN 'agy_subagent' ELSE 'cli_subagent' END
		     WHEN (SELECT kind FROM providers WHERE id = recipes.origin_provider) = 'metered_api' THEN
		         CASE
		             WHEN LOWER(origin_provider) LIKE '%openrouter%' AND tos_class = 'open_permissive' THEN 'openrouter_openweight'
		             WHEN LOWER(origin_provider) LIKE '%openrouter%' THEN 'openrouter_closed'
		             ELSE 'paid_api_first_party'
		         END
		     ELSE 'unknown'
		 END
		 WHERE origin_class = 'unknown' OR origin_class = ''`,
		`UPDATE recipes
		 SET billing_privacy_tier = CASE
		     WHEN origin_class IN ('local_ollama', 'user_authored', 'cartridge_seed') THEN 'local'
		     WHEN origin_class = 'openrouter_openweight' THEN 'paid_zdr'
		     WHEN origin_class IN ('agy_subagent', 'cli_subagent')
		       OR LOWER(origin_model) = 'openrouter/free'
		       OR LOWER(origin_model) LIKE '%:free' THEN 'unpaid_consumer'
		     WHEN origin_class IN ('paid_api_first_party', 'openrouter_closed') THEN 'paid_standard'
		     ELSE 'unknown'
		 END
		 WHERE billing_privacy_tier = 'unknown' OR billing_privacy_tier = ''`,
		`UPDATE recipes
		 SET requested_model = CASE WHEN requested_model = '' THEN origin_model ELSE requested_model END,
		     served_model_version = CASE WHEN served_model_version = '' THEN origin_model ELSE served_model_version END,
		     license_ref = CASE
		         WHEN license_ref <> '' THEN license_ref
		         WHEN source_license = 'Apache-2.0' THEN 'SPDX:Apache-2.0'
		         WHEN source_license = 'MIT' THEN 'SPDX:MIT'
		         WHEN source_license = 'CC0-1.0' THEN 'SPDX:CC0-1.0'
		         WHEN source_license = 'User-Authored' THEN 'local:user-authored'
		         WHEN source_license = 'GaltOps-Commercial' THEN 'galtops:commercial-notrain'
		         ELSE 'restricted:notrain'
		     END,
		     training_eligible = CASE
		         WHEN trainable = 1 AND judge_tainted = 0 AND verified_pass = 1 AND proprietary_lineage = 0
		          AND commercial_cartridge_ref = '' AND source_license <> 'GaltOps-Commercial'
		          AND origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		          AND billing_privacy_tier IN ('local', 'paid_zdr') THEN 1
		         ELSE 0
		     END,
		     training_judge_eligible = CASE
		         WHEN proprietary_lineage = 0 AND judge_tainted = 0
		          AND commercial_cartridge_ref = '' AND source_license <> 'GaltOps-Commercial'
		          AND source_license IN ('Apache-2.0', 'MIT', 'CC0-1.0', 'User-Authored')
		          AND origin_class IN ('local_ollama', 'openrouter_openweight', 'user_authored', 'cartridge_seed')
		          AND billing_privacy_tier IN ('local', 'paid_zdr') THEN 1
		         ELSE 0
		     END`,
		`UPDATE recipes SET trainable = training_eligible WHERE trainable <> training_eligible`,
	}
	for _, stmt := range backfillStatements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}

	_, err := tx.ExecContext(ctx, phase6ProvenanceMigrationSQL)
	return err
}

func resolveStoreOriginAndPrivacy(
	provID string,
	provKind provenance.ProviderKind,
	provTOS provenance.TOSClass,
	modelName string,
	explicitOrigin provenance.OriginClass,
	explicitPrivacy provenance.BillingPrivacyTier,
	orTrainingVerified bool,
) (provenance.OriginClass, provenance.BillingPrivacyTier) {
	lowID := strings.ToLower(strings.TrimSpace(provID))
	lowModel := strings.ToLower(strings.TrimSpace(modelName))
	isFreeModel := lowModel == "openrouter/free" || strings.HasSuffix(lowModel, ":free")

	var oc provenance.OriginClass
	switch {
	case explicitOrigin == provenance.OriginUnknown:
		oc = provenance.OriginUnknown
	case provID == provenance.SystemProviderSeed:
		oc = provenance.OriginCartridgeSeed
	case provID == provenance.SystemProviderUserLocal || provTOS == provenance.TOSUserLocal:
		oc = provenance.OriginUserAuthored
	case provKind == provenance.KindSubscriptionCLI || provKind == provenance.KindUserCLIDelegate:
		if explicitOrigin == provenance.OriginAgySubagent || strings.Contains(lowID, "agy") {
			oc = provenance.OriginAgySubagent
		} else {
			oc = provenance.OriginCLISubagent
		}
	case provKind == provenance.KindMeteredAPI:
		if provTOS == provenance.TOSOpenPermissive && orTrainingVerified && !isFreeModel {
			oc = provenance.OriginOpenRouterOpenWeight
		} else if explicitOrigin == provenance.OriginOpenRouterClosed || strings.Contains(lowID, "openrouter") {
			oc = provenance.OriginOpenRouterClosed
		} else {
			oc = provenance.OriginPaidAPIFirstParty
		}
	case provKind == provenance.KindLocal:
		if explicitOrigin.Valid() && explicitOrigin != "" {
			oc = explicitOrigin
		} else {
			oc = provenance.OriginLocalOllama
		}
	default:
		if explicitOrigin.Valid() && explicitOrigin != "" {
			oc = explicitOrigin
		} else {
			oc = provenance.OriginUnknown
		}
	}

	var bpt provenance.BillingPrivacyTier
	switch {
	case explicitPrivacy == provenance.PrivacyUnknown:
		bpt = provenance.PrivacyUnknown
	case isFreeModel:
		bpt = provenance.PrivacyUnpaidConsumer
	case oc == provenance.OriginAgySubagent || oc == provenance.OriginCLISubagent:
		bpt = provenance.PrivacyUnpaidConsumer
	case explicitPrivacy.Valid() && explicitPrivacy != "":
		bpt = explicitPrivacy
	case oc == provenance.OriginLocalOllama || oc == provenance.OriginCartridgeSeed || oc == provenance.OriginUserAuthored:
		bpt = provenance.PrivacyLocal
	case oc == provenance.OriginOpenRouterOpenWeight:
		bpt = provenance.PrivacyPaidZDR
	case oc == provenance.OriginPaidAPIFirstParty || oc == provenance.OriginOpenRouterClosed:
		bpt = provenance.PrivacyPaidStandard
	default:
		bpt = provenance.PrivacyUnknown
	}
	return oc, bpt
}

func sqliteColumnExistsTx(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(strings.TrimSpace(name), column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Meta returns the database's persisted schema version and embedding configuration.
func (s *SQLite) Meta(ctx context.Context) (Meta, error) {
	var m Meta
	var createdStr, updatedStr string
	err := s.reader.QueryRowContext(ctx,
		`SELECT schema_version, embed_model, embed_dim, created_at, updated_at FROM meta WHERE id = 1`,
	).Scan(&m.SchemaVersion, &m.EmbedModel, &m.EmbedDim, &createdStr, &updatedStr)
	if err != nil {
		return Meta{}, fmt.Errorf("query meta: %w", err)
	}
	m.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
	m.UpdatedAt, _ = time.Parse(timeFormatUTC, updatedStr)
	return m, nil
}

// EmbedDim returns the fixed vector dimension configured for recipes_vec.
func (s *SQLite) EmbedDim() int { return s.embedDim }

// EmbedModel returns the embedding model identifier locked in meta.
func (s *SQLite) EmbedModel() string { return s.embedModel }

// VecVersion returns the active sqlite-vec extension version (e.g. "v0.1.6").
func (s *SQLite) VecVersion(ctx context.Context) (string, error) {
	var v string
	if err := s.reader.QueryRowContext(ctx, `SELECT vec_version()`).Scan(&v); err != nil {
		return "", fmt.Errorf("query vec_version: %w", err)
	}
	return v, nil
}

// JournalMode returns the active SQLite journal_mode (expected: "wal").
func (s *SQLite) JournalMode(ctx context.Context) (string, error) {
	var mode string
	if err := s.reader.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode); err != nil {
		return "", fmt.Errorf("query journal_mode: %w", err)
	}
	return strings.ToLower(mode), nil
}

// Vacuum runs SQLite VACUUM on the writer connection (used by maintenance and
// rowid stability tests).
func (s *SQLite) Vacuum(ctx context.Context) error {
	if _, err := s.writer.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	return nil
}

// UpsertProvider inserts or updates a provider's configuration without wiping
// accumulated monthly spend unless SpendMonth is explicitly supplied on initial seed.
func (s *SQLite) UpsertProvider(ctx context.Context, p ProviderRecord) error {
	id := strings.TrimSpace(p.ID)
	if id == "" {
		return errors.New("store: provider id is required")
	}
	if !p.Kind.Valid() || p.Kind == provenance.KindSystem {
		return fmt.Errorf("store: invalid user provider kind %q", p.Kind)
	}
	if !p.TOSClass.Valid() {
		return fmt.Errorf("store: invalid provider tos_class %q", p.TOSClass)
	}
	if p.MonthlyCapUSD < 0 || p.SpentMonthUSD < 0 || p.ColdStartToks < 0 {
		return errors.New("store: provider caps, spend, and cold_start_toks must be non-negative")
	}

	var expVal any
	if p.ExpiresAt != nil {
		expVal = formatUTC(*p.ExpiresAt)
	}
	nowStr := formatUTC(time.Now())
	spendMonth := strings.TrimSpace(p.SpendMonth)
	if spendMonth == "" && p.SpentMonthUSD > 0 {
		spendMonth = time.Now().UTC().Format(monthFormatUTC)
	}

	_, err := s.writer.ExecContext(ctx, `
		INSERT INTO providers (
			id, kind, tos_class, enabled, expires_at,
			monthly_cap_usd, spent_month_usd, spend_month, cold_start_toks, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			kind            = excluded.kind,
			tos_class       = excluded.tos_class,
			enabled         = excluded.enabled,
			expires_at      = excluded.expires_at,
			monthly_cap_usd = excluded.monthly_cap_usd,
			cold_start_toks = excluded.cold_start_toks,
			updated_at      = excluded.updated_at
	`,
		id, string(p.Kind), string(p.TOSClass), boolToInt(p.Enabled), expVal,
		p.MonthlyCapUSD, p.SpentMonthUSD, spendMonth, p.ColdStartToks, nowStr,
	)
	if err != nil {
		return fmt.Errorf("upsert provider %q: %w", id, err)
	}
	return nil
}

// SetProviderSpend explicitly sets a provider's monthly spend for a UTC YYYY-MM
// period (useful for administrative adjustments and deterministic cap tests).
func (s *SQLite) SetProviderSpend(ctx context.Context, providerID string, spendMonth string, spentUSD float64) error {
	if spentUSD < 0 {
		return errors.New("store: spentUSD cannot be negative")
	}
	res, err := s.writer.ExecContext(ctx,
		`UPDATE providers SET spent_month_usd = ?, spend_month = ?, updated_at = ? WHERE id = ? AND kind <> 'system'`,
		spentUSD, strings.TrimSpace(spendMonth), formatUTC(time.Now()), strings.TrimSpace(providerID),
	)
	if err != nil {
		return fmt.Errorf("set provider spend %q: %w", providerID, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: provider %q", ErrNotFound, providerID)
	}
	return nil
}

// ListProviders returns all non-system providers ordered by ID.
func (s *SQLite) ListProviders(ctx context.Context) ([]ProviderRecord, error) {
	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, kind, tos_class, enabled, expires_at, monthly_cap_usd, spent_month_usd, spend_month, cold_start_toks, updated_at
		FROM providers
		WHERE kind <> 'system'
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list providers: %w", err)
	}
	defer rows.Close()
	return scanProviders(rows)
}

// EligibleProviders returns active, unexpired providers within their monthly budget
// cap at timestamp now, ordered local-first then ascending cold-start token cost.
func (s *SQLite) EligibleProviders(ctx context.Context, now time.Time) ([]ProviderRecord, error) {
	nowStr := formatUTC(now)
	curMonth := now.UTC().Format(monthFormatUTC)

	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, kind, tos_class, enabled, expires_at, monthly_cap_usd, spent_month_usd, spend_month, cold_start_toks, updated_at
		FROM providers
		WHERE kind <> 'system'
		  AND enabled = 1
		  AND (expires_at IS NULL OR expires_at > ?)
		  AND (
		      kind <> 'metered_api'
		      OR (CASE WHEN spend_month = ? THEN spent_month_usd ELSE 0.0 END) < monthly_cap_usd
		  )
		ORDER BY
		  CASE kind WHEN 'local' THEN 0 WHEN 'subscription_cli' THEN 1 ELSE 2 END ASC,
		  cold_start_toks ASC,
		  id ASC
	`, nowStr, curMonth)
	if err != nil {
		return nil, fmt.Errorf("query eligible providers: %w", err)
	}
	defer rows.Close()
	return scanProviders(rows)
}

func scanProviders(rows *sql.Rows) ([]ProviderRecord, error) {
	var out []ProviderRecord
	for rows.Next() {
		var p ProviderRecord
		var kindStr, tosStr, updatedStr string
		var enabledInt int
		var expNull sql.NullString

		if err := rows.Scan(
			&p.ID, &kindStr, &tosStr, &enabledInt, &expNull,
			&p.MonthlyCapUSD, &p.SpentMonthUSD, &p.SpendMonth, &p.ColdStartToks, &updatedStr,
		); err != nil {
			return nil, fmt.Errorf("scan provider: %w", err)
		}
		p.Kind = provenance.ProviderKind(kindStr)
		p.TOSClass = provenance.TOSClass(tosStr)
		p.Enabled = enabledInt == 1
		if expNull.Valid && expNull.String != "" {
			t, err := time.Parse(timeFormatUTC, expNull.String)
			if err != nil {
				return nil, fmt.Errorf("parse provider %q expires_at %q: %w", p.ID, expNull.String, err)
			}
			p.ExpiresAt = &t
		}
		p.UpdatedAt, _ = time.Parse(timeFormatUTC, updatedStr)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate providers: %w", err)
	}
	return out, nil
}

// ComputeRecipeSigHash produces a deterministic SHA-256 hex digest identifying
// a recipe's semantic signature for idempotent seeding and conflict detection.
func ComputeRecipeSigHash(capabilityTag, langStack, title, intent, solutionPattern string) string {
	norm := func(v string) string {
		return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(v))), " ")
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s",
		norm(capabilityTag), norm(langStack), norm(title), norm(intent), strings.TrimSpace(solutionPattern),
	)
	return hex.EncodeToString(h.Sum(nil))
}

// UpsertRecipe inserts or updates a recipe by (sig_hash, version) with strict
// clean-room provenance enforcement and atomic sqlite-vec indexing.
func (s *SQLite) UpsertRecipe(ctx context.Context, r Recipe, embedding []float32) (string, error) {
	r.Title = strings.TrimSpace(r.Title)
	r.Intent = strings.TrimSpace(r.Intent)
	r.CapabilityTag = strings.TrimSpace(r.CapabilityTag)
	r.LangStack = strings.TrimSpace(r.LangStack)
	r.SolutionPattern = strings.TrimSpace(r.SolutionPattern)
	if r.Title == "" || r.Intent == "" || r.CapabilityTag == "" || r.SolutionPattern == "" {
		return "", errors.New("store: recipe title, intent, capability_tag, and solution_pattern are required")
	}
	if r.LangStack == "" {
		r.LangStack = "generic"
	}
	if strings.TrimSpace(r.OriginProvider) == "" {
		r.OriginProvider = provenance.SystemProviderSeed
	}
	if r.Version <= 0 {
		r.Version = 1
	}
	if r.Status == "" {
		r.Status = RecipeStatusActive
	}
	if strings.TrimSpace(r.SigHash) == "" {
		r.SigHash = ComputeRecipeSigHash(r.CapabilityTag, r.LangStack, r.Title, r.Intent, r.SolutionPattern)
	}
	if strings.TrimSpace(r.ID) == "" {
		id, err := newHexID()
		if err != nil {
			return "", err
		}
		r.ID = id
	}

	var vecBlob []byte
	if len(embedding) > 0 {
		var err error
		vecBlob, err = s.serializeAndValidateVector(embedding)
		if err != nil {
			return "", err
		}
	}

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin upsert recipe tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var provKindStr, provTOSStr string
	if err := tx.QueryRowContext(ctx, `SELECT kind, tos_class FROM providers WHERE id = ?`, r.OriginProvider).Scan(&provKindStr, &provTOSStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("%w: origin_provider %q", ErrNotFound, r.OriginProvider)
		}
		return "", fmt.Errorf("lookup origin_provider %q: %w", r.OriginProvider, err)
	}

	// Check if an existing row for (sig_hash, version) already carries proprietary,
	// judge, or GaltOps-Commercial taint or whether its searchable text changed.
	tainted := r.ProprietaryLineage
	judgeTainted := r.JudgeTainted
	commRef := strings.TrimSpace(r.CommercialCartridgeRef)
	commSerial := strings.TrimSpace(r.CommercialBundleSerial)
	commercialTainted := strings.TrimSpace(r.SourceLicense) == provenance.LicenseGaltOpsCommercial || commRef != ""
	orVerified := r.OpenRouterTrainingVerified
	reqModel := strings.TrimSpace(r.RequestedModel)
	servedVer := strings.TrimSpace(r.ServedModelVersion)
	explicitOrigin := r.OriginClass
	explicitPrivacy := r.BillingPrivacyTier

	if execID := strings.TrimSpace(r.OriginExecutionID); execID != "" {
		var execLineage, execJudgeTainted, execTrainElig int
		var execTOS, execLic, execCommRef, execCommSerial, execOrigin, execPrivacy, execReqModel, execServedVer string
		if err := tx.QueryRowContext(ctx, `
			SELECT proprietary_lineage, judge_tainted, training_eligible, tos_class, source_license,
			       commercial_cartridge_ref, commercial_bundle_serial,
			       origin_class, billing_privacy_tier, requested_model, served_model_version
			FROM executions WHERE id = ?`, execID,
		).Scan(&execLineage, &execJudgeTainted, &execTrainElig, &execTOS, &execLic,
			&execCommRef, &execCommSerial, &execOrigin, &execPrivacy, &execReqModel, &execServedVer); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", fmt.Errorf("%w: origin_execution_id %q", ErrNotFound, execID)
			}
			return "", fmt.Errorf("lookup origin_execution_id %q: %w", execID, err)
		}
		if execLineage == 1 || provenance.TOSClass(execTOS) == provenance.TOSProprietary {
			tainted = true
		}
		if execJudgeTainted == 1 {
			judgeTainted = true
		}
		if execOrigin == string(provenance.OriginOpenRouterOpenWeight) && execTrainElig == 1 {
			orVerified = true
		}
		if explicitOrigin == "" && execOrigin != "" {
			explicitOrigin = provenance.OriginClass(execOrigin)
		}
		if explicitPrivacy == "" && execPrivacy != "" {
			explicitPrivacy = provenance.BillingPrivacyTier(execPrivacy)
		}
		if reqModel == "" {
			reqModel = execReqModel
		}
		if servedVer == "" {
			servedVer = execServedVer
		}
		if execLic == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(execCommRef) != "" {
			commercialTainted = true
			if commRef == "" {
				commRef = strings.TrimSpace(execCommRef)
			}
			if commSerial == "" {
				commSerial = strings.TrimSpace(execCommSerial)
			}
		}
	}
	textChanged := false
	var existingID string
	var prevTitle, prevIntent, prevTag, prevStack, prevSol, prevLic, prevCommRef, prevCommSerial string
	var prevLineage, prevJudgeTaint int
	err = tx.QueryRowContext(ctx, `
		SELECT id, title, intent, capability_tag, lang_stack, solution_pattern, proprietary_lineage, judge_tainted, source_license, commercial_cartridge_ref, commercial_bundle_serial
		FROM recipes WHERE sig_hash = ? AND version = ?
	`, r.SigHash, r.Version).Scan(&existingID, &prevTitle, &prevIntent, &prevTag, &prevStack, &prevSol, &prevLineage, &prevJudgeTaint, &prevLic, &prevCommRef, &prevCommSerial)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("check existing recipe: %w", err)
	}
	if err == nil {
		if prevLineage == 1 {
			tainted = true
		}
		if prevJudgeTaint == 1 {
			judgeTainted = true
		}
		if prevLic == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(prevCommRef) != "" {
			commercialTainted = true
			if commRef == "" {
				commRef = strings.TrimSpace(prevCommRef)
			}
			if commSerial == "" {
				commSerial = strings.TrimSpace(prevCommSerial)
			}
		}
		textChanged = prevTitle != r.Title || prevIntent != r.Intent ||
			prevTag != r.CapabilityTag || prevStack != r.LangStack || prevSol != r.SolutionPattern
	}

	effOrigin, effPrivacy := resolveStoreOriginAndPrivacy(
		r.OriginProvider, provenance.ProviderKind(provKindStr), provenance.TOSClass(provTOSStr),
		r.OriginModel, explicitOrigin, explicitPrivacy, orVerified,
	)
	if reqModel == "" {
		reqModel = strings.TrimSpace(r.OriginModel)
	}
	if servedVer == "" {
		servedVer = strings.TrimSpace(r.OriginModel)
	}

	dec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                provenance.TOSClass(provTOSStr),
		OriginClass:                effOrigin,
		BillingPrivacyTier:         effPrivacy,
		ModelName:                  r.OriginModel,
		ServedModelVersion:         servedVer,
		DeclaredLicense:            r.SourceLicense,
		LicenseRef:                 r.LicenseRef,
		VerifyStatus:               r.VerifyStatus,
		RequestedTrainable:         r.Trainable || r.TrainingEligible,
		ProprietaryTainted:         tainted,
		CommercialTainted:          commercialTainted,
		JudgeTainted:               judgeTainted,
		OpenRouterTrainingVerified: orVerified,
		IsSeedOrStatic:             r.OriginProvider == provenance.SystemProviderSeed,
		LicensePolicy:              s.LicensePolicy(),
	})
	if err != nil {
		return "", fmt.Errorf("evaluate recipe provenance: %w", err)
	}

	nowStr := formatUTC(time.Now())
	var lastVerVal any
	if r.LastVerifiedAt != nil {
		lastVerVal = formatUTC(*r.LastVerifiedAt)
	} else if dec.VerifiedPass {
		lastVerVal = nowStr
	}
	var supVal any
	if strings.TrimSpace(r.SupersededBy) != "" {
		supVal = strings.TrimSpace(r.SupersededBy)
	}

	var persistedID string
	var rowSeq int64
	err = tx.QueryRowContext(ctx, `
		INSERT INTO recipes (
			id, sig_hash, title, intent, capability_tag, lang_stack, solution_pattern,
			origin_provider, origin_model, origin_execution_id,
			origin_class, billing_privacy_tier, requested_model, served_model_version, license_ref,
			tos_class, proprietary_lineage, judge_tainted,
			verify_status, verified_pass, source_license, trainable,
			training_eligible, training_judge_eligible,
			commercial_cartridge_ref, commercial_bundle_serial,
			version, superseded_by, status,
			use_count, pass_count, fail_count, flagged_fail_baseline, avg_adapt_tokens,
			last_verified_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(sig_hash, version) DO UPDATE SET
			title                    = excluded.title,
			intent                   = excluded.intent,
			capability_tag           = excluded.capability_tag,
			lang_stack               = excluded.lang_stack,
			solution_pattern         = excluded.solution_pattern,
			origin_execution_id      = CASE WHEN recipes.origin_execution_id <> '' THEN recipes.origin_execution_id ELSE excluded.origin_execution_id END,
			origin_class             = excluded.origin_class,
			billing_privacy_tier     = excluded.billing_privacy_tier,
			requested_model          = CASE WHEN excluded.requested_model <> '' THEN excluded.requested_model ELSE recipes.requested_model END,
			served_model_version     = CASE WHEN excluded.served_model_version <> '' THEN excluded.served_model_version ELSE recipes.served_model_version END,
			license_ref              = excluded.license_ref,
			proprietary_lineage      = CASE WHEN recipes.proprietary_lineage = 1 THEN 1 ELSE excluded.proprietary_lineage END,
			judge_tainted            = CASE WHEN recipes.judge_tainted = 1 THEN 1 ELSE excluded.judge_tainted END,
			verify_status            = CASE WHEN recipes.verified_pass = 1 AND excluded.verify_status = 'not_run' THEN recipes.verify_status ELSE excluded.verify_status END,
			verified_pass            = CASE WHEN recipes.verified_pass = 1 AND excluded.verify_status = 'not_run' THEN 1 ELSE excluded.verified_pass END,
			source_license           = CASE
				WHEN recipes.proprietary_lineage = 1 THEN 'Proprietary-NoTrain'
				WHEN recipes.source_license = 'GaltOps-Commercial' OR recipes.commercial_cartridge_ref <> '' THEN
					CASE WHEN excluded.proprietary_lineage = 1 THEN 'Proprietary-NoTrain' ELSE 'GaltOps-Commercial' END
				ELSE excluded.source_license
			END,
			trainable                = CASE
				WHEN recipes.proprietary_lineage = 1 OR recipes.judge_tainted = 1 OR recipes.source_license = 'GaltOps-Commercial' OR recipes.commercial_cartridge_ref <> '' THEN 0
				WHEN recipes.verified_pass = 1 AND excluded.verify_status = 'not_run' THEN recipes.trainable
				ELSE excluded.trainable
			END,
			training_eligible        = CASE
				WHEN recipes.proprietary_lineage = 1 OR recipes.judge_tainted = 1 OR recipes.source_license = 'GaltOps-Commercial' OR recipes.commercial_cartridge_ref <> '' THEN 0
				WHEN recipes.verified_pass = 1 AND excluded.verify_status = 'not_run' THEN recipes.training_eligible
				ELSE excluded.training_eligible
			END,
			training_judge_eligible  = CASE
				WHEN recipes.proprietary_lineage = 1 OR recipes.judge_tainted = 1 OR recipes.source_license = 'GaltOps-Commercial' OR recipes.commercial_cartridge_ref <> '' THEN 0
				ELSE excluded.training_judge_eligible
			END,
			commercial_cartridge_ref = CASE WHEN recipes.commercial_cartridge_ref <> '' THEN recipes.commercial_cartridge_ref ELSE excluded.commercial_cartridge_ref END,
			commercial_bundle_serial = CASE WHEN recipes.commercial_bundle_serial <> '' THEN recipes.commercial_bundle_serial ELSE excluded.commercial_bundle_serial END,
			superseded_by            = COALESCE(excluded.superseded_by, recipes.superseded_by),
			status                   = CASE WHEN recipes.status = 'flagged' AND excluded.status = 'active' THEN 'flagged' ELSE excluded.status END,
			last_verified_at         = COALESCE(excluded.last_verified_at, recipes.last_verified_at),
			updated_at               = excluded.updated_at
		RETURNING id, rowid_seq
	`,
		r.ID, r.SigHash, r.Title, r.Intent, r.CapabilityTag, r.LangStack, r.SolutionPattern,
		r.OriginProvider, strings.TrimSpace(r.OriginModel), strings.TrimSpace(r.OriginExecutionID),
		string(dec.OriginClass), string(dec.BillingPrivacyTier), reqModel, servedVer, dec.LicenseRef,
		string(dec.TOSClass), boolToInt(dec.ProprietaryLineage), boolToInt(dec.JudgeTainted),
		string(dec.VerifyStatus), boolToInt(dec.VerifiedPass), dec.SourceLicense, boolToInt(dec.Trainable),
		boolToInt(dec.TrainingEligible), boolToInt(dec.TrainingJudgeEligible),
		commRef, commSerial,
		r.Version, supVal, string(r.Status),
		r.UseCount, r.PassCount, r.FailCount, r.FlaggedFailBaseline, r.AvgAdaptTokens,
		lastVerVal, nowStr, nowStr,
	).Scan(&persistedID, &rowSeq)
	if err != nil {
		return "", fmt.Errorf("upsert recipe %q: %w", r.Title, err)
	}

	if len(vecBlob) > 0 {
		// Virtual tables in SQLite do not support ON CONFLICT UPSERT; delete then insert atomically.
		if _, err := tx.ExecContext(ctx, `DELETE FROM recipes_vec WHERE rowid = ?`, rowSeq); err != nil {
			return "", fmt.Errorf("delete old recipe vector: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recipes_vec(rowid, embedding) VALUES (?, ?)`, rowSeq, vecBlob); err != nil {
			return "", fmt.Errorf("insert recipe vector: %w", err)
		}
	} else if textChanged {
		// Never leave a stale vector behind when recipe text changes without re-embedding.
		if _, err := tx.ExecContext(ctx, `DELETE FROM recipes_vec WHERE rowid = ?`, rowSeq); err != nil {
			return "", fmt.Errorf("evict stale recipe vector: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit upsert recipe: %w", err)
	}
	return persistedID, nil
}

// DeleteRecipe removes a recipe and its vector index entry atomically.
func (s *SQLite) DeleteRecipe(ctx context.Context, id string) error {
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete recipe tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var rowSeq int64
	if err := tx.QueryRowContext(ctx, `SELECT rowid_seq FROM recipes WHERE id = ?`, strings.TrimSpace(id)).Scan(&rowSeq); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: recipe %q", ErrNotFound, id)
		}
		return fmt.Errorf("lookup recipe rowid_seq: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recipes_vec WHERE rowid = ?`, rowSeq); err != nil {
		return fmt.Errorf("delete recipe vector: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recipes WHERE rowid_seq = ?`, rowSeq); err != nil {
		return fmt.Errorf("delete recipe row: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete recipe %q: %w", id, err)
	}
	return nil
}

// GetRecipe fetches one recipe by its stable string ID.
func (s *SQLite) GetRecipe(ctx context.Context, id string) (Recipe, error) {
	row := s.reader.QueryRowContext(ctx, recipeSelectColumns+` FROM recipes WHERE id = ?`, strings.TrimSpace(id))
	rec, err := scanRecipeRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Recipe{}, fmt.Errorf("%w: recipe %q", ErrNotFound, id)
		}
		return Recipe{}, fmt.Errorf("scan recipe %q: %w", id, err)
	}
	return rec, nil
}

const recipeSelectColumns = `
	SELECT
		rowid_seq, id, sig_hash, title, intent, capability_tag, lang_stack, solution_pattern,
		origin_provider, origin_model, origin_execution_id,
		origin_class, billing_privacy_tier, requested_model, served_model_version, license_ref,
		tos_class, proprietary_lineage, judge_tainted,
		verify_status, verified_pass, source_license, trainable,
		training_eligible, training_judge_eligible,
		commercial_cartridge_ref, commercial_bundle_serial,
		version, COALESCE(superseded_by, ''), status,
		use_count, pass_count, fail_count, flagged_fail_baseline, avg_adapt_tokens,
		last_verified_at, created_at, updated_at
`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecipeRow(rs rowScanner) (Recipe, error) {
	var r Recipe
	var originClassStr, privacyStr, tosStr, verStatusStr, statusStr, createdStr, updatedStr string
	var lineageInt, judgeTaintInt, verPassInt, trainInt, trainEligInt, judgeEligInt int
	var lastVerNull sql.NullString

	err := rs.Scan(
		&r.RowIDSeq, &r.ID, &r.SigHash, &r.Title, &r.Intent, &r.CapabilityTag, &r.LangStack, &r.SolutionPattern,
		&r.OriginProvider, &r.OriginModel, &r.OriginExecutionID,
		&originClassStr, &privacyStr, &r.RequestedModel, &r.ServedModelVersion, &r.LicenseRef,
		&tosStr, &lineageInt, &judgeTaintInt,
		&verStatusStr, &verPassInt, &r.SourceLicense, &trainInt,
		&trainEligInt, &judgeEligInt,
		&r.CommercialCartridgeRef, &r.CommercialBundleSerial,
		&r.Version, &r.SupersededBy, &statusStr,
		&r.UseCount, &r.PassCount, &r.FailCount, &r.FlaggedFailBaseline, &r.AvgAdaptTokens,
		&lastVerNull, &createdStr, &updatedStr,
	)
	if err != nil {
		return Recipe{}, err
	}
	r.OriginClass = provenance.OriginClass(originClassStr)
	r.BillingPrivacyTier = provenance.BillingPrivacyTier(privacyStr)
	r.TOSClass = provenance.TOSClass(tosStr)
	r.ProprietaryLineage = lineageInt == 1
	r.JudgeTainted = judgeTaintInt == 1
	r.VerifyStatus = provenance.VerifyStatus(verStatusStr)
	r.VerifiedPass = verPassInt == 1
	r.Trainable = trainInt == 1
	r.TrainingEligible = trainEligInt == 1
	r.TrainingJudgeEligible = judgeEligInt == 1
	r.Status = RecipeStatus(statusStr)
	if lastVerNull.Valid && lastVerNull.String != "" {
		if t, err := time.Parse(timeFormatUTC, lastVerNull.String); err == nil {
			r.LastVerifiedAt = &t
		}
	}
	r.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
	r.UpdatedAt, _ = time.Parse(timeFormatUTC, updatedStr)
	return r, nil
}

// SearchRecipes performs hybrid FTS5 + sqlite-vec retrieval within a consistent
// read-only WAL snapshot and fuses rankings using Reciprocal Rank Fusion:
//
//	score(d) = sum_{r in {fts, vec}} 1.0 / (60 + rank_r(d))
func (s *SQLite) SearchRecipes(ctx context.Context, q SearchQuery) ([]ScoredRecipe, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 5
	}
	candK := limit * 4
	if candK < 20 {
		candK = 20
	}
	if candK > 200 {
		candK = 200
	}

	var vecBlob []byte
	if len(q.Embedding) > 0 {
		var err error
		vecBlob, err = s.serializeAndValidateVector(q.Embedding)
		if err != nil {
			return nil, err
		}
	}
	ftsExpr := SanitizeFTS5Query(q.Text)
	if ftsExpr == "" && len(vecBlob) == 0 {
		return nil, nil
	}

	capTag := strings.TrimSpace(q.CapabilityTag)
	incFlagged := boolToInt(q.IncludeFlagged)

	tx, err := s.reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin read-only search tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	type accum struct {
		score   float64
		ftsRank int
		vecRank int
		cosDist float64
	}
	byRowID := make(map[int64]*accum)

	if ftsExpr != "" {
		rows, err := tx.QueryContext(ctx, `
			SELECT r.rowid_seq
			FROM recipes_fts f
			JOIN recipes r ON r.rowid_seq = f.rowid
			WHERE recipes_fts MATCH ?
			  AND (? = '' OR r.capability_tag = ?)
			  AND ((? = 1 AND r.status IN ('active', 'flagged')) OR (? = 0 AND r.status = 'active'))
			ORDER BY bm25(recipes_fts, 5.0, 3.0, 0.5, 0.5, 2.0) ASC, r.rowid_seq ASC
			LIMIT ?
		`, ftsExpr, capTag, capTag, incFlagged, incFlagged, candK)
		if err != nil {
			return nil, fmt.Errorf("fts5 search (%q): %w", ftsExpr, err)
		}
		rank := 0
		for rows.Next() {
			var seq int64
			if err := rows.Scan(&seq); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("scan fts5 rowid: %w", err)
			}
			rank++
			ac := byRowID[seq]
			if ac == nil {
				ac = &accum{}
				byRowID[seq] = ac
			}
			ac.ftsRank = rank
			ac.score += 1.0 / (rrfK + float64(rank))
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("iterate fts5 rows: %w", err)
		}
		_ = rows.Close()
	}

	if len(vecBlob) > 0 {
		// Pre-filter rowid IN (...) inside the vec0 MATCH query so status/tag
		// filtering happens during KNN selection rather than starving post-join results.
		rows, err := tx.QueryContext(ctx, `
			SELECT rowid, distance
			FROM recipes_vec
			WHERE embedding MATCH ? AND k = ?
			  AND rowid IN (
			      SELECT rowid_seq FROM recipes
			      WHERE (? = '' OR capability_tag = ?)
			        AND ((? = 1 AND status IN ('active', 'flagged')) OR (? = 0 AND status = 'active'))
			  )
			ORDER BY distance
		`, vecBlob, candK, capTag, capTag, incFlagged, incFlagged)
		if err != nil {
			return nil, fmt.Errorf("sqlite-vec knn search: %w", err)
		}
		type vecHit struct {
			seq  int64
			dist float64
		}
		var vecHits []vecHit
		for rows.Next() {
			var seq int64
			var dist float64
			if err := rows.Scan(&seq, &dist); err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("scan vec0 row: %w", err)
			}
			vecHits = append(vecHits, vecHit{seq: seq, dist: dist})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("iterate vec0 rows: %w", err)
		}
		_ = rows.Close()

		// vec0 only permits a single ORDER BY distance clause in xBestIndex, so
		// we break exact distance ties deterministically by rowid in Go.
		sort.SliceStable(vecHits, func(i, j int) bool {
			if math.Abs(vecHits[i].dist-vecHits[j].dist) > 1e-12 {
				return vecHits[i].dist < vecHits[j].dist
			}
			return vecHits[i].seq < vecHits[j].seq
		})
		for idx, vh := range vecHits {
			rank := idx + 1
			ac := byRowID[vh.seq]
			if ac == nil {
				ac = &accum{}
				byRowID[vh.seq] = ac
			}
			ac.vecRank = rank
			ac.cosDist = vh.dist
			ac.score += 1.0 / (rrfK + float64(rank))
		}
	}

	if len(byRowID) == 0 {
		return nil, nil
	}

	seqs := make([]int64, 0, len(byRowID))
	placeholders := make([]string, 0, len(byRowID))
	args := make([]any, 0, len(byRowID))
	for seq := range byRowID {
		seqs = append(seqs, seq)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for _, seq := range seqs {
		placeholders = append(placeholders, "?")
		args = append(args, seq)
	}

	hydRows, err := tx.QueryContext(ctx,
		recipeSelectColumns+` FROM recipes WHERE rowid_seq IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("hydrate matched recipes: %w", err)
	}
	defer hydRows.Close()

	scored := make([]ScoredRecipe, 0, len(byRowID))
	for hydRows.Next() {
		rec, err := scanRecipeRow(hydRows)
		if err != nil {
			return nil, fmt.Errorf("scan hydrated recipe: %w", err)
		}
		ac := byRowID[rec.RowIDSeq]
		scored = append(scored, ScoredRecipe{
			Recipe:         rec,
			RRFScore:       ac.score,
			FTSRank:        ac.ftsRank,
			VecRank:        ac.vecRank,
			CosineDistance: ac.cosDist,
		})
	}
	if err := hydRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate hydrated recipes: %w", err)
	}

	sort.Slice(scored, func(i, j int) bool {
		if math.Abs(scored[i].RRFScore-scored[j].RRFScore) > 1e-12 {
			return scored[i].RRFScore > scored[j].RRFScore
		}
		if scored[i].Recipe.PassCount != scored[j].Recipe.PassCount {
			return scored[i].Recipe.PassCount > scored[j].Recipe.PassCount
		}
		return scored[i].Recipe.ID < scored[j].Recipe.ID
	})

	if len(scored) > limit {
		scored = scored[:limit]
	}
	return scored, nil
}

// RecordExecution logs an execution, enforces clean-room provenance against the
// provider's stored tos_class AND any upstream recipe/parent lineage, updates
// provider monthly spend, updates linked recipe pass/fail telemetry, and
// auto-enqueues brittle recipes (fail_count - baseline >= 2 && pass_rate < 0.80)
// into review_queue.
func (s *SQLite) RecordExecution(ctx context.Context, exec ExecutionRecord) (ExecutionRecord, error) {
	exec.ProviderID = strings.TrimSpace(exec.ProviderID)
	exec.ModelName = strings.TrimSpace(exec.ModelName)
	exec.CapabilityTag = strings.TrimSpace(exec.CapabilityTag)
	exec.ProjectName = strings.TrimSpace(exec.ProjectName)
	exec.TaskTier = strings.TrimSpace(exec.TaskTier)
	if exec.ProviderID == "" || exec.ModelName == "" || exec.CapabilityTag == "" {
		return ExecutionRecord{}, errors.New("store: execution provider_id, model_name, and capability_tag are required")
	}
	if exec.ProjectName == "" {
		exec.ProjectName = "default"
	}
	if exec.TaskTier == "" {
		exec.TaskTier = "local"
	}
	if exec.PromptTokens < 0 || exec.OutputTokens < 0 || exec.CachedTokens < 0 || exec.CalibratedPromptBytes < 0 || exec.CalibratedPromptTokens < 0 || exec.EstCostUSD < 0 || exec.LatencyMS < 0 {
		return ExecutionRecord{}, errors.New("store: token counts, cost, and latency must be non-negative")
	}
	if exec.ID == "" {
		id, err := newHexID()
		if err != nil {
			return ExecutionRecord{}, err
		}
		exec.ID = id
	}
	if exec.CreatedAt.IsZero() {
		exec.CreatedAt = time.Now().UTC()
	} else {
		exec.CreatedAt = exec.CreatedAt.UTC()
	}

	// Normalize deduplicated recipe hint IDs while keeping exec.RecipeID primary.
	recipeIDs := normalizeRecipeIDs(exec.RecipeID, exec.RecipeIDs)
	exec.RecipeIDs = recipeIDs
	if len(recipeIDs) > 0 {
		exec.RecipeID = recipeIDs[0]
	} else {
		exec.RecipeID = ""
	}

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("begin record execution tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var provKindStr, provTOSStr, prevSpendMonth string
	var prevSpentUSD float64
	err = tx.QueryRowContext(ctx,
		`SELECT kind, tos_class, spent_month_usd, spend_month FROM providers WHERE id = ? AND kind <> 'system'`,
		exec.ProviderID,
	).Scan(&provKindStr, &provTOSStr, &prevSpentUSD, &prevSpendMonth)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ExecutionRecord{}, fmt.Errorf("%w: provider %q", ErrNotFound, exec.ProviderID)
		}
		return ExecutionRecord{}, fmt.Errorf("lookup provider %q: %w", exec.ProviderID, err)
	}

	// Inspect parent execution and every injected recipe hint for proprietary, judge, or commercial taint.
	tainted := exec.ProprietaryLineage
	judgeTainted := exec.JudgeTainted
	commRef := strings.TrimSpace(exec.CommercialCartridgeRef)
	commSerial := strings.TrimSpace(exec.CommercialBundleSerial)
	commercialTainted := strings.TrimSpace(exec.SourceLicense) == provenance.LicenseGaltOpsCommercial || commRef != ""

	if parentID := strings.TrimSpace(exec.ParentExecutionID); parentID != "" {
		var parentLineage, parentJudgeTaint int
		var parentTOS, parentLic, parentCommRef, parentCommSerial string
		if err := tx.QueryRowContext(ctx,
			`SELECT proprietary_lineage, judge_tainted, tos_class, source_license, commercial_cartridge_ref, commercial_bundle_serial FROM executions WHERE id = ?`, parentID,
		).Scan(&parentLineage, &parentJudgeTaint, &parentTOS, &parentLic, &parentCommRef, &parentCommSerial); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ExecutionRecord{}, fmt.Errorf("%w: parent_execution_id %q", ErrNotFound, parentID)
			}
			return ExecutionRecord{}, fmt.Errorf("lookup parent execution %q: %w", parentID, err)
		}
		if parentLineage == 1 || provenance.TOSClass(parentTOS) == provenance.TOSProprietary {
			tainted = true
		}
		if parentJudgeTaint == 1 {
			judgeTainted = true
		}
		if parentLic == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(parentCommRef) != "" {
			commercialTainted = true
			if commRef == "" {
				commRef = strings.TrimSpace(parentCommRef)
			}
			if commSerial == "" {
				commSerial = strings.TrimSpace(parentCommSerial)
			}
		}
	}

	for _, rid := range recipeIDs {
		var recLineage int
		var recTOS, recLic, recCommRef, recCommSerial string
		if err := tx.QueryRowContext(ctx,
			`SELECT proprietary_lineage, tos_class, source_license, commercial_cartridge_ref, commercial_bundle_serial FROM recipes WHERE id = ?`, rid,
		).Scan(&recLineage, &recTOS, &recLic, &recCommRef, &recCommSerial); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ExecutionRecord{}, fmt.Errorf("%w: recipe %q", ErrNotFound, rid)
			}
			return ExecutionRecord{}, fmt.Errorf("lookup recipe %q lineage: %w", rid, err)
		}
		// Notice: recLineage == 1 (proprietary_lineage) propagates to derived runs so
		// second-hop RAG reuse of a proprietary-steered fix never leaks into LoRA weights,
		// whereas post-hoc judge_tainted=1 on a pure local recipe does NOT poison future local RAG runs.
		if recLineage == 1 || provenance.TOSClass(recTOS) == provenance.TOSProprietary {
			tainted = true
		}
		if recLic == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(recCommRef) != "" {
			commercialTainted = true
			if commRef == "" {
				commRef = strings.TrimSpace(recCommRef)
			}
			if commSerial == "" {
				commSerial = strings.TrimSpace(recCommSerial)
			}
		}
	}

	reqModel := strings.TrimSpace(exec.RequestedModel)
	if reqModel == "" {
		reqModel = exec.ModelName
	}
	servedVer := strings.TrimSpace(exec.ServedModelVersion)
	if servedVer == "" {
		servedVer = exec.ModelName
	}
	effOrigin, effPrivacy := resolveStoreOriginAndPrivacy(
		exec.ProviderID, provenance.ProviderKind(provKindStr), provenance.TOSClass(provTOSStr),
		exec.ModelName, exec.OriginClass, exec.BillingPrivacyTier, exec.OpenRouterTrainingVerified,
	)

	dec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                provenance.TOSClass(provTOSStr),
		OriginClass:                effOrigin,
		BillingPrivacyTier:         effPrivacy,
		ModelName:                  exec.ModelName,
		ServedModelVersion:         servedVer,
		DeclaredLicense:            exec.SourceLicense,
		LicenseRef:                 exec.LicenseRef,
		VerifyStatus:               exec.VerifyStatus,
		RequestedTrainable:         exec.Trainable || exec.TrainingEligible,
		ProprietaryTainted:         tainted,
		CommercialTainted:          commercialTainted,
		JudgeTainted:               judgeTainted,
		OpenRouterTrainingVerified: exec.OpenRouterTrainingVerified,
		LicensePolicy:              s.LicensePolicy(),
	})
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("evaluate execution provenance: %w", err)
	}

	exec.RequestedModel = reqModel
	exec.ServedModelVersion = servedVer
	exec.OriginClass = dec.OriginClass
	exec.BillingPrivacyTier = dec.BillingPrivacyTier
	exec.TOSClass = dec.TOSClass
	exec.ProprietaryLineage = dec.ProprietaryLineage
	exec.JudgeTainted = dec.JudgeTainted
	exec.VerifyStatus = dec.VerifyStatus
	exec.VerifiedPass = dec.VerifiedPass
	exec.SourceLicense = dec.SourceLicense
	exec.LicenseRef = dec.LicenseRef
	exec.Trainable = dec.Trainable
	exec.TrainingEligible = dec.TrainingEligible
	exec.TrainingJudgeEligible = dec.TrainingJudgeEligible
	exec.CommercialCartridgeRef = commRef
	exec.CommercialBundleSerial = commSerial

	createdStr := formatUTC(exec.CreatedAt)
	var parentVal, primaryRecVal any
	if strings.TrimSpace(exec.ParentExecutionID) != "" {
		parentVal = strings.TrimSpace(exec.ParentExecutionID)
	}
	if exec.RecipeID != "" {
		primaryRecVal = exec.RecipeID
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO executions (
			id, parent_execution_id, project_name, task_tier, capability_tag,
			provider_id, model_name, requested_model, served_model_version,
			origin_class, billing_privacy_tier, license_ref,
			recipe_id,
			prompt_tokens, output_tokens, cached_tokens, est_cost_usd,
			tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass,
			source_license, trainable, training_eligible, training_judge_eligible,
			commercial_cartridge_ref, commercial_bundle_serial,
			latency_ms, prompt_text, output_text, failure_excerpt, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		exec.ID, parentVal, exec.ProjectName, exec.TaskTier, exec.CapabilityTag,
		exec.ProviderID, exec.ModelName, exec.RequestedModel, exec.ServedModelVersion,
		string(exec.OriginClass), string(exec.BillingPrivacyTier), exec.LicenseRef,
		primaryRecVal,
		exec.PromptTokens, exec.OutputTokens, exec.CachedTokens, exec.EstCostUSD,
		string(exec.TOSClass), boolToInt(exec.ProprietaryLineage), boolToInt(exec.JudgeTainted),
		string(exec.VerifyStatus), boolToInt(exec.VerifiedPass),
		exec.SourceLicense, boolToInt(exec.Trainable), boolToInt(exec.TrainingEligible), boolToInt(exec.TrainingJudgeEligible),
		exec.CommercialCartridgeRef, exec.CommercialBundleSerial,
		exec.LatencyMS, exec.PromptText, exec.OutputText, exec.FailureExcerpt, createdStr,
	)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("insert execution %q: %w", exec.ID, err)
	}

	for rank, rid := range recipeIDs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO execution_recipes (execution_id, recipe_id, rank) VALUES (?, ?, ?)`,
			exec.ID, rid, rank,
		); err != nil {
			return ExecutionRecord{}, fmt.Errorf("link execution recipe %q: %w", rid, err)
		}
	}

	// Roll over or accumulate monthly USD spend on the provider row.
	// When exec.SpendAlreadyCommitted is true, MeteredOpenAIClient already reserved
	// and reconciled EstCostUSD (including any UTC month rollover at completion time)
	// inside providers.spent_month_usd via ReserveProviderSpend / ReconcileProviderSpend,
	// so RecordExecution must never overwrite or double-count that committed balance.
	if !exec.SpendAlreadyCommitted {
		execMonth := exec.CreatedAt.Format(monthFormatUTC)
		if exec.EstCostUSD > 0 || prevSpendMonth != execMonth {
			baseSpend := prevSpentUSD
			if prevSpendMonth != execMonth {
				baseSpend = 0.0
			}
			newSpend := baseSpend + exec.EstCostUSD
			if _, err := tx.ExecContext(ctx,
				`UPDATE providers SET spent_month_usd = ?, spend_month = ?, updated_at = ? WHERE id = ?`,
				newSpend, execMonth, createdStr, exec.ProviderID,
			); err != nil {
				return ExecutionRecord{}, fmt.Errorf("update provider spend: %w", err)
			}
		}
	}

	// Update usage, rolling adaptation tokens, pass/fail counters, and review_queue
	// auto-flagging for each recipe referenced by this execution.
	adaptToks := float64(exec.PromptTokens + exec.OutputTokens)
	for _, rid := range recipeIDs {
		if err := s.updateRecipeStatsTx(ctx, tx, rid, exec.VerifyStatus, adaptToks, createdStr); err != nil {
			return ExecutionRecord{}, err
		}
	}

	// Closed-loop token calibration: ONLY update when single-turn non-multimodal
	// full-wire CalibratedPromptBytes and CalibratedPromptTokens are observed
	// (never dividing short PromptText by multi-turn cumulative PromptTokens).
	if exec.CalibratedPromptBytes > 0 && exec.CalibratedPromptTokens > 0 {
		obsBPT := float64(exec.CalibratedPromptBytes) / float64(exec.CalibratedPromptTokens)
		if obsBPT < 1.0 {
			obsBPT = 1.0
		} else if obsBPT > 12.0 {
			obsBPT = 12.0
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO model_token_calibration (provider_id, model_name, ewma_bytes_per_token, sample_count, updated_at)
			VALUES (?, ?, ?, 1, ?)
			ON CONFLICT(provider_id, model_name) DO UPDATE SET
				ewma_bytes_per_token = (0.75 * model_token_calibration.ewma_bytes_per_token) + (0.25 * excluded.ewma_bytes_per_token),
				sample_count         = model_token_calibration.sample_count + 1,
				updated_at           = excluded.updated_at
		`, exec.ProviderID, exec.ModelName, obsBPT, createdStr); err != nil {
			return ExecutionRecord{}, fmt.Errorf("update model_token_calibration: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return ExecutionRecord{}, fmt.Errorf("commit record execution: %w", err)
	}
	return exec, nil
}

// FinalizeExecutionVerification updates an execution that initially completed
// with VerifyNotRun (e.g. during `--mode shadow` before operator APPROVE or
// during a parallel Batcher wave before the DAG level-barrier verification)
// once deterministic verification finishes, re-evaluating ADR-001 clean-room
// provenance so clean open-permissive verified runs promote to trainable=true.
func (s *SQLite) FinalizeExecutionVerification(
	ctx context.Context,
	exec ExecutionRecord,
	verStatus provenance.VerifyStatus,
	failureExcerpt string,
	requestedTrainable bool,
) (ExecutionRecord, error) {
	if strings.TrimSpace(exec.ID) == "" {
		return ExecutionRecord{}, errors.New("store: execution id is required")
	}

	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return ExecutionRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevVerStatus, dbTOSStr, dbOriginStr, dbPrivacyStr, dbModelName, dbServedVer, dbLic, dbLicRef, dbCommRef string
	var dbLineageInt, dbJudgeTaintInt int
	if err := tx.QueryRowContext(ctx, `
		SELECT verify_status, tos_class, origin_class, billing_privacy_tier, model_name,
		       served_model_version, source_license, license_ref, commercial_cartridge_ref,
		       proprietary_lineage, judge_tainted
		FROM executions WHERE id = ?
	`, exec.ID).Scan(&prevVerStatus, &dbTOSStr, &dbOriginStr, &dbPrivacyStr, &dbModelName,
		&dbServedVer, &dbLic, &dbLicRef, &dbCommRef, &dbLineageInt, &dbJudgeTaintInt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ExecutionRecord{}, fmt.Errorf("%w: execution %q", ErrNotFound, exec.ID)
		}
		return ExecutionRecord{}, fmt.Errorf("lookup execution %q verification: %w", exec.ID, err)
	}

	orVerified := dbOriginStr == string(provenance.OriginOpenRouterOpenWeight) && dbPrivacyStr == string(provenance.PrivacyPaidZDR)
	dec, err := provenance.Evaluate(provenance.Input{
		ProviderTOS:                provenance.TOSClass(dbTOSStr),
		OriginClass:                provenance.OriginClass(dbOriginStr),
		BillingPrivacyTier:         provenance.BillingPrivacyTier(dbPrivacyStr),
		ModelName:                  dbModelName,
		ServedModelVersion:         dbServedVer,
		DeclaredLicense:            dbLic,
		LicenseRef:                 dbLicRef,
		VerifyStatus:               verStatus,
		RequestedTrainable:         requestedTrainable,
		ProprietaryTainted:         dbLineageInt == 1 || exec.ProprietaryLineage,
		CommercialTainted:          dbLic == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(dbCommRef) != "",
		JudgeTainted:               dbJudgeTaintInt == 1 || exec.JudgeTainted,
		OpenRouterTrainingVerified: orVerified,
		LicensePolicy:              s.LicensePolicy(),
	})
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("evaluate finalized provenance: %w", err)
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE executions
		SET verify_status = ?, verified_pass = ?, trainable = ?, training_eligible = ?, training_judge_eligible = ?,
		    source_license = ?, license_ref = ?, failure_excerpt = ?
		WHERE id = ?
	`, string(dec.VerifyStatus), boolToInt(dec.VerifiedPass), boolToInt(dec.Trainable),
		boolToInt(dec.TrainingEligible), boolToInt(dec.TrainingJudgeEligible),
		dec.SourceLicense, dec.LicenseRef, failureExcerpt, exec.ID)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("update execution %q verification: %w", exec.ID, err)
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return ExecutionRecord{}, fmt.Errorf("%w: execution %q", ErrNotFound, exec.ID)
	}

	if prevVerStatus == string(provenance.VerifyNotRun) &&
		(dec.VerifyStatus == provenance.VerifyPassed || dec.VerifyStatus == provenance.VerifyFailed) {
		recipeIDs := normalizeRecipeIDs(exec.RecipeID, exec.RecipeIDs)
		if len(recipeIDs) == 0 {
			rRows, qErr := tx.QueryContext(ctx, `SELECT recipe_id FROM execution_recipes WHERE execution_id = ? ORDER BY rank ASC`, exec.ID)
			if qErr != nil {
				return ExecutionRecord{}, fmt.Errorf("query execution_recipes for %q: %w", exec.ID, qErr)
			}
			for rRows.Next() {
				var rid string
				if sErr := rRows.Scan(&rid); sErr != nil {
					_ = rRows.Close()
					return ExecutionRecord{}, fmt.Errorf("scan execution_recipes for %q: %w", exec.ID, sErr)
				}
				recipeIDs = append(recipeIDs, rid)
			}
			if rErr := rRows.Err(); rErr != nil {
				_ = rRows.Close()
				return ExecutionRecord{}, fmt.Errorf("iterate execution_recipes for %q: %w", exec.ID, rErr)
			}
			_ = rRows.Close()
			recipeIDs = normalizeRecipeIDs("", recipeIDs)
		}
		nowStr := formatUTC(time.Now().UTC())
		for _, rid := range recipeIDs {
			if err := s.applyRecipeStatsTx(ctx, tx, rid, dec.VerifyStatus, 0, false, nowStr); err != nil {
				return ExecutionRecord{}, err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return ExecutionRecord{}, err
	}

	exec.VerifyStatus = dec.VerifyStatus
	exec.VerifiedPass = dec.VerifiedPass
	exec.Trainable = dec.Trainable
	exec.TrainingEligible = dec.TrainingEligible
	exec.TrainingJudgeEligible = dec.TrainingJudgeEligible
	exec.OriginClass = dec.OriginClass
	exec.BillingPrivacyTier = dec.BillingPrivacyTier
	exec.SourceLicense = dec.SourceLicense
	exec.LicenseRef = dec.LicenseRef
	exec.FailureExcerpt = failureExcerpt
	return exec, nil
}

// MarkExecutionJudgeTainted atomically sets judge_tainted = 1 (and training_eligible = 0,
// trainable = 0, training_judge_eligible = 0) on execID and any recipes captured from
// execID, WITHOUT setting proprietary_lineage = 1 so the cached recipe remains usable
// in local RAG retrieval without transitively poisoning unrelated future local runs.
func (s *SQLite) MarkExecutionJudgeTainted(ctx context.Context, execID string) error {
	trimmed := strings.TrimSpace(execID)
	if trimmed == "" {
		return nil
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		UPDATE executions
		SET judge_tainted = 1, trainable = 0, training_eligible = 0, training_judge_eligible = 0
		WHERE id = ?
	`, trimmed); err != nil {
		return fmt.Errorf("mark execution %q judge_tainted: %w", trimmed, err)
	}
	nowStr := formatUTC(time.Now().UTC())
	if _, err := tx.ExecContext(ctx, `
		UPDATE recipes
		SET judge_tainted = 1, trainable = 0, training_eligible = 0, training_judge_eligible = 0, updated_at = ?
		WHERE origin_execution_id = ?
	`, nowStr, trimmed); err != nil {
		return fmt.Errorf("mark recipes for execution %q judge_tainted: %w", trimmed, err)
	}
	return tx.Commit()
}

// IsExecutionCommercialTainted reports whether execID carries GaltOps-Commercial provenance.
func (s *SQLite) IsExecutionCommercialTainted(ctx context.Context, execID string) (bool, string, string, error) {
	trimmed := strings.TrimSpace(execID)
	if trimmed == "" {
		return false, "", "", nil
	}
	var lic, commRef, commSerial string
	err := s.reader.QueryRowContext(ctx,
		`SELECT source_license, commercial_cartridge_ref, commercial_bundle_serial FROM executions WHERE id = ?`,
		trimmed,
	).Scan(&lic, &commRef, &commSerial)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, "", "", fmt.Errorf("%w: parent_execution_id %q", ErrNotFound, trimmed)
		}
		return false, "", "", fmt.Errorf("query parent execution %q commercial taint: %w", trimmed, err)
	}
	isComm := lic == provenance.LicenseGaltOpsCommercial || strings.TrimSpace(commRef) != ""
	return isComm, strings.TrimSpace(commRef), strings.TrimSpace(commSerial), nil
}

// IsExecutionTainted reports whether an existing execution carries proprietary
// lineage or a proprietary ToS class (read-only snapshot check used by
// router.Plan so dry-run provenance projections reflect ParentExecutionID taint).
func (s *SQLite) IsExecutionTainted(ctx context.Context, execID string) (bool, error) {
	trimmed := strings.TrimSpace(execID)
	if trimmed == "" {
		return false, nil
	}
	var lineage int
	var tosStr string
	err := s.reader.QueryRowContext(ctx,
		`SELECT proprietary_lineage, tos_class FROM executions WHERE id = ?`,
		trimmed,
	).Scan(&lineage, &tosStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("%w: parent_execution_id %q", ErrNotFound, trimmed)
		}
		return false, fmt.Errorf("query parent execution %q lineage: %w", trimmed, err)
	}
	return lineage == 1 || provenance.TOSClass(tosStr) == provenance.TOSProprietary, nil
}

func (s *SQLite) updateRecipeStatsTx(
	ctx context.Context,
	tx *sql.Tx,
	recipeID string,
	verStatus provenance.VerifyStatus,
	adaptToks float64,
	nowStr string,
) error {
	return s.applyRecipeStatsTx(ctx, tx, recipeID, verStatus, adaptToks, true, nowStr)
}

func (s *SQLite) applyRecipeStatsTx(
	ctx context.Context,
	tx *sql.Tx,
	recipeID string,
	verStatus provenance.VerifyStatus,
	adaptToks float64,
	incrementUse bool,
	nowStr string,
) error {
	var useCount, passCount, failCount, baseline int
	var avgToks float64
	var statusStr string
	var lastVerNull sql.NullString

	err := tx.QueryRowContext(ctx, `
		SELECT use_count, pass_count, fail_count, flagged_fail_baseline, avg_adapt_tokens, status, last_verified_at
		FROM recipes WHERE id = ?
	`, recipeID).Scan(&useCount, &passCount, &failCount, &baseline, &avgToks, &statusStr, &lastVerNull)
	if err != nil {
		if !incrementUse && errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return fmt.Errorf("read recipe stats %q: %w", recipeID, err)
	}

	newUse := useCount
	newAvg := avgToks
	if incrementUse {
		newUse = useCount + 1
		newAvg = ((avgToks * float64(useCount)) + adaptToks) / float64(newUse)
	}
	newPass := passCount
	newFail := failCount
	newStatus := statusStr
	var lastVerVal any
	if lastVerNull.Valid {
		lastVerVal = lastVerNull.String
	}

	switch verStatus {
	case provenance.VerifyPassed:
		newPass++
		lastVerVal = nowStr
	case provenance.VerifyFailed:
		newFail++
	case provenance.VerifyNotRun:
		// Do not alter pass_count or fail_count on unverified / dry-run executions.
	}

	shouldFlag := false
	var flagReason string
	if verStatus == provenance.VerifyFailed {
		windowFails := newFail - baseline
		totalVerified := newPass + newFail
		passRate := 0.0
		if totalVerified > 0 {
			passRate = float64(newPass) / float64(totalVerified)
		}
		if windowFails >= 2 && passRate < 0.80 {
			shouldFlag = true
			if newStatus == string(RecipeStatusActive) {
				newStatus = string(RecipeStatusFlagged)
			}
			flagReason = fmt.Sprintf(
				"auto-flagged: %d failures since baseline (pass_rate=%.1f%% < 80.0%%, pass=%d, fail=%d)",
				windowFails, passRate*100.0, newPass, newFail,
			)
		}
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE recipes
		SET use_count        = ?,
		    pass_count       = ?,
		    fail_count       = ?,
		    avg_adapt_tokens = ?,
		    status           = ?,
		    last_verified_at = ?,
		    updated_at       = ?
		WHERE id = ?
	`, newUse, newPass, newFail, newAvg, newStatus, lastVerVal, nowStr, recipeID)
	if err != nil {
		return fmt.Errorf("update recipe stats %q: %w", recipeID, err)
	}

	if shouldFlag {
		revID, err := newHexID()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO review_queue (id, recipe_id, reason, status, notes, created_at, updated_at)
			VALUES (?, ?, ?, 'pending', '', ?, ?)
			ON CONFLICT(recipe_id) WHERE status IN ('pending', 'in_review') DO UPDATE SET
				reason     = excluded.reason,
				updated_at = excluded.updated_at
		`, revID, recipeID, flagReason, nowStr, nowStr)
		if err != nil {
			return fmt.Errorf("enqueue brittle recipe %q into review_queue: %w", recipeID, err)
		}
	}
	return nil
}

// CountExecutions returns the total number of persisted execution records.
func (s *SQLite) CountExecutions(ctx context.Context) (int, error) {
	var n int
	if err := s.reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM executions`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count executions: %w", err)
	}
	return n, nil
}

// GetTokenCalibration looks up the learned EWMA bytes-per-token calibration for
// a (providerID, modelName) pair. Returns found=false with nil error when absent.
func (s *SQLite) GetTokenCalibration(ctx context.Context, providerID, modelName string) (TokenCalibration, bool, error) {
	var cal TokenCalibration
	var updatedStr string
	err := s.reader.QueryRowContext(ctx, `
		SELECT provider_id, model_name, ewma_bytes_per_token, sample_count, updated_at
		FROM model_token_calibration
		WHERE provider_id = ? AND model_name = ?
	`, strings.TrimSpace(providerID), strings.TrimSpace(modelName)).Scan(
		&cal.ProviderID, &cal.ModelName, &cal.EWMABytesPerToken, &cal.SampleCount, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TokenCalibration{}, false, nil
		}
		return TokenCalibration{}, false, fmt.Errorf("query model_token_calibration (%s/%s): %w", providerID, modelName, err)
	}
	cal.UpdatedAt, _ = time.Parse(timeFormatUTC, updatedStr)
	return cal, true, nil
}

// GetExecution retrieves a single execution record and its linked recipe IDs.
func (s *SQLite) GetExecution(ctx context.Context, id string) (ExecutionRecord, error) {
	var e ExecutionRecord
	var parentNull, recNull sql.NullString
	var originStr, privacyStr, tosStr, verStatusStr, createdStr string
	var lineageInt, judgeTaintInt, verPassInt, trainInt, trainEligInt, judgeEligInt int

	err := s.reader.QueryRowContext(ctx, `
		SELECT
			id, parent_execution_id, project_name, task_tier, capability_tag,
			provider_id, model_name, requested_model, served_model_version,
			origin_class, billing_privacy_tier, license_ref,
			recipe_id,
			prompt_tokens, output_tokens, cached_tokens, est_cost_usd,
			tos_class, proprietary_lineage, judge_tainted, verify_status, verified_pass,
			source_license, trainable, training_eligible, training_judge_eligible,
			commercial_cartridge_ref, commercial_bundle_serial,
			latency_ms, prompt_text, output_text, failure_excerpt, created_at
		FROM executions WHERE id = ?
	`, strings.TrimSpace(id)).Scan(
		&e.ID, &parentNull, &e.ProjectName, &e.TaskTier, &e.CapabilityTag,
		&e.ProviderID, &e.ModelName, &e.RequestedModel, &e.ServedModelVersion,
		&originStr, &privacyStr, &e.LicenseRef,
		&recNull,
		&e.PromptTokens, &e.OutputTokens, &e.CachedTokens, &e.EstCostUSD,
		&tosStr, &lineageInt, &judgeTaintInt, &verStatusStr, &verPassInt,
		&e.SourceLicense, &trainInt, &trainEligInt, &judgeEligInt,
		&e.CommercialCartridgeRef, &e.CommercialBundleSerial,
		&e.LatencyMS, &e.PromptText, &e.OutputText, &e.FailureExcerpt, &createdStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ExecutionRecord{}, fmt.Errorf("%w: execution %q", ErrNotFound, id)
		}
		return ExecutionRecord{}, fmt.Errorf("query execution %q: %w", id, err)
	}
	e.ParentExecutionID = parentNull.String
	e.RecipeID = recNull.String
	e.OriginClass = provenance.OriginClass(originStr)
	e.BillingPrivacyTier = provenance.BillingPrivacyTier(privacyStr)
	e.OpenRouterTrainingVerified = e.OriginClass == provenance.OriginOpenRouterOpenWeight && e.BillingPrivacyTier == provenance.PrivacyPaidZDR
	e.TOSClass = provenance.TOSClass(tosStr)
	e.ProprietaryLineage = lineageInt == 1
	e.JudgeTainted = judgeTaintInt == 1
	e.VerifyStatus = provenance.VerifyStatus(verStatusStr)
	e.VerifiedPass = verPassInt == 1
	e.Trainable = trainInt == 1
	e.TrainingEligible = trainEligInt == 1
	e.TrainingJudgeEligible = judgeEligInt == 1
	e.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)

	rows, err := s.reader.QueryContext(ctx,
		`SELECT recipe_id FROM execution_recipes WHERE execution_id = ? ORDER BY rank ASC`, e.ID,
	)
	if err != nil {
		return ExecutionRecord{}, fmt.Errorf("query execution_recipes %q: %w", e.ID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var rid string
		if err := rows.Scan(&rid); err != nil {
			return ExecutionRecord{}, fmt.Errorf("scan execution_recipes %q: %w", e.ID, err)
		}
		e.RecipeIDs = append(e.RecipeIDs, rid)
	}
	if err := rows.Err(); err != nil {
		return ExecutionRecord{}, fmt.Errorf("iterate execution_recipes %q: %w", e.ID, err)
	}
	return e, nil
}

// ListReviewQueue returns review queue items optionally filtered by status ("" returns all).
func (s *SQLite) ListReviewQueue(ctx context.Context, status ReviewStatus) ([]ReviewItem, error) {
	stFilter := strings.TrimSpace(string(status))
	rows, err := s.reader.QueryContext(ctx, `
		SELECT id, recipe_id, reason, status, notes, created_at, updated_at
		FROM review_queue
		WHERE (? = '' OR status = ?)
		ORDER BY created_at ASC, id ASC
	`, stFilter, stFilter)
	if err != nil {
		return nil, fmt.Errorf("list review_queue: %w", err)
	}
	defer rows.Close()

	var items []ReviewItem
	for rows.Next() {
		var it ReviewItem
		var stStr, createdStr, updatedStr string
		if err := rows.Scan(&it.ID, &it.RecipeID, &it.Reason, &stStr, &it.Notes, &createdStr, &updatedStr); err != nil {
			return nil, fmt.Errorf("scan review_queue item: %w", err)
		}
		it.Status = ReviewStatus(stStr)
		it.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
		it.UpdatedAt, _ = time.Parse(timeFormatUTC, updatedStr)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate review_queue: %w", err)
	}
	return items, nil
}

// ResolveReview marks a review queue entry resolved/dismissed, restores a flagged
// recipe to active when resolved, and snapshots fail_count into flagged_fail_baseline
// so prior historical failures do not immediately re-flag the recipe on one failure.
func (s *SQLite) ResolveReview(ctx context.Context, reviewID string, resolution ReviewStatus, notes string) error {
	if resolution != ReviewResolved && resolution != ReviewDismissed {
		return fmt.Errorf("store: resolution must be %q or %q", ReviewResolved, ReviewDismissed)
	}
	tx, err := s.writer.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin resolve review tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var recipeID string
	if err := tx.QueryRowContext(ctx, `SELECT recipe_id FROM review_queue WHERE id = ?`, strings.TrimSpace(reviewID)).Scan(&recipeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: review_queue %q", ErrNotFound, reviewID)
		}
		return fmt.Errorf("lookup review_queue %q: %w", reviewID, err)
	}

	nowStr := formatUTC(time.Now())
	if _, err := tx.ExecContext(ctx,
		`UPDATE review_queue SET status = ?, notes = ?, updated_at = ? WHERE id = ?`,
		string(resolution), strings.TrimSpace(notes), nowStr, strings.TrimSpace(reviewID),
	); err != nil {
		return fmt.Errorf("update review_queue %q: %w", reviewID, err)
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE recipes
		SET flagged_fail_baseline = fail_count,
		    status = CASE WHEN ? = 'resolved' AND status = 'flagged' THEN 'active' ELSE status END,
		    updated_at = ?
		WHERE id = ?
	`, string(resolution), nowStr, recipeID); err != nil {
		return fmt.Errorf("update recipe baseline %q: %w", recipeID, err)
	}

	return tx.Commit()
}

func (s *SQLite) serializeAndValidateVector(vec []float32) ([]byte, error) {
	if len(vec) != s.embedDim {
		return nil, fmt.Errorf("%w: got %d dims, store requires %d", ErrInvalidVector, len(vec), s.embedDim)
	}
	var normSq float64
	for i, v := range vec {
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: element %d is NaN or Inf", ErrInvalidVector, i)
		}
		normSq += f * f
	}
	if normSq == 0 {
		return nil, fmt.Errorf("%w: zero-norm vector has undefined cosine distance", ErrInvalidVector)
	}
	blob, err := sqlite_vec.SerializeFloat32(vec)
	if err != nil {
		return nil, fmt.Errorf("serialize float32 vector: %w", err)
	}
	return blob, nil
}

func normalizeRecipeIDs(primary string, list []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	add(primary)
	for _, item := range list {
		add(item)
	}
	return out
}

func formatUTC(t time.Time) string {
	return t.UTC().Format(timeFormatUTC)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func newHexID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("crypto/rand failed: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
