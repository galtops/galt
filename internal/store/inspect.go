package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/provenance"
)

// ErrAmbiguousIDPrefix is returned when a short ID prefix matches more than one record.
var ErrAmbiguousIDPrefix = errors.New("store: ambiguous record ID prefix")

// DBStatsReport summarizes file metrics, schema metadata, table row counts, and
// provenance distributions for `galt db stats`.
type DBStatsReport struct {
	DBPath                      string         `json:"db_path"`
	DBSizeBytes                 int64          `json:"db_size_bytes"`
	WALSizeBytes                int64          `json:"wal_size_bytes"`
	SchemaVersion               int            `json:"schema_version"`
	BinarySchemaVersion         int            `json:"binary_schema_version"`
	EmbedModel                  string         `json:"embed_model,omitempty"`
	EmbedDim                    int            `json:"embed_dim,omitempty"`
	CreatedAt                   string         `json:"created_at,omitempty"`
	UpdatedAt                   string         `json:"updated_at,omitempty"`
	TableCounts                 map[string]int `json:"table_counts"`
	ExecutionsByOrigin          map[string]int `json:"executions_by_origin"`
	ExecutionsByLicense         map[string]int `json:"executions_by_license"`
	ExecutionsByVerifyStatus    map[string]int `json:"executions_by_verify_status"`
	ExecutionsTrainableCount    int            `json:"executions_trainable_count"`
	ExecutionsProprietaryCount  int            `json:"executions_proprietary_count"`
	ExecutionsJudgeTaintedCount int            `json:"executions_judge_tainted_count"`
	ExecutionsTotalCostUSD      float64        `json:"executions_total_cost_usd"`
	RecipesByStatus             map[string]int `json:"recipes_by_status"`
	RecipesByLicense            map[string]int `json:"recipes_by_license"`
	RecipesTrainableCount       int            `json:"recipes_trainable_count"`
}

// ExecutionFilter constrains `galt db executions` read-only queries.
type ExecutionFilter struct {
	CapabilityTag string
	ProviderID    string
	OriginClass   string
	VerifyStatus  string
	TrainableOnly bool
	Limit         int
}

// RecipeFilter constrains `galt db recipes` read-only queries.
type RecipeFilter struct {
	CapabilityTag string
	Status        string // "active", "flagged", "superseded", "archived", or "" / "all"
	TrainableOnly bool
	Limit         int
}

// DBRecordDetail holds either an inspected ExecutionRecord (with child IDs) or
// an inspected Recipe (with review_queue status) for `galt db show <id>`.
type DBRecordDetail struct {
	Kind               string           `json:"kind"` // "execution" or "recipe"
	Execution          *ExecutionRecord `json:"execution,omitempty"`
	ChildExecutionIDs  []string         `json:"child_execution_ids,omitempty"`
	Recipe             *Recipe          `json:"recipe,omitempty"`
	PendingReviewCount int              `json:"pending_review_count,omitempty"`
}

// SQLQueryResult holds dynamic columns and formatted row values from `galt db query`.
type SQLQueryResult struct {
	Columns   []string `json:"columns"`
	Rows      [][]any  `json:"rows"`
	RowCount  int      `json:"row_count"`
	Truncated bool     `json:"truncated"`
}

// SQLWriteResult reports outcome metrics from an explicit `galt db exec --writable` statement.
type SQLWriteResult struct {
	RowsAffected int64 `json:"rows_affected"`
}

// SnapshotResult summarizes a WAL-consistent online SQLite backup/clone operation.
type SnapshotResult struct {
	SourcePath      string `json:"source_path"`
	DestinationPath string `json:"destination_path"`
	SizeBytes       int64  `json:"size_bytes"`
	SchemaVersion   int    `json:"schema_version"`
}

func validateExistingDBFile(dbPath string) (string, os.FileInfo, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return "", nil, errors.New("store: database path is empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", nil, fmt.Errorf("resolve database path %q: %w", trimmed, err)
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, fmt.Errorf("%w: database file %q does not exist", ErrNotFound, absPath)
		}
		return "", nil, fmt.Errorf("stat database %q: %w", absPath, err)
	}
	if fi.IsDir() {
		return "", nil, fmt.Errorf("store: %q is a directory, not a SQLite database file", absPath)
	}
	if fi.Size() == 0 {
		return "", nil, fmt.Errorf("store: database file %q is empty (0 bytes)", absPath)
	}
	return absPath, fi, nil
}

// OpenReadOnlyRaw opens an existing SQLite database file strictly in read-only
// query_only mode (`mode=ro` + `_pragma=query_only(ON)`) without running schema
// migrations or creating directories/files on disk.
func OpenReadOnlyRaw(dbPath string) (*sql.DB, string, os.FileInfo, error) {
	absPath, fi, err := validateExistingDBFile(dbPath)
	if err != nil {
		return nil, "", nil, err
	}
	dsn := buildFileURI(absPath, []string{
		"mode=ro",
		"_pragma=busy_timeout(2500)",
		"_pragma=query_only(ON)",
	})
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, "", nil, fmt.Errorf("open read-only sqlite %q: %w", absPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	return db, absPath, fi, nil
}

// OpenReadWriteRaw opens an existing SQLite database file in immediate-transaction
// read-write mode with foreign keys enabled for explicit `--writable` operator commands.
func OpenReadWriteRaw(dbPath string) (*sql.DB, string, error) {
	absPath, _, err := validateExistingDBFile(dbPath)
	if err != nil {
		return nil, "", err
	}
	dsn := buildFileURI(absPath, []string{
		"_txlock=immediate",
		"_pragma=busy_timeout(5000)",
		"_pragma=foreign_keys(ON)",
	})
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, "", fmt.Errorf("open writable sqlite %q: %w", absPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	return db, absPath, nil
}

func tableExistsRO(ctx context.Context, db *sql.DB, tableName string) bool {
	var n int
	err := db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?`,
		tableName,
	).Scan(&n)
	return err == nil && n > 0
}

func tableColumnSetRO(ctx context.Context, db *sql.DB, tableName string) map[string]bool {
	cols := make(map[string]bool)
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s)`, tableName))
	if err != nil {
		return cols
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err == nil {
			cols[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	return cols
}

// InspectStats collects read-only schema, storage, table-count, and provenance
// breakdown metrics from dbPath without mutating the database.
func InspectStats(ctx context.Context, dbPath string) (DBStatsReport, error) {
	db, absPath, fi, err := OpenReadOnlyRaw(dbPath)
	if err != nil {
		return DBStatsReport{}, err
	}
	defer db.Close()

	var walBytes int64
	if walInfo, wErr := os.Stat(absPath + "-wal"); wErr == nil && !walInfo.IsDir() {
		walBytes = walInfo.Size()
	}

	rep := DBStatsReport{
		DBPath:                   absPath,
		DBSizeBytes:              fi.Size(),
		WALSizeBytes:             walBytes,
		BinarySchemaVersion:      CurrentSchemaVersion,
		TableCounts:              make(map[string]int),
		ExecutionsByOrigin:       make(map[string]int),
		ExecutionsByLicense:      make(map[string]int),
		ExecutionsByVerifyStatus: make(map[string]int),
		RecipesByStatus:          make(map[string]int),
		RecipesByLicense:         make(map[string]int),
	}

	_ = db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&rep.SchemaVersion)
	if tableExistsRO(ctx, db, "meta") {
		var metaVer int
		if err := db.QueryRowContext(ctx,
			`SELECT schema_version, embed_model, embed_dim, created_at, updated_at FROM meta WHERE id = 1`,
		).Scan(&metaVer, &rep.EmbedModel, &rep.EmbedDim, &rep.CreatedAt, &rep.UpdatedAt); err == nil && metaVer > rep.SchemaVersion {
			rep.SchemaVersion = metaVer
		}
	}

	for _, tbl := range []string{
		"providers",
		"recipes",
		"executions",
		"execution_recipes",
		"review_queue",
		"critic_runs",
		"eval_runs",
		"telemetry_outbox",
	} {
		if !tableExistsRO(ctx, db, tbl) {
			continue
		}
		var cnt int
		if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(1) FROM %s`, tbl)).Scan(&cnt); err == nil {
			rep.TableCounts[tbl] = cnt
		}
	}

	if tableExistsRO(ctx, db, "executions") {
		execCols := tableColumnSetRO(ctx, db, "executions")
		trainCol := "trainable"
		if execCols["training_eligible"] {
			trainCol = "training_eligible"
		}
		_ = db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(1) FROM executions WHERE %s = 1`, trainCol)).Scan(&rep.ExecutionsTrainableCount)
		_ = db.QueryRowContext(ctx, `SELECT COUNT(1) FROM executions WHERE proprietary_lineage = 1`).Scan(&rep.ExecutionsProprietaryCount)
		if execCols["judge_tainted"] {
			_ = db.QueryRowContext(ctx, `SELECT COUNT(1) FROM executions WHERE judge_tainted = 1`).Scan(&rep.ExecutionsJudgeTaintedCount)
		}
		_ = db.QueryRowContext(ctx, `SELECT COALESCE(SUM(est_cost_usd), 0.0) FROM executions`).Scan(&rep.ExecutionsTotalCostUSD)

		if execCols["origin_class"] {
			collectGroupCountsRO(ctx, db, `SELECT origin_class, COUNT(1) FROM executions GROUP BY origin_class`, rep.ExecutionsByOrigin)
		} else {
			collectGroupCountsRO(ctx, db, `SELECT tos_class, COUNT(1) FROM executions GROUP BY tos_class`, rep.ExecutionsByOrigin)
		}
		collectGroupCountsRO(ctx, db, `SELECT source_license, COUNT(1) FROM executions GROUP BY source_license`, rep.ExecutionsByLicense)
		collectGroupCountsRO(ctx, db, `SELECT verify_status, COUNT(1) FROM executions GROUP BY verify_status`, rep.ExecutionsByVerifyStatus)
	}

	if tableExistsRO(ctx, db, "recipes") {
		recCols := tableColumnSetRO(ctx, db, "recipes")
		trainCol := "trainable"
		if recCols["training_eligible"] {
			trainCol = "training_eligible"
		}
		_ = db.QueryRowContext(ctx, fmt.Sprintf(`SELECT COUNT(1) FROM recipes WHERE status = 'active' AND %s = 1`, trainCol)).Scan(&rep.RecipesTrainableCount)
		collectGroupCountsRO(ctx, db, `SELECT status, COUNT(1) FROM recipes GROUP BY status`, rep.RecipesByStatus)
		collectGroupCountsRO(ctx, db, `SELECT source_license, COUNT(1) FROM recipes GROUP BY source_license`, rep.RecipesByLicense)
	}

	return rep, nil
}

func collectGroupCountsRO(ctx context.Context, db *sql.DB, query string, dst map[string]int) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k sql.NullString
		var n int
		if err := rows.Scan(&k, &n); err == nil {
			key := strings.TrimSpace(k.String)
			if key == "" {
				key = "(empty)"
			}
			dst[key] = n
		}
	}
}

func buildExecSelectExprs(cols map[string]bool) string {
	optStr := func(col, fallback string) string {
		if cols[col] {
			return col
		}
		return fmt.Sprintf("'%s' AS %s", fallback, col)
	}
	optInt := func(col string) string {
		if cols[col] {
			return col
		}
		return fmt.Sprintf("0 AS %s", col)
	}
	return strings.Join([]string{
		"id",
		"parent_execution_id",
		"project_name",
		"task_tier",
		"capability_tag",
		"provider_id",
		"model_name",
		optStr("requested_model", ""),
		optStr("served_model_version", ""),
		"recipe_id",
		"prompt_tokens",
		"output_tokens",
		"cached_tokens",
		optInt("calibrated_prompt_bytes"),
		optInt("calibrated_prompt_tokens"),
		"est_cost_usd",
		optStr("origin_class", ""),
		optStr("billing_privacy_tier", ""),
		optStr("license_ref", ""),
		"tos_class",
		"proprietary_lineage",
		optInt("judge_tainted"),
		"verify_status",
		"verified_pass",
		"source_license",
		"trainable",
		optInt("training_eligible"),
		optInt("training_judge_eligible"),
		optStr("commercial_cartridge_ref", ""),
		optStr("commercial_bundle_serial", ""),
		"latency_ms",
		"prompt_text",
		"output_text",
		"failure_excerpt",
		"created_at",
	}, ", ")
}

func scanInspectedExecutionRow(sc rowScanner, hasV6 bool) (ExecutionRecord, error) {
	var e ExecutionRecord
	var parentNull, recNull sql.NullString
	var originStr, privacyStr, tosStr, verStatusStr, createdStr string
	var lineageInt, judgeTaintInt, verPassInt, trainInt, trainEligInt, judgeEligInt int

	if err := sc.Scan(
		&e.ID, &parentNull, &e.ProjectName, &e.TaskTier, &e.CapabilityTag,
		&e.ProviderID, &e.ModelName, &e.RequestedModel, &e.ServedModelVersion, &recNull,
		&e.PromptTokens, &e.OutputTokens, &e.CachedTokens,
		&e.CalibratedPromptBytes, &e.CalibratedPromptTokens,
		&e.EstCostUSD,
		&originStr, &privacyStr, &e.LicenseRef,
		&tosStr, &lineageInt, &judgeTaintInt, &verStatusStr, &verPassInt,
		&e.SourceLicense, &trainInt, &trainEligInt, &judgeEligInt,
		&e.CommercialCartridgeRef, &e.CommercialBundleSerial,
		&e.LatencyMS, &e.PromptText, &e.OutputText, &e.FailureExcerpt, &createdStr,
	); err != nil {
		return ExecutionRecord{}, err
	}
	e.ParentExecutionID = parentNull.String
	e.RecipeID = recNull.String
	e.OriginClass = provenance.OriginClass(originStr)
	e.BillingPrivacyTier = provenance.BillingPrivacyTier(privacyStr)
	e.TOSClass = provenance.TOSClass(tosStr)
	e.ProprietaryLineage = lineageInt == 1
	e.JudgeTainted = judgeTaintInt == 1
	e.VerifyStatus = provenance.VerifyStatus(verStatusStr)
	e.VerifiedPass = verPassInt == 1
	e.Trainable = trainInt == 1
	if hasV6 {
		e.TrainingEligible = trainEligInt == 1
		e.TrainingJudgeEligible = judgeEligInt == 1
	} else {
		e.TrainingEligible = e.Trainable
		e.TrainingJudgeEligible = e.Trainable
	}
	e.CreatedAt, _ = time.Parse(timeFormatUTC, createdStr)
	return e, nil
}

// QueryExecutionsReadOnly lists execution rows newest-first with optional filters
// in strict read-only mode (compatible with v3..v6 SQLite files).
func QueryExecutionsReadOnly(ctx context.Context, dbPath string, filter ExecutionFilter) ([]ExecutionRecord, error) {
	db, _, _, err := OpenReadOnlyRaw(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	if !tableExistsRO(ctx, db, "executions") {
		return nil, nil
	}
	cols := tableColumnSetRO(ctx, db, "executions")
	hasV6 := cols["training_eligible"]

	var clauses []string
	var args []any
	if tag := strings.TrimSpace(filter.CapabilityTag); tag != "" {
		clauses = append(clauses, "capability_tag = ?")
		args = append(args, tag)
	}
	if prov := strings.TrimSpace(filter.ProviderID); prov != "" {
		clauses = append(clauses, "provider_id = ?")
		args = append(args, prov)
	}
	if orig := strings.TrimSpace(filter.OriginClass); orig != "" && cols["origin_class"] {
		clauses = append(clauses, "origin_class = ?")
		args = append(args, orig)
	}
	if st := strings.TrimSpace(filter.VerifyStatus); st != "" {
		clauses = append(clauses, "verify_status = ?")
		args = append(args, st)
	}
	if filter.TrainableOnly {
		if hasV6 {
			clauses = append(clauses, "training_eligible = 1")
		} else {
			clauses = append(clauses, "trainable = 1")
		}
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = " WHERE " + strings.Join(clauses, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 25
	}
	args = append(args, limit)

	q := fmt.Sprintf(
		`SELECT %s FROM executions%s ORDER BY created_at DESC, id DESC LIMIT ?`,
		buildExecSelectExprs(cols), whereSQL,
	)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query executions: %w", err)
	}
	defer rows.Close()

	var out []ExecutionRecord
	for rows.Next() {
		rec, sErr := scanInspectedExecutionRow(rows, hasV6)
		if sErr != nil {
			return nil, fmt.Errorf("scan execution: %w", sErr)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func buildRecipeSelectExprs(cols map[string]bool) string {
	optStr := func(col, fallback string) string {
		if cols[col] {
			return col
		}
		return fmt.Sprintf("'%s' AS %s", fallback, col)
	}
	optInt := func(col string) string {
		if cols[col] {
			return col
		}
		return fmt.Sprintf("0 AS %s", col)
	}
	return strings.Join([]string{
		"rowid_seq",
		"id",
		"sig_hash",
		"title",
		"intent",
		"capability_tag",
		"lang_stack",
		"solution_pattern",
		"origin_provider",
		"origin_model",
		optStr("origin_execution_id", ""),
		optStr("origin_class", ""),
		optStr("billing_privacy_tier", ""),
		optStr("requested_model", ""),
		optStr("served_model_version", ""),
		optStr("license_ref", ""),
		"tos_class",
		"proprietary_lineage",
		optInt("judge_tainted"),
		"verify_status",
		"verified_pass",
		"source_license",
		"trainable",
		optInt("training_eligible"),
		optInt("training_judge_eligible"),
		optStr("commercial_cartridge_ref", ""),
		optStr("commercial_bundle_serial", ""),
		"version",
		"COALESCE(superseded_by, '')",
		"status",
		"use_count",
		"pass_count",
		"fail_count",
		optInt("flagged_fail_baseline"),
		"avg_adapt_tokens",
		"last_verified_at",
		"created_at",
		"updated_at",
	}, ", ")
}

// QueryRecipesReadOnly lists cached local recipes in strict read-only mode
// (compatible with v3..v6 SQLite files).
func QueryRecipesReadOnly(ctx context.Context, dbPath string, filter RecipeFilter) ([]Recipe, error) {
	db, _, _, err := OpenReadOnlyRaw(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	if !tableExistsRO(ctx, db, "recipes") {
		return nil, nil
	}
	cols := tableColumnSetRO(ctx, db, "recipes")
	hasV6 := cols["training_eligible"]

	var clauses []string
	var args []any
	if tag := strings.TrimSpace(filter.CapabilityTag); tag != "" {
		clauses = append(clauses, "capability_tag = ?")
		args = append(args, tag)
	}
	st := strings.ToLower(strings.TrimSpace(filter.Status))
	if st != "" && st != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	if filter.TrainableOnly {
		if hasV6 {
			clauses = append(clauses, "training_eligible = 1")
		} else {
			clauses = append(clauses, "trainable = 1")
		}
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = " WHERE " + strings.Join(clauses, " AND ")
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	args = append(args, limit)

	q := fmt.Sprintf(
		`SELECT %s FROM recipes%s ORDER BY updated_at DESC, id DESC LIMIT ?`,
		buildRecipeSelectExprs(cols), whereSQL,
	)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query recipes: %w", err)
	}
	defer rows.Close()

	var out []Recipe
	for rows.Next() {
		rec, sErr := scanRecipeRow(rows)
		if sErr != nil {
			return nil, fmt.Errorf("scan recipe: %w", sErr)
		}
		if !hasV6 {
			rec.TrainingEligible = rec.Trainable
			rec.TrainingJudgeEligible = rec.Trainable
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// LookupRecordByIDReadOnly resolves an exact execution/recipe ID (or unambiguous
// prefix of >= 4 characters) in read-only mode, hydrating lineage and join links.
func LookupRecordByIDReadOnly(ctx context.Context, dbPath string, idOrPrefix string) (*DBRecordDetail, error) {
	needle := strings.TrimSpace(idOrPrefix)
	if needle == "" {
		return nil, errors.New("store: record ID is required")
	}

	db, _, _, err := OpenReadOnlyRaw(dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	// 1. Check executions (exact match first, then prefix if len >= 4).
	if tableExistsRO(ctx, db, "executions") {
		execID, found, ambErr := resolveUniqueIDRO(ctx, db, "executions", needle)
		if ambErr != nil {
			return nil, ambErr
		}
		if found {
			cols := tableColumnSetRO(ctx, db, "executions")
			hasV6 := cols["training_eligible"]
			row := db.QueryRowContext(ctx,
				fmt.Sprintf(`SELECT %s FROM executions WHERE id = ?`, buildExecSelectExprs(cols)),
				execID,
			)
			ex, sErr := scanInspectedExecutionRow(row, hasV6)
			if sErr != nil {
				return nil, fmt.Errorf("load execution %q: %w", execID, sErr)
			}
			if tableExistsRO(ctx, db, "execution_recipes") {
				rRows, rErr := db.QueryContext(ctx,
					`SELECT recipe_id FROM execution_recipes WHERE execution_id = ? ORDER BY rank ASC`,
					execID,
				)
				if rErr == nil {
					for rRows.Next() {
						var rid string
						if rRows.Scan(&rid) == nil {
							ex.RecipeIDs = append(ex.RecipeIDs, rid)
						}
					}
					_ = rRows.Close()
				}
			}
			if len(ex.RecipeIDs) == 0 && ex.RecipeID != "" {
				ex.RecipeIDs = []string{ex.RecipeID}
			}

			var children []string
			cRows, cErr := db.QueryContext(ctx,
				`SELECT id FROM executions WHERE parent_execution_id = ? ORDER BY created_at ASC, id ASC`,
				execID,
			)
			if cErr == nil {
				for cRows.Next() {
					var cid string
					if cRows.Scan(&cid) == nil {
						children = append(children, cid)
					}
				}
				_ = cRows.Close()
			}
			return &DBRecordDetail{
				Kind:              "execution",
				Execution:         &ex,
				ChildExecutionIDs: children,
			}, nil
		}
	}

	// 2. Check recipes (exact match first, then prefix if len >= 4).
	if tableExistsRO(ctx, db, "recipes") {
		recID, found, ambErr := resolveUniqueIDRO(ctx, db, "recipes", needle)
		if ambErr != nil {
			return nil, ambErr
		}
		if found {
			cols := tableColumnSetRO(ctx, db, "recipes")
			hasV6 := cols["training_eligible"]
			row := db.QueryRowContext(ctx,
				fmt.Sprintf(`SELECT %s FROM recipes WHERE id = ?`, buildRecipeSelectExprs(cols)),
				recID,
			)
			rec, sErr := scanRecipeRow(row)
			if sErr != nil {
				return nil, fmt.Errorf("load recipe %q: %w", recID, sErr)
			}
			if !hasV6 {
				rec.TrainingEligible = rec.Trainable
				rec.TrainingJudgeEligible = rec.Trainable
			}
			var pendingReviews int
			if tableExistsRO(ctx, db, "review_queue") {
				_ = db.QueryRowContext(ctx,
					`SELECT COUNT(1) FROM review_queue WHERE recipe_id = ? AND status IN ('pending', 'in_review')`,
					recID,
				).Scan(&pendingReviews)
			}
			return &DBRecordDetail{
				Kind:               "recipe",
				Recipe:             &rec,
				PendingReviewCount: pendingReviews,
			}, nil
		}
	}

	return nil, fmt.Errorf("%w: no execution or recipe matching %q", ErrNotFound, needle)
}

func resolveUniqueIDRO(ctx context.Context, db *sql.DB, tableName, needle string) (string, bool, error) {
	var exact string
	if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT id FROM %s WHERE id = ?`, tableName), needle).Scan(&exact); err == nil {
		return exact, true, nil
	}
	if len(needle) < 4 || strings.ContainsAny(needle, "%_") {
		return "", false, nil
	}
	rows, err := db.QueryContext(ctx,
		fmt.Sprintf(`SELECT id FROM %s WHERE id LIKE ? ORDER BY id ASC LIMIT 6`, tableName),
		needle+"%",
	)
	if err != nil {
		return "", false, nil
	}
	defer rows.Close()
	var matches []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			matches = append(matches, id)
		}
	}
	switch len(matches) {
	case 0:
		return "", false, nil
	case 1:
		return matches[0], true, nil
	default:
		sort.Strings(matches)
		return "", false, fmt.Errorf("%w: %q matches multiple %s rows (%s)", ErrAmbiguousIDPrefix, needle, tableName, strings.Join(matches, ", "))
	}
}

// RunReadOnlySQL executes an arbitrary read-only SQL query against dbPath using
// SQLite's native `mode=ro` + `PRAGMA query_only = ON` enforcement. Any mutating
// SQL (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`) is
// rejected by SQLite before modifying a single byte.
func RunReadOnlySQL(ctx context.Context, dbPath string, query string, maxRows int) (SQLQueryResult, error) {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return SQLQueryResult{}, errors.New("store: SQL query is empty")
	}
	if maxRows <= 0 {
		maxRows = 500
	}

	db, _, _, err := OpenReadOnlyRaw(dbPath)
	if err != nil {
		return SQLQueryResult{}, err
	}
	defer db.Close()

	rows, err := db.QueryContext(ctx, trimmed)
	if err != nil {
		return SQLQueryResult{}, fmt.Errorf("read-only SQL query failed: %w", err)
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return SQLQueryResult{}, fmt.Errorf("inspect SQL columns: %w", err)
	}

	res := SQLQueryResult{
		Columns: cols,
		Rows:    make([][]any, 0),
	}

	for rows.Next() {
		if len(res.Rows) >= maxRows {
			res.Truncated = true
			break
		}
		rawVals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range rawVals {
			ptrs[i] = &rawVals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return SQLQueryResult{}, fmt.Errorf("scan SQL row: %w", err)
		}
		formatted := make([]any, len(cols))
		for i, v := range rawVals {
			formatted[i] = normalizeSQLValue(v)
		}
		res.Rows = append(res.Rows, formatted)
	}
	if err := rows.Err(); err != nil {
		return SQLQueryResult{}, fmt.Errorf("iterate SQL rows: %w", err)
	}
	res.RowCount = len(res.Rows)
	return res, nil
}

func normalizeSQLValue(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case []byte:
		if utf8.Valid(val) && !containsControlGarbage(val) {
			return string(val)
		}
		previewLen := len(val)
		if previewLen > 12 {
			previewLen = 12
		}
		return fmt.Sprintf("<blob %dB 0x%s>", len(val), hex.EncodeToString(val[:previewLen]))
	default:
		return val
	}
}

func containsControlGarbage(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return true
		}
	}
	return false
}

// RunWritableSQL executes an explicit operator SQL mutation inside an immediate
// transaction with foreign keys and SQLite clean-room provenance triggers active.
func RunWritableSQL(ctx context.Context, dbPath string, statement string) (SQLWriteResult, error) {
	trimmed := strings.TrimSpace(statement)
	if trimmed == "" {
		return SQLWriteResult{}, errors.New("store: SQL statement is empty")
	}

	db, _, err := OpenReadWriteRaw(dbPath)
	if err != nil {
		return SQLWriteResult{}, err
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return SQLWriteResult{}, fmt.Errorf("begin writable SQL tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	execRes, err := tx.ExecContext(ctx, trimmed)
	if err != nil {
		return SQLWriteResult{}, fmt.Errorf("execute writable SQL: %w", err)
	}
	affected, _ := execRes.RowsAffected()

	if err := tx.Commit(); err != nil {
		return SQLWriteResult{}, fmt.Errorf("commit writable SQL tx: %w", err)
	}
	return SQLWriteResult{RowsAffected: affected}, nil
}

// SnapshotDatabase creates a crash-consistent, WAL-inclusive, single-file 0600
// snapshot of srcDBPath at dstDBPath using SQLite's online `VACUUM INTO` engine
// into a same-filesystem 0700 staging directory followed by atomic rename(2).
// Unlike raw file copying, `VACUUM INTO` captures uncheckpointed `-wal` frames
// safely while keeping srcDBPath opened strictly read-only (`mode=ro`).
func SnapshotDatabase(ctx context.Context, srcDBPath string, dstDBPath string, forceOverwrite bool) (SnapshotResult, error) {
	absSrc, _, err := validateExistingDBFile(srcDBPath)
	if err != nil {
		return SnapshotResult{}, err
	}
	trimmedDst := strings.TrimSpace(dstDBPath)
	if trimmedDst == "" {
		return SnapshotResult{}, errors.New("store: destination database path is empty")
	}
	if strings.ContainsRune(trimmedDst, '\x00') {
		return SnapshotResult{}, errors.New("store: destination path contains invalid NUL byte")
	}
	absDst, err := filepath.Abs(trimmedDst)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("resolve destination path %q: %w", trimmedDst, err)
	}
	if absSrc == absDst {
		return SnapshotResult{}, fmt.Errorf("store: source and destination database paths are identical (%s)", absSrc)
	}

	if fi, statErr := os.Lstat(absDst); statErr == nil {
		if fi.IsDir() {
			return SnapshotResult{}, fmt.Errorf("store: destination %q is a directory", absDst)
		}
		if !forceOverwrite {
			return SnapshotResult{}, fmt.Errorf("store: destination %q already exists (pass --force to overwrite)", absDst)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return SnapshotResult{}, fmt.Errorf("stat destination %q: %w", absDst, statErr)
	}

	dstDir := filepath.Dir(absDst)
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return SnapshotResult{}, fmt.Errorf("create destination directory %q: %w", dstDir, err)
	}

	// Open source DB strictly read-only (`mode=ro`) without `query_only=ON` so
	// SQLite permits `VACUUM INTO` to write the external snapshot file while VFS
	// hard-prevents any write to absSrc.
	srcDSN := buildFileURI(absSrc, []string{
		"mode=ro",
		"_pragma=busy_timeout(5000)",
	})
	srcDB, err := sql.Open("sqlite3", srcDSN)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("open source sqlite %q: %w", absSrc, err)
	}
	defer srcDB.Close()
	srcDB.SetMaxOpenConns(1)
	srcDB.SetMaxIdleConns(0)

	tmpDir, err := os.MkdirTemp(dstDir, ".galt-db-snap-*")
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("create snapshot staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700)

	stagedPath := filepath.Join(tmpDir, "snapshot.db")
	escapedStaged := strings.ReplaceAll(filepath.ToSlash(stagedPath), "'", "''")
	if _, err := srcDB.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escapedStaged)); err != nil {
		return SnapshotResult{}, fmt.Errorf("snapshot sqlite via VACUUM INTO: %w", err)
	}
	_ = srcDB.Close()

	if err := os.Chmod(stagedPath, 0o600); err != nil {
		return SnapshotResult{}, fmt.Errorf("chmod 0600 snapshot: %w", err)
	}
	if f, oErr := os.Open(stagedPath); oErr == nil {
		_ = f.Sync()
		_ = f.Close()
	}

	probe := ProbeSchemaReadOnly(ctx, stagedPath)
	if probe.Status == DBStatusUnreadable || probe.Status == DBStatusEmpty {
		return SnapshotResult{}, fmt.Errorf("verify snapshot %q failed (status=%s)", stagedPath, probe.Status)
	}
	schemaVer := 0
	if probe.SchemaVersion != nil {
		schemaVer = *probe.SchemaVersion
	}

	// If overwriting an existing DB, remove any stale -wal / -shm sidecars so the
	// newly restored single-file snapshot is never replayed against old WAL frames.
	if forceOverwrite {
		_ = os.Remove(absDst + "-wal")
		_ = os.Remove(absDst + "-shm")
	}

	if err := os.Rename(stagedPath, absDst); err != nil {
		return SnapshotResult{}, fmt.Errorf("atomic rename snapshot to %q: %w", absDst, err)
	}
	fi, err := os.Stat(absDst)
	if err != nil {
		return SnapshotResult{}, fmt.Errorf("stat committed snapshot %q: %w", absDst, err)
	}

	return SnapshotResult{
		SourcePath:      absSrc,
		DestinationPath: absDst,
		SizeBytes:       fi.Size(),
		SchemaVersion:   schemaVer,
	}, nil
}

