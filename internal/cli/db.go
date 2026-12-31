package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/store"
)

func (a *App) printDBUsage() {
	fmt.Fprintf(a.Stderr, `Usage:
  %s db stats [--db <file>] [--config-dir <dir>] [--json]
  %s db executions [--db <file>] [--config-dir <dir>] [--tag <capability_tag>] [--provider <id>] [--origin <class>] [--status <passed|failed|not_run>] [--trainable] [--limit 25] [--json]
  %s db recipes [--db <file>] [--config-dir <dir>] [--tag <capability_tag>] [--status <active|flagged|superseded|archived|all>] [--trainable] [--limit 50] [--json]
  %s db show <id-or-prefix> [--db <file>] [--config-dir <dir>] [--scrub] [--json]
  %s db query "<SELECT ...>" [--db <file>] [--config-dir <dir>] [--format table|json|jsonl] [--max-rows 500]
  %s db exec --writable [--yes] [--db <file>] [--config-dir <dir>] [--json] "<SQL>"

Notes:
  - Read-only by default (mode=ro + PRAGMA query_only=ON): stats, executions, recipes, show, and query/sql never acquire write locks or mutate -wal/-shm files.
  - Direct SQLite mutations via 'exec --writable' bypass application workflows and are performed at your own risk (back up store.db first).
`, brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName)
}

func resolveInspectDBPath(explicitDBPath, configDir string) (string, error) {
	if trimmed := strings.TrimSpace(explicitDBPath); trimmed != "" {
		return filepath.Abs(trimmed)
	}
	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		return "", err
	}
	return filepath.Join(cfgDir, brand.DefaultDBFileName), nil
}

func (a *App) runDB(ctx context.Context, args []string) error {
	if len(args) == 0 {
		a.printDBUsage()
		return errors.New("db subcommand required (stats, executions, recipes, show, query, or exec)")
	}

	switch args[0] {
	case "-h", "--help", "help":
		a.printDBUsage()
		return nil
	case "stats", "info", "status":
		return a.runDBStats(ctx, args[1:])
	case "executions", "execs", "runs":
		return a.runDBExecutions(ctx, args[1:])
	case "recipes":
		return a.runDBRecipes(ctx, args[1:])
	case "show", "get", "inspect":
		return a.runDBShow(ctx, args[1:])
	case "query", "sql":
		return a.runDBQuery(ctx, args[1:])
	case "exec", "mutate":
		return a.runDBExecWritable(ctx, args[1:])
	default:
		a.printDBUsage()
		return fmt.Errorf("unknown db subcommand %q (expected stats, executions, recipes, show, query, or exec)", args[0])
	}
}

func (a *App) runDBStats(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db stats", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir string
	var jsonOut bool
	fs.StringVar(&dbFlag, "db", "", "Explicit path to a SQLite store.db file")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&jsonOut, "json", false, "Emit structured JSON stats report")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("db stats", posArgs); err != nil {
		return err
	}

	dbPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	rep, err := store.InspectStats(ctx, dbPath)
	if err != nil {
		return err
	}
	rep.DBPath = brand.RedactHomePath(rep.DBPath)

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "=== Galt SQLite Store Summary ===\n")
	fmt.Fprintf(a.Stdout, "  Database:        %s (%d bytes, wal=%d bytes)\n", rep.DBPath, rep.DBSizeBytes, rep.WALSizeBytes)
	fmt.Fprintf(a.Stdout, "  Schema Version:  v%d (binary supports v%d)\n", rep.SchemaVersion, rep.BinarySchemaVersion)
	if rep.EmbedModel != "" {
		fmt.Fprintf(a.Stdout, "  Embedding Space: %s (%dd)\n", rep.EmbedModel, rep.EmbedDim)
	}
	if rep.UpdatedAt != "" {
		fmt.Fprintf(a.Stdout, "  Timestamps:      created=%s updated=%s\n", rep.CreatedAt, rep.UpdatedAt)
	}

	fmt.Fprintln(a.Stdout, "\n  Table Counts:")
	var tblNames []string
	for k := range rep.TableCounts {
		tblNames = append(tblNames, k)
	}
	sort.Strings(tblNames)
	for _, tbl := range tblNames {
		fmt.Fprintf(a.Stdout, "    %-20s %d\n", tbl, rep.TableCounts[tbl])
	}

	fmt.Fprintf(a.Stdout, "\n  Executions Provenance (trainable=%d, proprietary=%d, judge_tainted=%d, total_cost=$%.6f):\n",
		rep.ExecutionsTrainableCount, rep.ExecutionsProprietaryCount, rep.ExecutionsJudgeTaintedCount, rep.ExecutionsTotalCostUSD,
	)
	printSortedCountMap(a.Stdout, "by_origin", rep.ExecutionsByOrigin)
	printSortedCountMap(a.Stdout, "by_license", rep.ExecutionsByLicense)
	printSortedCountMap(a.Stdout, "by_verify", rep.ExecutionsByVerifyStatus)

	fmt.Fprintf(a.Stdout, "\n  Recipes Provenance (active_trainable=%d):\n", rep.RecipesTrainableCount)
	printSortedCountMap(a.Stdout, "by_status", rep.RecipesByStatus)
	printSortedCountMap(a.Stdout, "by_license", rep.RecipesByLicense)
	return nil
}

func printSortedCountMap(w interface{ Write([]byte) (int, error) }, label string, m map[string]int) {
	if len(m) == 0 {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	fmt.Fprintf(w, "    %-12s %s\n", label+":", strings.Join(parts, ", "))
}

func (a *App) runDBExecutions(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db executions", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir, tag, provID, origin, status string
	var trainableOnly, jsonOut bool
	var limit int
	fs.StringVar(&dbFlag, "db", "", "Explicit path to a SQLite store.db file")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.StringVar(&tag, "tag", "", "Filter by capability_tag (e.g. lang:go)")
	fs.StringVar(&provID, "provider", "", "Filter by provider_id")
	fs.StringVar(&origin, "origin", "", "Filter by origin_class (e.g. local_ollama, paid_api_first_party, agy_subagent)")
	fs.StringVar(&status, "status", "", "Filter by verify_status (passed, failed, not_run)")
	fs.BoolVar(&trainableOnly, "trainable", false, "Only show training_eligible=1 executions")
	fs.IntVar(&limit, "limit", 25, "Maximum rows to return (newest first)")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON array")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("db executions", posArgs); err != nil {
		return err
	}

	dbPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	rows, err := store.QueryExecutionsReadOnly(ctx, dbPath, store.ExecutionFilter{
		CapabilityTag: tag,
		ProviderID:    provID,
		OriginClass:   origin,
		VerifyStatus:  status,
		TrainableOnly: trainableOnly,
		Limit:         limit,
	})
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}

	if len(rows) == 0 {
		fmt.Fprintln(a.Stdout, "No executions matched filter.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tCREATED_UTC\tTAG\tPROVIDER\tMODEL\tORIGIN\tVERIFY\tLICENSE\tTRAIN\tTOKENS\tCOST_USD")
	for _, r := range rows {
		shortID := r.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		orig := string(r.OriginClass)
		if orig == "" {
			orig = string(r.TOSClass)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%t\t%d/%d\t$%.4f\n",
			shortID,
			r.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
			r.CapabilityTag,
			r.ProviderID,
			truncateSingleLine(r.ModelName, 24),
			orig,
			r.VerifyStatus,
			r.SourceLicense,
			r.TrainingEligible,
			r.PromptTokens,
			r.OutputTokens,
			r.EstCostUSD,
		)
	}
	return tw.Flush()
}

func (a *App) runDBRecipes(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db recipes", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir, tag, status string
	var trainableOnly, jsonOut bool
	var limit int
	fs.StringVar(&dbFlag, "db", "", "Explicit path to a SQLite store.db file")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.StringVar(&tag, "tag", "", "Filter by capability_tag")
	fs.StringVar(&status, "status", "active", "Filter by status (active, flagged, superseded, archived, or all)")
	fs.BoolVar(&trainableOnly, "trainable", false, "Only show training_eligible=1 recipes")
	fs.IntVar(&limit, "limit", 50, "Maximum rows to return")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON array")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("db recipes", posArgs); err != nil {
		return err
	}

	dbPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	rows, err := store.QueryRecipesReadOnly(ctx, dbPath, store.RecipeFilter{
		CapabilityTag: tag,
		Status:        status,
		TrainableOnly: trainableOnly,
		Limit:         limit,
	})
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}

	if len(rows) == 0 {
		fmt.Fprintln(a.Stdout, "No recipes matched filter.")
		return nil
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tVER\tSTATUS\tTAG\tPROVIDER\tLICENSE\tTRAIN\tUSE/PASS/FAIL\tTITLE")
	for _, r := range rows {
		shortID := r.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		fmt.Fprintf(tw, "%s\tv%d\t%s\t%s\t%s\t%s\t%t\t%d/%d/%d\t%s\n",
			shortID,
			r.Version,
			r.Status,
			r.CapabilityTag,
			r.OriginProvider,
			r.SourceLicense,
			r.TrainingEligible,
			r.UseCount,
			r.PassCount,
			r.FailCount,
			truncateSingleLine(r.Title, 44),
		)
	}
	return tw.Flush()
}

func (a *App) runDBShow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db show", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir string
	var scrubSecrets, jsonOut bool
	fs.StringVar(&dbFlag, "db", "", "Explicit path to a SQLite store.db file")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&scrubSecrets, "scrub", false, "Redact detected bearer keys/credentials in prompt & output fields")
	fs.BoolVar(&jsonOut, "json", false, "Emit structured JSON detail")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return fmt.Errorf("usage: %s db show <execution_id|recipe_id> [--db <file>] [--scrub] [--json]", brand.AppName)
	}

	dbPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	detail, err := store.LookupRecordByIDReadOnly(ctx, dbPath, posArgs[0])
	if err != nil {
		return err
	}

	if scrubSecrets {
		if detail.Execution != nil {
			detail.Execution.PromptText, _ = forge.ScrubSecrets(detail.Execution.PromptText)
			detail.Execution.OutputText, _ = forge.ScrubSecrets(detail.Execution.OutputText)
			detail.Execution.FailureExcerpt, _ = forge.ScrubSecrets(detail.Execution.FailureExcerpt)
		}
		if detail.Recipe != nil {
			detail.Recipe.Intent, _ = forge.ScrubSecrets(detail.Recipe.Intent)
			detail.Recipe.SolutionPattern, _ = forge.ScrubSecrets(detail.Recipe.SolutionPattern)
		}
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(detail)
	}

	if detail.Execution != nil {
		e := detail.Execution
		fmt.Fprintf(a.Stdout, "=== Execution %s ===\n", e.ID)
		fmt.Fprintf(a.Stdout, "  Created UTC:     %s\n", e.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
		fmt.Fprintf(a.Stdout, "  Project / Tag:   %s / %s (tier=%s)\n", e.ProjectName, e.CapabilityTag, e.TaskTier)
		fmt.Fprintf(a.Stdout, "  Provider / Mod:  %s / %s (requested=%s, served=%s)\n",
			e.ProviderID, e.ModelName, firstNonEmptyCLI(e.RequestedModel, "-"), firstNonEmptyCLI(e.ServedModelVersion, "-"))
		fmt.Fprintf(a.Stdout, "  Origin / Tier:   origin_class=%s privacy_tier=%s tos_class=%s\n",
			e.OriginClass, e.BillingPrivacyTier, e.TOSClass)
		fmt.Fprintf(a.Stdout, "  Provenance:      license=%s (%s) proprietary_lineage=%t judge_tainted=%t training_eligible=%t judge_eligible=%t\n",
			e.SourceLicense, firstNonEmptyCLI(e.LicenseRef, "-"), e.ProprietaryLineage, e.JudgeTainted, e.TrainingEligible, e.TrainingJudgeEligible)
		if e.CommercialCartridgeRef != "" {
			fmt.Fprintf(a.Stdout, "  Commercial Ref:  %s (serial=%s)\n", e.CommercialCartridgeRef, firstNonEmptyCLI(e.CommercialBundleSerial, "-"))
		}
		fmt.Fprintf(a.Stdout, "  Verification:    %s (verified_pass=%t, latency=%dms)\n", e.VerifyStatus, e.VerifiedPass, e.LatencyMS)
		fmt.Fprintf(a.Stdout, "  Usage / Cost:    %d prompt (%d cached) / %d output | $%.6f\n",
			e.PromptTokens, e.CachedTokens, e.OutputTokens, e.EstCostUSD)
		if e.ParentExecutionID != "" {
			fmt.Fprintf(a.Stdout, "  Parent Exec ID:  %s\n", e.ParentExecutionID)
		}
		if len(detail.ChildExecutionIDs) > 0 {
			fmt.Fprintf(a.Stdout, "  Child Exec IDs:  %s\n", strings.Join(detail.ChildExecutionIDs, ", "))
		}
		if len(e.RecipeIDs) > 0 {
			fmt.Fprintf(a.Stdout, "  Linked Recipes:  %s\n", strings.Join(e.RecipeIDs, ", "))
		}
		if strings.TrimSpace(e.FailureExcerpt) != "" {
			fmt.Fprintf(a.Stdout, "\n--- Failure Excerpt ---\n%s\n", strings.TrimSpace(e.FailureExcerpt))
		}
		fmt.Fprintf(a.Stdout, "\n--- Prompt Text ---\n%s\n", e.PromptText)
		fmt.Fprintf(a.Stdout, "\n--- Output Text ---\n%s\n", e.OutputText)
		return nil
	}

	if detail.Recipe != nil {
		r := detail.Recipe
		fmt.Fprintf(a.Stdout, "=== Recipe %s (v%d, status=%s) ===\n", r.ID, r.Version, r.Status)
		fmt.Fprintf(a.Stdout, "  Title:           %s\n", r.Title)
		fmt.Fprintf(a.Stdout, "  Tag / Stack:     %s / %s\n", r.CapabilityTag, r.LangStack)
		fmt.Fprintf(a.Stdout, "  Origin:          provider=%s model=%s exec_id=%s origin_class=%s privacy_tier=%s\n",
			r.OriginProvider, firstNonEmptyCLI(r.OriginModel, "-"), firstNonEmptyCLI(r.OriginExecutionID, "-"), r.OriginClass, r.BillingPrivacyTier)
		fmt.Fprintf(a.Stdout, "  Provenance:      license=%s (%s) proprietary_lineage=%t judge_tainted=%t training_eligible=%t\n",
			r.SourceLicense, firstNonEmptyCLI(r.LicenseRef, "-"), r.ProprietaryLineage, r.JudgeTainted, r.TrainingEligible)
		if r.CommercialCartridgeRef != "" {
			fmt.Fprintf(a.Stdout, "  Commercial Ref:  %s (serial=%s)\n", r.CommercialCartridgeRef, firstNonEmptyCLI(r.CommercialBundleSerial, "-"))
		}
		fmt.Fprintf(a.Stdout, "  Telemetry:       use=%d pass=%d fail=%d pending_reviews=%d\n",
			r.UseCount, r.PassCount, r.FailCount, detail.PendingReviewCount)
		fmt.Fprintf(a.Stdout, "\n--- Intent ---\n%s\n", r.Intent)
		fmt.Fprintf(a.Stdout, "\n--- Solution Pattern ---\n%s\n", r.SolutionPattern)
	}
	return nil
}

func (a *App) runDBQuery(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db query", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir, format string
	var jsonFlag bool
	var maxRows int
	fs.StringVar(&dbFlag, "db", "", "Explicit path to a SQLite store.db file")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.StringVar(&format, "format", "table", "Output format: table, json, or jsonl")
	fs.BoolVar(&jsonFlag, "json", false, "Shorthand for --format json")
	fs.IntVar(&maxRows, "max-rows", 500, "Maximum rows returned before truncation")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 || strings.TrimSpace(posArgs[0]) == "" {
		return fmt.Errorf("usage: %s db query \"<SELECT ...>\" [--db <file>] [--format table|json|jsonl] [--max-rows 500]", brand.AppName)
	}
	if jsonFlag {
		format = "json"
	}
	normFmt := strings.ToLower(strings.TrimSpace(format))
	switch normFmt {
	case "table", "json", "jsonl":
	default:
		return fmt.Errorf("unsupported --format %q (expected table, json, or jsonl)", format)
	}

	dbPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	res, err := store.RunReadOnlySQL(ctx, dbPath, posArgs[0], maxRows)
	if err != nil {
		return err
	}

	switch normFmt {
	case "json":
		rowsAsMaps := sqlResultToMaps(res)
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"columns":   res.Columns,
			"row_count": res.RowCount,
			"truncated": res.Truncated,
			"rows":      rowsAsMaps,
		})
	case "jsonl":
		enc := json.NewEncoder(a.Stdout)
		for _, m := range sqlResultToMaps(res) {
			if err := enc.Encode(m); err != nil {
				return err
			}
		}
		return nil
	default:
		if len(res.Columns) == 0 {
			fmt.Fprintln(a.Stdout, "(0 columns)")
			return nil
		}
		tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, strings.Join(res.Columns, "\t"))
		for _, row := range res.Rows {
			cells := make([]string, len(row))
			for i, v := range row {
				if v == nil {
					cells[i] = "NULL"
				} else {
					cells[i] = truncateSingleLine(fmt.Sprintf("%v", v), 96)
				}
			}
			fmt.Fprintln(tw, strings.Join(cells, "\t"))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if res.Truncated && a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "[note] output truncated at --max-rows=%d\n", maxRows)
		}
		return nil
	}
}

func sqlResultToMaps(res store.SQLQueryResult) []map[string]any {
	out := make([]map[string]any, 0, len(res.Rows))
	for _, row := range res.Rows {
		m := make(map[string]any, len(res.Columns))
		for i, col := range res.Columns {
			if i < len(row) {
				m[col] = row[i]
			}
		}
		out = append(out, m)
	}
	return out
}

func (a *App) runDBExecWritable(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db exec", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir string
	var writable, yes, jsonOut bool
	fs.StringVar(&dbFlag, "db", "", "Explicit path to a SQLite store.db file")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&writable, "writable", false, "Explicitly unlock read-write SQLite execution (unsupported / at your own risk)")
	fs.BoolVar(&yes, "yes", false, "Skip interactive mutation confirmation prompt")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON write summary")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if !writable {
		return fmt.Errorf("db exec refused: %s db is read-only by default; pass --writable to execute raw SQL mutations at your own risk", brand.AppName)
	}
	if len(posArgs) != 1 || strings.TrimSpace(posArgs[0]) == "" {
		return fmt.Errorf("usage: %s db exec --writable [--yes] [--db <file>] \"<SQL>\"", brand.AppName)
	}

	dbPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	redactedPath := brand.RedactHomePath(dbPath)

	if a.Stderr != nil {
		fmt.Fprintf(a.Stderr, "[warning] Direct SQLite mutations on %s bypass application workflows and are performed at your own risk (back up store.db first).\n", redactedPath)
	}

	if !yes {
		if !a.isInteractiveSeat() || a.Stdin == nil {
			return fmt.Errorf("db exec --writable in non-interactive mode requires explicit --yes confirmation")
		}
		if a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "Execute writable SQL against %s? [y/N]: ", redactedPath)
		}
		reader := bufio.NewReader(a.Stdin)
		line, rErr := reader.ReadString('\n')
		if rErr != nil && len(line) == 0 {
			return errors.New("db exec aborted (no confirmation input)")
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			return errors.New("db exec aborted by operator")
		}
	}

	res, err := store.RunWritableSQL(ctx, dbPath, posArgs[0])
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"db_path":       redactedPath,
			"rows_affected": res.RowsAffected,
			"writable":      true,
		})
	}
	fmt.Fprintf(a.Stdout, "Executed writable SQL on %s (rows_affected=%d).\n", redactedPath, res.RowsAffected)
	return nil
}

func truncateSingleLine(s string, maxRunes int) string {
	collapsed := strings.Join(strings.Fields(s), " ")
	runes := []rune(collapsed)
	if len(runes) <= maxRunes || maxRunes <= 3 {
		return collapsed
	}
	return string(runes[:maxRunes-3]) + "..."
}

func firstNonEmptyCLI(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
