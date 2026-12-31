package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/store"
)

var validDBProfileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type resolvedDBTarget struct {
	Path        string `json:"db_path"`
	DefaultPath string `json:"default_db_path"`
	Source      string `json:"source"` // "flag", "env:GALT_DB_PATH", "active_db", or "default"
	IsCustom    bool   `json:"is_custom"`
}

func (a *App) printDBUsage() {
	fmt.Fprintf(a.Stderr, `Usage:
  %s db stats [--db <file>] [--config-dir <dir>] [--json]
  %s db executions [--db <file>] [--config-dir <dir>] [--tag <capability_tag>] [--provider <id>] [--origin <class>] [--status <passed|failed|not_run>] [--trainable] [--limit 25] [--json]
  %s db recipes [--db <file>] [--config-dir <dir>] [--tag <capability_tag>] [--status <active|flagged|superseded|archived|all>] [--trainable] [--limit 50] [--json]
  %s db show <id-or-prefix> [--db <file>] [--config-dir <dir>] [--scrub] [--json]
  %s db query "<SELECT ...>" [--db <file>] [--config-dir <dir>] [--format table|json|jsonl] [--max-rows 500]
  %s db exec --writable [--yes] [--db <file>] [--config-dir <dir>] [--json] "<SQL>"
  %s db backup [-o <backup.db>] [--db <src.db>] [--force] [--config-dir <dir>] [--json]
  %s db clone <name-or-path> [--from <src.db>] [--use] [--force] [--config-dir <dir>] [--json]
  %s db use <name-or-path | default> [--default] [--config-dir <dir>] [--json]
  %s db current [--db <file>] [--config-dir <dir>] [--json]
  %s db list [--config-dir <dir>] [--json]
  %s db restore <backup-or-name-or-path> [--to <dest.db>] [--no-pre-backup] [--yes] [--config-dir <dir>] [--json]

Notes:
  - Read-only by default (mode=ro + PRAGMA query_only=ON): stats, executions, recipes, show, and query/sql never acquire write locks or mutate -wal/-shm files.
  - 'backup', 'clone', and 'restore' use online SQLite 'VACUUM INTO' snapshots (WAL-consistent, 0600 permissions, atomic rename).
  - Active database precedence: --db / --db-path > $%s > ~/.config/%s/%s ('%s db use') > default store.db.
  - Direct SQLite mutations via 'exec --writable' bypass application workflows and are performed at your own risk (clone or back up first).
`,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName, brand.AppName,
		brand.DBPathEnvVar, brand.AppName, brand.ActiveDBPointerFileName, brand.AppName,
	)
}

// resolveRuntimeDBPath resolves the effective SQLite store path in priority order:
//  1. Explicit CLI flag (--db or --db-path)
//  2. Process environment variable ($GALT_DB_PATH)
//  3. Persistent pointer file (<cfgDir>/active_db set via `galt db use`)
//  4. Canonical default (<cfgDir>/store.db)
func resolveRuntimeDBPath(cfgDir, explicitFlag string) (resolvedDBTarget, error) {
	absCfg, err := filepath.Abs(strings.TrimSpace(cfgDir))
	if err != nil {
		return resolvedDBTarget{}, fmt.Errorf("resolve config dir %q: %w", cfgDir, err)
	}
	defaultPath := filepath.Join(absCfg, brand.DefaultDBFileName)

	cleanAndResolve := func(raw, source string) (resolvedDBTarget, error) {
		if strings.ContainsRune(raw, '\x00') {
			return resolvedDBTarget{}, fmt.Errorf("invalid NUL byte in %s database path", source)
		}
		abs, aErr := resolveExistingOrCandidateDBPath(absCfg, raw, false)
		if aErr != nil {
			return resolvedDBTarget{}, aErr
		}
		return resolvedDBTarget{
			Path:        abs,
			DefaultPath: defaultPath,
			Source:      source,
			IsCustom:    abs != defaultPath,
		}, nil
	}

	if trimmed := strings.TrimSpace(explicitFlag); trimmed != "" {
		return cleanAndResolve(trimmed, "flag")
	}
	if envVal := strings.TrimSpace(os.Getenv(brand.DBPathEnvVar)); envVal != "" {
		return cleanAndResolve(envVal, "env:"+brand.DBPathEnvVar)
	}
	if ptrPath, ok, pErr := readActiveDBPointer(absCfg); pErr != nil {
		return resolvedDBTarget{}, pErr
	} else if ok && ptrPath != "" {
		return resolvedDBTarget{
			Path:        ptrPath,
			DefaultPath: defaultPath,
			Source:      "active_db",
			IsCustom:    ptrPath != defaultPath,
		}, nil
	}

	return resolvedDBTarget{
		Path:        defaultPath,
		DefaultPath: defaultPath,
		Source:      "default",
		IsCustom:    false,
	}, nil
}

func readActiveDBPointer(absCfgDir string) (string, bool, error) {
	ptrFile := filepath.Join(absCfgDir, brand.ActiveDBPointerFileName)
	raw, err := os.ReadFile(ptrFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read %s: %w", ptrFile, err)
	}
	target := strings.TrimSpace(string(raw))
	if target == "" {
		return "", false, nil
	}
	if strings.ContainsRune(target, '\x00') {
		return "", false, fmt.Errorf("invalid NUL byte in %s", ptrFile)
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(absCfgDir, target)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", false, err
	}
	return absTarget, true, nil
}

func writeActiveDBPointer(absCfgDir, absTargetDB string) error {
	if err := os.MkdirAll(absCfgDir, 0o700); err != nil {
		return fmt.Errorf("create config directory %q: %w", absCfgDir, err)
	}
	ptrFile := filepath.Join(absCfgDir, brand.ActiveDBPointerFileName)
	tmp, err := os.CreateTemp(absCfgDir, ".active_db.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp active_db pointer: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.WriteString(absTargetDB + "\n"); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, ptrFile); err != nil {
		return err
	}
	committed = true
	return nil
}

func clearActiveDBPointer(absCfgDir string) error {
	ptrFile := filepath.Join(absCfgDir, brand.ActiveDBPointerFileName)
	if err := os.Remove(ptrFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", ptrFile, err)
	}
	return nil
}

// resolveCloneDestination maps a profile shorthand name (e.g. "exp-v2") to
// `<cfgDir>/dbs/exp-v2.db`, while preserving explicit relative/absolute paths
// (`./exp.db`, `/tmp/exp.db`).
func resolveCloneDestination(absCfgDir, nameOrPath string) (string, error) {
	trimmed := strings.TrimSpace(nameOrPath)
	if trimmed == "" {
		return "", errors.New("destination database name or path is required")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("destination contains invalid NUL byte")
	}
	if strings.EqualFold(trimmed, "default") {
		return "", errors.New("cannot use reserved name 'default' as a clone destination (use 'db restore' to restore default store.db)")
	}
	isBareName := !strings.ContainsAny(trimmed, `/\`) && !strings.HasPrefix(trimmed, ".")
	if isBareName {
		baseName := trimmed
		low := strings.ToLower(baseName)
		if !strings.HasSuffix(low, ".db") && !strings.HasSuffix(low, ".sqlite") && !strings.HasSuffix(low, ".sqlite3") {
			if !validDBProfileNameRe.MatchString(baseName) {
				return "", fmt.Errorf("invalid database profile name %q (allowed: letters, digits, '.', '_', '-')", trimmed)
			}
			return filepath.Join(absCfgDir, brand.DefaultDBProfilesSubdir, baseName+".db"), nil
		}
		stem := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(baseName, ".db"), ".sqlite"), ".sqlite3")
		if validDBProfileNameRe.MatchString(stem) {
			return filepath.Join(absCfgDir, brand.DefaultDBProfilesSubdir, baseName), nil
		}
	}
	return filepath.Abs(trimmed)
}

// resolveExistingOrCandidateDBPath resolves a profile shorthand name (`exp-v2`),
// backup filename (when searchBackups is true), `"default"`, or file path.
func resolveExistingOrCandidateDBPath(absCfgDir, nameOrPath string, searchBackups bool) (string, error) {
	trimmed := strings.TrimSpace(nameOrPath)
	if trimmed == "" {
		return "", errors.New("database name or path is required")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("database path contains invalid NUL byte")
	}
	if strings.EqualFold(trimmed, "default") {
		return filepath.Join(absCfgDir, brand.DefaultDBFileName), nil
	}
	if !strings.ContainsAny(trimmed, `/\`) && !strings.HasPrefix(trimmed, ".") {
		// If literal file exists in CWD, prefer CWD only when it has an explicit .db/.sqlite extension.
		low := strings.ToLower(trimmed)
		hasExt := strings.HasSuffix(low, ".db") || strings.HasSuffix(low, ".sqlite") || strings.HasSuffix(low, ".sqlite3")
		if hasExt {
			if absCWD, err := filepath.Abs(trimmed); err == nil {
				if _, sErr := os.Stat(absCWD); sErr == nil {
					return absCWD, nil
				}
			}
		}
		candidates := []string{
			filepath.Join(absCfgDir, brand.DefaultDBProfilesSubdir, trimmed),
			filepath.Join(absCfgDir, brand.DefaultDBProfilesSubdir, trimmed+".db"),
		}
		if searchBackups {
			candidates = append(candidates,
				filepath.Join(absCfgDir, brand.DefaultDBBackupsSubdir, trimmed),
				filepath.Join(absCfgDir, brand.DefaultDBBackupsSubdir, trimmed+".db"),
			)
		}
		for _, c := range candidates {
			if _, sErr := os.Stat(c); sErr == nil {
				return c, nil
			}
		}
		if !hasExt && validDBProfileNameRe.MatchString(trimmed) {
			return filepath.Join(absCfgDir, brand.DefaultDBProfilesSubdir, trimmed+".db"), nil
		}
	}
	return filepath.Abs(trimmed)
}

func resolveInspectDBPath(explicitDBPath, configDir string) (string, error) {
	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		if trimmed := strings.TrimSpace(explicitDBPath); trimmed != "" {
			return filepath.Abs(trimmed)
		}
		return "", err
	}
	target, err := resolveRuntimeDBPath(cfgDir, explicitDBPath)
	if err != nil {
		return "", err
	}
	return target.Path, nil
}

func (a *App) runDB(ctx context.Context, args []string) error {
	if len(args) == 0 {
		a.printDBUsage()
		return errors.New("db subcommand required (stats, executions, recipes, show, query, exec, backup, clone, use, current, list, or restore)")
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
	case "backup":
		return a.runDBBackup(ctx, args[1:])
	case "clone", "copy", "fork":
		return a.runDBClone(ctx, args[1:])
	case "use", "switch":
		return a.runDBUse(ctx, args[1:])
	case "current", "active":
		return a.runDBCurrent(ctx, args[1:])
	case "list", "ls":
		return a.runDBList(ctx, args[1:])
	case "restore":
		return a.runDBRestore(ctx, args[1:])
	default:
		a.printDBUsage()
		return fmt.Errorf("unknown db subcommand %q (expected stats, executions, recipes, show, query, exec, backup, clone, use, current, list, or restore)", args[0])
	}
}

func (a *App) runDBBackup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db backup", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, outPath, configDir string
	var force, jsonOut bool
	fs.StringVar(&dbFlag, "db", "", "Source SQLite database path (defaults to currently active DB)")
	fs.StringVar(&outPath, "o", "", "Destination backup file path (default: ~/.config/"+brand.AppName+"/backups/store-<UTC>.db)")
	fs.StringVar(&outPath, "out", "", "Alias for -o")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&force, "force", false, "Overwrite destination file if it already exists")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON backup summary")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) == 1 && strings.TrimSpace(outPath) == "" {
		outPath = posArgs[0]
	} else if err := rejectUnexpectedPositionalArgs("db backup", posArgs); err != nil {
		return err
	}

	cfgDir, err := resolveConfigDir(configDir)
	if err != nil && strings.TrimSpace(dbFlag) == "" {
		return err
	}
	srcPath, err := resolveInspectDBPath(dbFlag, configDir)
	if err != nil {
		return err
	}
	if strings.TrimSpace(outPath) == "" {
		ts := a.now().UTC().Format("20060102-150405Z")
		outPath = filepath.Join(cfgDir, brand.DefaultDBBackupsSubdir, fmt.Sprintf("store-%s.db", ts))
	}

	snap, err := store.SnapshotDatabase(ctx, srcPath, outPath, force)
	if err != nil {
		return err
	}
	snap.SourcePath = brand.RedactHomePath(snap.SourcePath)
	snap.DestinationPath = brand.RedactHomePath(snap.DestinationPath)

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}
	fmt.Fprintf(a.Stdout, "Created WAL-consistent backup snapshot: %s (%d bytes, schema=v%d, from=%s)\n",
		snap.DestinationPath, snap.SizeBytes, snap.SchemaVersion, snap.SourcePath)
	return nil
}

func (a *App) runDBClone(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db clone", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var fromDB, configDir string
	var useNow, force, jsonOut bool
	fs.StringVar(&fromDB, "from", "", "Source SQLite database to clone (defaults to currently active DB)")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&useNow, "use", false, "Immediately switch active_db to the newly cloned database")
	fs.BoolVar(&force, "force", false, "Overwrite destination database if it already exists")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON clone summary")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 || strings.TrimSpace(posArgs[0]) == "" {
		return fmt.Errorf("usage: %s db clone <name-or-path> [--from <src.db>] [--use] [--force] [--json]", brand.AppName)
	}

	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		return err
	}
	absCfg, err := filepath.Abs(cfgDir)
	if err != nil {
		return err
	}

	srcPath, err := resolveInspectDBPath(fromDB, configDir)
	if err != nil {
		return err
	}
	dstPath, err := resolveCloneDestination(absCfg, posArgs[0])
	if err != nil {
		return err
	}

	snap, err := store.SnapshotDatabase(ctx, srcPath, dstPath, force)
	if err != nil {
		return err
	}
	if useNow {
		if err := writeActiveDBPointer(absCfg, snap.DestinationPath); err != nil {
			return err
		}
	}

	redactedSrc := brand.RedactHomePath(snap.SourcePath)
	redactedDst := brand.RedactHomePath(snap.DestinationPath)
	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"source_path":      redactedSrc,
			"destination_path": redactedDst,
			"size_bytes":       snap.SizeBytes,
			"schema_version":   snap.SchemaVersion,
			"activated":        useNow,
		})
	}
	fmt.Fprintf(a.Stdout, "Cloned database for experimentation: %s (%d bytes, schema=v%d, from=%s)\n",
		redactedDst, snap.SizeBytes, snap.SchemaVersion, redactedSrc)
	if useNow {
		fmt.Fprintf(a.Stdout, "Active database switched to: %s (run '%s db use default' to switch back)\n", redactedDst, brand.AppName)
	} else {
		fmt.Fprintf(a.Stdout, "To activate: '%s db use %s' or pass '--db-path %s'\n", brand.AppName, posArgs[0], redactedDst)
	}
	return nil
}

func (a *App) runDBUse(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db use", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var configDir string
	var resetDefault, jsonOut bool
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&resetDefault, "default", false, "Reset active database back to canonical default store.db")
	fs.BoolVar(&resetDefault, "reset", false, "Alias for --default")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON active database status")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}

	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		return err
	}
	absCfg, err := filepath.Abs(cfgDir)
	if err != nil {
		return err
	}
	defaultPath := filepath.Join(absCfg, brand.DefaultDBFileName)

	if len(posArgs) == 0 && !resetDefault {
		return a.runDBCurrent(ctx, args)
	}
	if len(posArgs) > 1 || (resetDefault && len(posArgs) > 0) {
		return fmt.Errorf("usage: %s db use <name-or-path | default> [--default] [--config-dir <dir>] [--json]", brand.AppName)
	}

	if resetDefault || strings.EqualFold(strings.TrimSpace(posArgs[0]), "default") {
		if err := clearActiveDBPointer(absCfg); err != nil {
			return err
		}
		redacted := brand.RedactHomePath(defaultPath)
		if jsonOut {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"active_db_path": redacted,
				"source":         "default",
				"is_custom":      false,
			})
		}
		fmt.Fprintf(a.Stdout, "Active database reset to default: %s\n", redacted)
		return nil
	}

	candidatePath, err := resolveExistingOrCandidateDBPath(absCfg, posArgs[0], true)
	if err != nil {
		return err
	}
	if candidatePath == defaultPath {
		if err := clearActiveDBPointer(absCfg); err != nil {
			return err
		}
	} else {
		probe := store.ProbeSchemaReadOnly(ctx, candidatePath)
		switch probe.Status {
		case store.DBStatusNotInitialized:
			return fmt.Errorf("%w: %s (create one first with '%s db clone %s --use')",
				store.ErrNotFound, brand.RedactHomePath(candidatePath), brand.AppName, posArgs[0])
		case store.DBStatusEmpty, store.DBStatusUnreadable:
			return fmt.Errorf("refusing to activate %s: invalid SQLite database (status=%s)",
				brand.RedactHomePath(candidatePath), probe.Status)
		}
		if err := writeActiveDBPointer(absCfg, candidatePath); err != nil {
			return err
		}
	}

	redacted := brand.RedactHomePath(candidatePath)
	isCustom := candidatePath != defaultPath
	source := "default"
	if isCustom {
		source = "active_db"
	}
	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"active_db_path": redacted,
			"source":         source,
			"is_custom":      isCustom,
		})
	}
	fmt.Fprintf(a.Stdout, "Active database set to: %s (source=%s)\n", redacted, source)
	if envOverride := strings.TrimSpace(os.Getenv(brand.DBPathEnvVar)); envOverride != "" && a.Stderr != nil {
		fmt.Fprintf(a.Stderr, "[note] $%s is currently set in this shell (%s) and takes precedence until unset.\n",
			brand.DBPathEnvVar, brand.RedactHomePath(envOverride))
	}
	return nil
}

func (a *App) runDBCurrent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db current", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var dbFlag, configDir string
	var jsonOut bool
	fs.StringVar(&dbFlag, "db", "", "Explicit DB path override")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON status")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("db current", posArgs); err != nil {
		return err
	}

	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		return err
	}
	target, err := resolveRuntimeDBPath(cfgDir, dbFlag)
	if err != nil {
		return err
	}
	probe := store.ProbeSchemaReadOnly(ctx, target.Path)
	var sizeBytes int64
	if fi, sErr := os.Stat(target.Path); sErr == nil && !fi.IsDir() {
		sizeBytes = fi.Size()
	}

	redactedActive := brand.RedactHomePath(target.Path)
	redactedDefault := brand.RedactHomePath(target.DefaultPath)
	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"active_db_path":  redactedActive,
			"default_db_path": redactedDefault,
			"source":          target.Source,
			"is_custom":       target.IsCustom,
			"status":          probe.Status,
			"schema_version":  probe.SchemaVersion,
			"size_bytes":      sizeBytes,
		})
	}
	verStr := "-"
	if probe.SchemaVersion != nil {
		verStr = fmt.Sprintf("v%d", *probe.SchemaVersion)
	}
	fmt.Fprintf(a.Stdout, "Active DB:  %s (source=%s, custom=%t, status=%s, schema=%s, size=%d bytes)\n",
		redactedActive, target.Source, target.IsCustom, probe.Status, verStr, sizeBytes)
	if target.IsCustom {
		fmt.Fprintf(a.Stdout, "Default DB: %s\n", redactedDefault)
	}
	return nil
}

type dbCatalogEntry struct {
	Role          string `json:"role"` // "default", "experiment", "backup", or "external_active"
	Name          string `json:"name"`
	Path          string `json:"path"`
	Active        bool   `json:"active"`
	Status        string `json:"status"`
	SchemaVersion *int   `json:"schema_version"`
	SizeBytes     int64  `json:"size_bytes"`
	ModifiedUTC   string `json:"modified_utc,omitempty"`
}

func (a *App) runDBList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var configDir string
	var jsonOut bool
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON catalog")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("db list", posArgs); err != nil {
		return err
	}

	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		return err
	}
	absCfg, err := filepath.Abs(cfgDir)
	if err != nil {
		return err
	}
	target, err := resolveRuntimeDBPath(absCfg, "")
	if err != nil {
		return err
	}

	seenPaths := make(map[string]bool)
	var entries []dbCatalogEntry

	inspectCandidate := func(role, name, absPath string) {
		seenPaths[absPath] = true
		probe := store.ProbeSchemaReadOnly(ctx, absPath)
		var sz int64
		var modUTC string
		if fi, sErr := os.Stat(absPath); sErr == nil && !fi.IsDir() {
			sz = fi.Size()
			modUTC = fi.ModTime().UTC().Format("2006-01-02T15:04:05Z")
		}
		entries = append(entries, dbCatalogEntry{
			Role:          role,
			Name:          name,
			Path:          brand.RedactHomePath(absPath),
			Active:        absPath == target.Path,
			Status:        probe.Status,
			SchemaVersion: probe.SchemaVersion,
			SizeBytes:     sz,
			ModifiedUTC:   modUTC,
		})
	}

	inspectCandidate("default", "default", target.DefaultPath)

	scanSubdir := func(role, subdir string) {
		dir := filepath.Join(absCfg, subdir)
		items, rErr := os.ReadDir(dir)
		if rErr != nil {
			return
		}
		for _, it := range items {
			if it.IsDir() {
				continue
			}
			low := strings.ToLower(it.Name())
			if !strings.HasSuffix(low, ".db") && !strings.HasSuffix(low, ".sqlite") && !strings.HasSuffix(low, ".sqlite3") {
				continue
			}
			full := filepath.Join(dir, it.Name())
			name := strings.TrimSuffix(it.Name(), ".db")
			inspectCandidate(role, name, full)
		}
	}
	scanSubdir("experiment", brand.DefaultDBProfilesSubdir)
	scanSubdir("backup", brand.DefaultDBBackupsSubdir)

	if !seenPaths[target.Path] {
		inspectCandidate("external_active", filepath.Base(target.Path), target.Path)
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"active_source": target.Source,
			"databases":     entries,
		})
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ACTIVE\tROLE\tNAME\tSCHEMA\tSTATUS\tSIZE_BYTES\tMODIFIED_UTC\tPATH")
	for _, e := range entries {
		mark := ""
		if e.Active {
			mark = "* (" + target.Source + ")"
		}
		ver := "-"
		if e.SchemaVersion != nil {
			ver = fmt.Sprintf("v%d", *e.SchemaVersion)
		}
		mod := firstNonEmptyCLI(e.ModifiedUTC, "-")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			mark, e.Role, e.Name, ver, e.Status, e.SizeBytes, mod, e.Path)
	}
	return tw.Flush()
}

func (a *App) runDBRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" db restore", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var toPath, configDir string
	var noPreBackup, yes, jsonOut bool
	fs.StringVar(&toPath, "to", "", "Destination database to overwrite (defaults to canonical default store.db)")
	fs.StringVar(&configDir, "config-dir", "", "Override config directory")
	fs.BoolVar(&noPreBackup, "no-pre-backup", false, "Skip automatic pre-restore backup snapshot of existing target DB")
	fs.BoolVar(&yes, "yes", false, "Skip interactive restore confirmation prompt")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON restore summary")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if len(posArgs) != 1 || strings.TrimSpace(posArgs[0]) == "" {
		return fmt.Errorf("usage: %s db restore <backup-or-name-or-path> [--to <dest.db>] [--no-pre-backup] [--yes] [--json]", brand.AppName)
	}

	cfgDir, err := resolveConfigDir(configDir)
	if err != nil {
		return err
	}
	absCfg, err := filepath.Abs(cfgDir)
	if err != nil {
		return err
	}

	srcPath, err := resolveExistingOrCandidateDBPath(absCfg, posArgs[0], true)
	if err != nil {
		return err
	}
	dstPath := filepath.Join(absCfg, brand.DefaultDBFileName)
	if strings.TrimSpace(toPath) != "" {
		dstPath, err = resolveExistingOrCandidateDBPath(absCfg, toPath, false)
		if err != nil {
			return err
		}
	}
	if srcPath == dstPath {
		return fmt.Errorf("db restore: source and destination are identical (%s)", brand.RedactHomePath(srcPath))
	}

	srcProbe := store.ProbeSchemaReadOnly(ctx, srcPath)
	switch srcProbe.Status {
	case store.DBStatusNotInitialized:
		return fmt.Errorf("%w: backup/source database %s", store.ErrNotFound, brand.RedactHomePath(srcPath))
	case store.DBStatusEmpty, store.DBStatusUnreadable:
		return fmt.Errorf("db restore refused: source %s is not a valid SQLite database (status=%s)",
			brand.RedactHomePath(srcPath), srcProbe.Status)
	}

	redactedSrc := brand.RedactHomePath(srcPath)
	redactedDst := brand.RedactHomePath(dstPath)
	if !yes {
		if !a.isInteractiveSeat() || a.Stdin == nil {
			return errors.New("db restore in non-interactive mode requires explicit --yes confirmation")
		}
		if a.Stderr != nil {
			fmt.Fprintf(a.Stderr, "Overwrite %s from %s? [y/N]: ", redactedDst, redactedSrc)
		}
		reader := bufio.NewReader(a.Stdin)
		line, rErr := reader.ReadString('\n')
		if rErr != nil && len(line) == 0 {
			return errors.New("db restore aborted (no confirmation input)")
		}
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			return errors.New("db restore aborted by operator")
		}
	}

	var preBackupPath string
	if !noPreBackup {
		if fi, sErr := os.Stat(dstPath); sErr == nil && !fi.IsDir() && fi.Size() > 0 {
			ts := a.now().UTC().Format("20060102-150405Z")
			autoBackup := filepath.Join(absCfg, brand.DefaultDBBackupsSubdir, fmt.Sprintf("pre-restore-%s.db", ts))
			preSnap, bErr := store.SnapshotDatabase(ctx, dstPath, autoBackup, true)
			if bErr != nil {
				return fmt.Errorf("pre-restore safety backup failed: %w", bErr)
			}
			preBackupPath = brand.RedactHomePath(preSnap.DestinationPath)
		}
	}

	restored, err := store.SnapshotDatabase(ctx, srcPath, dstPath, true)
	if err != nil {
		return err
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"restored_from":   redactedSrc,
			"restored_to":     redactedDst,
			"pre_backup_path": preBackupPath,
			"size_bytes":      restored.SizeBytes,
			"schema_version":  restored.SchemaVersion,
		})
	}
	if preBackupPath != "" {
		fmt.Fprintf(a.Stdout, "Saved pre-restore backup: %s\n", preBackupPath)
	}
	fmt.Fprintf(a.Stdout, "Restored %s from %s (%d bytes, schema=v%d).\n",
		redactedDst, redactedSrc, restored.SizeBytes, restored.SchemaVersion)
	return nil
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

var _ = time.UTC
