// Package agent implements Galt's white-box multi-turn local specialist loop
// over stateless TurnCompleter backends (InsightForge, Ollama, llama-server).
//
// Security & KV-cache design invariants:
//   - No Arbitrary Shell Tool: Micro-models receive four symlink-contained
//     workspace file primitives (read_file, edit_file, list_dir, search_text)
//     plus optional Cartridge-allowlisted MCP tools. Shell execution stays
//     strictly deterministic inside internal/verify.
//   - Immutable Prefix Bytes 0..N: System instructions and lexicographically
//     sorted canonical tool schemas never mutate across turns 1..K, and prior
//     <think>/reasoning blocks are never re-injected into assistant history.
//   - Turn-2 Vision Eviction: Raw base64 images permitted on Turn 1 under
//     visual_fidelity_turn1_then_evict are swapped in-place for their cached
//     local VisionDigest context_block before Turn 2+ is sent.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
)

const (
	maxReadFileBytes = 64 * 1024   // 64 KiB read window cap per tool call
	maxEditFileBytes = 1024 * 1024 // 1 MiB max editable file size
	maxListEntries   = 300
	maxWalkScanCap   = 5000
	maxSearchMatches = 60
)

// ErrPathEscape is returned when a model tool call attempts to access a path
// outside the configured WorkDir via "../", absolute paths, or symlinks.
var ErrPathEscape = errors.New("workspace tool: path escapes work_dir")

// WorkspaceTools executes the built-in symlink-contained file primitives
// inside a canonicalized WorkDir, optionally enforcing an in-memory ShadowOverlay
// (`--mode shadow`) or a file-disjoint write allowlist for parallel subagents.
type WorkspaceTools struct {
	realRoot              string
	readOnly              bool
	shadow                *ShadowOverlay
	allowedWrite          map[string]bool
	patternsScrubbed      atomic.Int32
	sensitiveReadsBlocked atomic.Int32
}

// PatternsScrubbed returns the count of credential/token patterns deterministically
// scrubbed across read_file and search_text outputs during this workspace session.
func (w *WorkspaceTools) PatternsScrubbed() int {
	if w == nil {
		return 0
	}
	return int(w.patternsScrubbed.Load())
}

// SensitiveReadsBlocked returns the count of direct read attempts on blocked
// credential files (.env, private keys, kubeconfig, etc.) refused during this session.
func (w *WorkspaceTools) SensitiveReadsBlocked() int {
	if w == nil {
		return 0
	}
	return int(w.sensitiveReadsBlocked.Load())
}

// SetShadowOverlay attaches an in-memory ShadowOverlay so proposed writes stay
// staged off-disk until operator approval while remaining visible to read_file.
func (w *WorkspaceTools) SetShadowOverlay(s *ShadowOverlay) {
	if w != nil {
		w.shadow = s
	}
}

// SetAllowedWriteFiles restricts write operations to the given relative workspace
// file paths (used by parallel file-disjoint subagents to prevent write races).
func (w *WorkspaceTools) SetAllowedWriteFiles(relPaths []string) {
	if w == nil || len(relPaths) == 0 {
		return
	}
	m := make(map[string]bool, len(relPaths))
	for _, p := range relPaths {
		if norm := normalizeRelSlash(p); norm != "" && norm != "." {
			m[norm] = true
		}
	}
	if len(m) > 0 {
		w.allowedWrite = m
	}
}

func (w *WorkspaceTools) checkWriteAllowed(relPath string) error {
	if len(w.allowedWrite) == 0 {
		return nil
	}
	norm := normalizeRelSlash(relPath)
	if w.allowedWrite[norm] {
		return nil
	}
	var allowed []string
	for k := range w.allowedWrite {
		allowed = append(allowed, k)
	}
	sort.Strings(allowed)
	return fmt.Errorf("parallel subagent file lock: %q is outside assigned target_files %v", norm, allowed)
}

// NewWorkspaceTools canonicalizes workDir and returns a contained tool executor.
func NewWorkspaceTools(workDir string, readOnly bool) (*WorkspaceTools, error) {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return nil, errors.New("workspace tools: work_dir is required")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("resolve work_dir %q: %w", trimmed, err)
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for work_dir %q: %w", trimmed, err)
	}
	fi, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("stat work_dir %q: %w", realRoot, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("work_dir %q is not a directory", realRoot)
	}
	return &WorkspaceTools{realRoot: realRoot, readOnly: readOnly}, nil
}

// ToolDefs returns canonicalized, lexicographically sorted OpenAI tool schemas
// for the built-in workspace primitives.
func (w *WorkspaceTools) ToolDefs() []providers.ToolDef {
	defs := []providers.ToolDef{
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "list_dir",
				Description: "List files and directories inside work_dir up to max_depth.",
				Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"max_depth":{"description":"Maximum directory depth (1-5, default 2)","type":"integer"},"path":{"description":"Relative directory path inside work_dir (default '.')","type":"string"}},"type":"object"}`),
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "read_file",
				Description: "Read UTF-8 text lines from a relative file path inside work_dir.",
				Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"end_line":{"description":"Optional 1-indexed inclusive end line","type":"integer"},"path":{"description":"Relative file path inside work_dir","type":"string"},"start_line":{"description":"Optional 1-indexed inclusive start line","type":"integer"}},"required":["path"],"type":"object"}`),
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "search_text",
				Description: "Search text files inside work_dir using a regular expression.",
				Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"max_matches":{"description":"Maximum matching lines to return (default 30)","type":"integer"},"pattern":{"description":"RE2 regular expression pattern","type":"string"},"subpath":{"description":"Optional relative subdirectory or file filter","type":"string"}},"required":["pattern"],"type":"object"}`),
			},
		},
	}
	if !w.readOnly {
		defs = append(defs,
			providers.ToolDef{
				Type: "function",
				Function: providers.ToolFunctionDef{
					Name:        "edit_file",
					Description: "Replace an exact unique text block inside an existing file in work_dir, or create a new file when old_text is empty (\"\"). You may emit multiple edit_file or write_file calls in a single turn for independent files, and you must create every file, role, or module referenced by your code before finishing.",
					Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"create_if_missing":{"description":"Optional boolean; missing files are created automatically whenever old_text is empty","type":"boolean"},"new_text":{"description":"Replacement text content (or full file content when creating a new file with old_text=\"\")","type":"string"},"old_text":{"description":"Exact existing text to replace (must appear exactly once; pass \"\" to create a new file)","type":"string"},"path":{"description":"Relative file path inside work_dir","type":"string"}},"required":["path","old_text","new_text"],"type":"object"}`),
				},
			},
			providers.ToolDef{
				Type: "function",
				Function: providers.ToolFunctionDef{
					Name:        "write_file",
					Description: "Create a new file (including parent directories) or overwrite a file inside work_dir with full UTF-8 content. You may emit multiple write_file calls in a single turn to scaffold several files in parallel.",
					Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"content":{"description":"Complete UTF-8 file content to write","type":"string"},"path":{"description":"Relative file path inside work_dir","type":"string"}},"required":["path","content"],"type":"object"}`),
				},
			},
		)
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Function.Name < defs[j].Function.Name })
	return defs
}

// HasTool reports whether name is one of the built-in workspace primitives.
func (w *WorkspaceTools) HasTool(name string) bool {
	switch name {
	case "read_file", "list_dir", "search_text":
		return true
	case "edit_file", "write_file":
		return !w.readOnly
	default:
		return false
	}
}

// DescribeCall formats a human-readable target path and operation summary for
// live `[turn N] <tool>: <detail>` terminal tracing.
func (w *WorkspaceTools) DescribeCall(name string, rawArgs string) string {
	resolveDisplay := func(rel string) string {
		trimmed := strings.TrimSpace(rel)
		if trimmed == "" || trimmed == "." {
			return w.realRoot
		}
		if filepath.IsAbs(trimmed) {
			return filepath.Clean(trimmed)
		}
		return filepath.Join(w.realRoot, filepath.FromSlash(trimmed))
	}

	switch name {
	case "write_file":
		var a struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		_ = json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a)
		lines := 0
		if a.Content != "" {
			lines = strings.Count(a.Content, "\n") + 1
		}
		return fmt.Sprintf("%s (%d lines, %d bytes)", resolveDisplay(a.Path), lines, len(a.Content))

	case "edit_file":
		var a struct {
			Path    string `json:"path"`
			OldText string `json:"old_text"`
			NewText string `json:"new_text"`
		}
		_ = json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a)
		p := resolveDisplay(a.Path)
		if a.OldText == "" {
			lines := 0
			if a.NewText != "" {
				lines = strings.Count(a.NewText, "\n") + 1
			}
			return fmt.Sprintf("%s (create, %d lines)", p, lines)
		}
		oldLines := strings.Count(a.OldText, "\n") + 1
		newLines := strings.Count(a.NewText, "\n") + 1
		return fmt.Sprintf("%s (+%d/-%d lines)", p, newLines, oldLines)

	case "read_file":
		var a struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		}
		_ = json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a)
		p := resolveDisplay(a.Path)
		if a.StartLine > 0 || a.EndLine > 0 {
			if a.EndLine > 0 {
				start := a.StartLine
				if start <= 0 {
					start = 1
				}
				return fmt.Sprintf("%s (lines %d-%d)", p, start, a.EndLine)
			}
			return fmt.Sprintf("%s (from line %d)", p, a.StartLine)
		}
		return p

	case "list_dir":
		var a struct {
			Path     string `json:"path"`
			MaxDepth int    `json:"max_depth"`
		}
		_ = json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a)
		p := resolveDisplay(a.Path)
		if a.MaxDepth > 0 {
			return fmt.Sprintf("%s (depth=%d)", p, a.MaxDepth)
		}
		return p

	case "search_text":
		var a struct {
			Pattern string `json:"pattern"`
			Subpath string `json:"subpath"`
		}
		_ = json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &a)
		return fmt.Sprintf("%q in %s", a.Pattern, resolveDisplay(a.Subpath))

	default:
		return ""
	}
}

// Call executes one built-in workspace primitive.
func (w *WorkspaceTools) Call(_ context.Context, name string, rawArgs string) (string, error) {
	switch name {
	case "read_file":
		return w.execReadFile(rawArgs)
	case "edit_file":
		if w.readOnly {
			return "", errors.New("edit_file is disabled in read-only mode")
		}
		return w.execEditFile(rawArgs)
	case "write_file":
		if w.readOnly {
			return "", errors.New("write_file is disabled in read-only mode")
		}
		return w.execWriteFile(rawArgs)
	case "list_dir":
		return w.execListDir(rawArgs)
	case "search_text":
		return w.execSearchText(rawArgs)
	default:
		return "", fmt.Errorf("unknown workspace tool %q", name)
	}
}

func (w *WorkspaceTools) execReadFile(rawArgs string) (string, error) {
	var args struct {
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &args); err != nil {
		return "", fmt.Errorf("decode read_file args: %w", err)
	}
	if pruner.IsSensitiveCredentialPath(args.Path) {
		w.sensitiveReadsBlocked.Add(1)
		return fmt.Sprintf("[REDACTED_CREDENTIAL_FILE: direct read of %q is blocked by secret-protection policy]", filepath.Base(args.Path)), nil
	}
	if _, err := w.validateRelativeLexical(args.Path); err != nil {
		return "", err
	}
	var data []byte
	if ch, staged := w.shadow.LookupChange(args.Path); staged {
		if ch.Deleted {
			return "", fmt.Errorf("open %q: %w", args.Path, os.ErrNotExist)
		}
		if isBinarySample(ch.Proposed) {
			return "", fmt.Errorf("file %q appears to be binary", args.Path)
		}
		data = ch.Proposed
	} else {
		target, err := w.resolveExistingPath(args.Path, false)
		if err != nil {
			if strings.HasSuffix(err.Error(), "is a directory, expected file") || (w.shadow != nil && w.shadow.HasVirtualDir(args.Path)) {
				if listing, lErr := w.execListDir(fmt.Sprintf(`{"path":%q,"max_depth":2}`, args.Path)); lErr == nil {
					return fmt.Sprintf("[note: %q is a directory (use list_dir for directories)]\n%s", args.Path, listing), nil
				}
			}
			return "", err
		}
		f, err := os.OpenFile(target, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) {
				return "", fmt.Errorf("%w: symlink race detected on %q", ErrPathEscape, args.Path)
			}
			return "", fmt.Errorf("open %q: %w", args.Path, err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", fmt.Errorf("stat %q: %w", args.Path, err)
		}
		if fi.Size() > 4*maxEditFileBytes {
			return "", fmt.Errorf("file %q (%d bytes) exceeds %d byte read safety cap", args.Path, fi.Size(), 4*maxEditFileBytes)
		}
		data, err = io.ReadAll(io.LimitReader(f, 4*maxEditFileBytes+1))
		if err != nil {
			return "", fmt.Errorf("read %q: %w", args.Path, err)
		}
		if len(data) > 4*maxEditFileBytes {
			return "", fmt.Errorf("file %q exceeds %d byte read safety cap", args.Path, 4*maxEditFileBytes)
		}
		if isBinarySample(data) {
			return "", fmt.Errorf("file %q appears to be binary", args.Path)
		}
	}

	lines := strings.Split(string(data), "\n")
	start := args.StartLine
	if start <= 1 {
		start = 1
	}
	end := args.EndLine
	if end <= 0 || end > len(lines) {
		end = len(lines)
	}
	if start > len(lines) {
		return fmt.Sprintf("(file %s has %d lines; start_line=%d out of range)", args.Path, len(lines), start), nil
	}
	if end < start {
		return "", fmt.Errorf("end_line (%d) < start_line (%d)", end, start)
	}

	var out strings.Builder
	for lineNo := start; lineNo <= end; lineNo++ {
		lineText := fmt.Sprintf("%4d | %s\n", lineNo, lines[lineNo-1])
		if out.Len()+len(lineText) > maxReadFileBytes {
			fmt.Fprintf(&out, "... (truncated at %d bytes; narrow start_line/end_line)\n", maxReadFileBytes)
			break
		}
		out.WriteString(lineText)
	}
	cleanOut, nRed := pruner.SanitizeContextText(out.String())
	if nRed > 0 {
		w.patternsScrubbed.Add(int32(nRed))
	}
	return cleanOut, nil
}

type flexBool bool

func (fb *flexBool) UnmarshalJSON(data []byte) error {
	s := strings.ToLower(strings.TrimSpace(strings.Trim(string(data), `"'`)))
	switch s {
	case "true", "1", "yes":
		*fb = true
	case "false", "0", "no", "null", "":
		*fb = false
	default:
		return fmt.Errorf("invalid boolean value %s", string(data))
	}
	return nil
}

func (w *WorkspaceTools) execEditFile(rawArgs string) (string, error) {
	var args struct {
		Path            string   `json:"path"`
		OldText         string   `json:"old_text"`
		NewText         string   `json:"new_text"`
		CreateIfMissing flexBool `json:"create_if_missing"`
		CompactedBytes  int      `json:"_compacted_bytes_on_disk"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &args); err != nil {
		return "", fmt.Errorf("decode edit_file args: %w", err)
	}
	if args.CompactedBytes > 0 {
		return "", errors.New("_compacted_bytes_on_disk is an internal history summary field; pass real old_text and new_text strings to edit_file")
	}
	if len(args.NewText) > maxEditFileBytes {
		return "", fmt.Errorf("new_text exceeds %d byte safety limit", maxEditFileBytes)
	}
	if isCompactionPlaceholder(args.OldText) || isCompactionPlaceholder(args.NewText) {
		return "", errors.New("old_text/new_text cannot be a \"[compacted ...]\" history placeholder; read_file first and provide real file text")
	}

	target, exists, err := w.resolveWritablePath(args.Path)
	if err != nil {
		return "", err
	}
	if err := w.checkWriteAllowed(args.Path); err != nil {
		return "", err
	}

	var raw []byte
	hasStaged := false
	deletedInShadow := false
	var stagedPerm os.FileMode
	if ch, staged := w.shadow.LookupChange(args.Path); staged {
		if ch.Deleted {
			deletedInShadow = true
		} else {
			raw = ch.Proposed
			hasStaged = true
			stagedPerm = ch.Perm
		}
	}

	if (!exists && !hasStaged) || deletedInShadow {
		if args.OldText != "" {
			return "", fmt.Errorf("file %q does not exist (pass old_text=\"\" or use write_file to create a new file)", args.Path)
		}
		return w.writeContainedNewOrFullFile(target, args.Path, args.NewText, exists)
	}

	if !hasStaged {
		raw, err = os.ReadFile(target)
		if err != nil {
			return "", fmt.Errorf("read %q: %w", args.Path, err)
		}
	}
	if len(raw) > maxEditFileBytes {
		return "", fmt.Errorf("file %q exceeds %d byte edit limit", args.Path, maxEditFileBytes)
	}
	current := string(raw)

	if args.OldText == "" {
		return "", fmt.Errorf("file %q already exists; non-empty old_text is required for replacement", args.Path)
	}
	oldMatch := args.OldText
	newReplacement := args.NewText
	count := strings.Count(current, oldMatch)
	if count == 0 && strings.Contains(oldMatch, "~/") {
		if homeDir, hErr := os.UserHomeDir(); hErr == nil && strings.TrimSpace(homeDir) != "" {
			homePrefix := strings.TrimRight(homeDir, "/\\") + "/"
			expandedOld := strings.ReplaceAll(oldMatch, "~/", homePrefix)
			if expCount := strings.Count(current, expandedOld); expCount > 0 {
				oldMatch = expandedOld
				count = expCount
				newReplacement = strings.ReplaceAll(newReplacement, "~/", homePrefix)
			}
		}
	}
	if count == 0 {
		return "", fmt.Errorf("old_text not found in %q (read_file first to match exact whitespace)", args.Path)
	}
	if count > 1 {
		return "", fmt.Errorf("old_text matched %d locations in %q; include surrounding lines to make it unique", count, args.Path)
	}

	updated := strings.Replace(current, oldMatch, newReplacement, 1)
	mode := stagedPerm
	if exists {
		if fi, err := os.Stat(target); err == nil {
			mode = fi.Mode().Perm()
		}
	}
	if mode == 0 {
		mode = 0o644
	}
	outBytes := maybeFormatGoSource(target, []byte(updated))
	if w.shadow != nil {
		var diskOrig []byte
		if exists {
			diskOrig, _ = os.ReadFile(target)
		}
		w.shadow.Stage(args.Path, diskOrig, exists, outBytes, mode)
		return fmt.Sprintf("[shadow staged] updated %s (%d -> %d bytes)", args.Path, len(raw), len(outBytes)), nil
	}
	realParent, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil || (realParent != w.realRoot && !isContained(w.realRoot, realParent)) {
		return "", fmt.Errorf("%w: parent of %q escapes work_dir", ErrPathEscape, args.Path)
	}
	safeTarget := filepath.Join(realParent, filepath.Base(target))
	if err := writeFileNoFollow(safeTarget, outBytes, mode); err != nil {
		return "", fmt.Errorf("write %q: %w", args.Path, err)
	}
	return fmt.Sprintf("updated %s (%d -> %d bytes)", args.Path, len(raw), len(outBytes)), nil
}

func (w *WorkspaceTools) execWriteFile(rawArgs string) (string, error) {
	var args struct {
		Path           string `json:"path"`
		Content        string `json:"content"`
		CompactedBytes int    `json:"_compacted_bytes_on_disk"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &args); err != nil {
		return "", fmt.Errorf("decode write_file args: %w", err)
	}
	if args.CompactedBytes > 0 {
		return "", errors.New("_compacted_bytes_on_disk is an internal history summary field; pass the full real file text in \"content\"")
	}
	if len(args.Content) > maxEditFileBytes {
		return "", fmt.Errorf("content exceeds %d byte safety limit", maxEditFileBytes)
	}
	if isCompactionPlaceholder(args.Content) {
		return "", errors.New("content cannot be a \"[compacted ...]\" history placeholder; provide the full real file content")
	}
	target, exists, err := w.resolveWritablePath(args.Path)
	if err != nil {
		return "", err
	}
	if err := w.checkWriteAllowed(args.Path); err != nil {
		return "", err
	}
	return w.writeContainedNewOrFullFile(target, args.Path, args.Content, exists)
}

// WriteContainedBytes writes arbitrary text or binary bytes (such as rendered
// .svg / .png diagrams or generated images) safely inside WorkDir with full
// symlink containment, AllowedWriteFiles checks, and ShadowOverlay staging.
func (w *WorkspaceTools) WriteContainedBytes(relPath string, data []byte) (string, error) {
	return w.WriteContainedBytesWithPerm(relPath, data, 0)
}

// WriteContainedBytesWithPerm behaves like WriteContainedBytes while preserving
// an explicit file permission mode (e.g. executable 0755 scripts) when perm != 0.
func (w *WorkspaceTools) WriteContainedBytesWithPerm(relPath string, data []byte, perm os.FileMode) (string, error) {
	if w.readOnly {
		return "", errors.New("workspace writes are disabled in read-only mode")
	}
	if len(data) > 32*maxEditFileBytes {
		return "", fmt.Errorf("payload exceeds %d byte safety limit", 32*maxEditFileBytes)
	}
	target, existed, err := w.resolveWritablePath(relPath)
	if err != nil {
		return "", err
	}
	if err := w.checkWriteAllowed(relPath); err != nil {
		return "", err
	}
	return w.commitContainedBytes(target, relPath, maybeFormatGoSource(target, data), existed, perm)
}

// DeleteContainedFile removes a regular file inside WorkDir (or stages its
// deletion in ShadowOverlay when active) while enforcing symlink containment.
func (w *WorkspaceTools) DeleteContainedFile(relPath string) (string, error) {
	if w.readOnly {
		return "", errors.New("workspace deletes are disabled in read-only mode")
	}
	target, exists, err := resolveCheckpointPathNoSymlink(w, relPath)
	if err != nil {
		return "", err
	}
	if err := w.checkWriteAllowed(relPath); err != nil {
		return "", err
	}
	if w.shadow != nil {
		prev, staged := w.shadow.LookupChange(relPath)
		if staged && prev.Deleted {
			return "", fmt.Errorf("delete %q: %w", relPath, os.ErrNotExist)
		}
		if !exists && !staged {
			return "", fmt.Errorf("delete %q: %w", relPath, os.ErrNotExist)
		}
		var diskOrig []byte
		perm := os.FileMode(0o644)
		if exists {
			if fi, sErr := os.Lstat(target); sErr == nil {
				perm = fi.Mode().Perm()
			}
			diskOrig, _ = os.ReadFile(target)
		} else if staged && prev.Perm != 0 {
			perm = prev.Perm
		}
		w.shadow.StageDelete(relPath, diskOrig, perm)
		return fmt.Sprintf("[shadow staged] deleted %s", relPath), nil
	}
	if !exists {
		return "", fmt.Errorf("delete %q: %w", relPath, os.ErrNotExist)
	}
	if err := os.Remove(target); err != nil {
		return "", fmt.Errorf("delete %q: %w", relPath, err)
	}
	return fmt.Sprintf("deleted %s", relPath), nil
}

func (w *WorkspaceTools) removeContainedFileOnDisk(relPath string) error {
	target, exists, err := resolveCheckpointPathNoSymlink(w, relPath)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %q: %w", relPath, err)
	}
	return nil
}

func (w *WorkspaceTools) writeContainedNewOrFullFile(target, relPath, content string, existed bool) (string, error) {
	return w.commitContainedBytes(target, relPath, maybeFormatGoSource(target, []byte(content)), existed, 0)
}

func (w *WorkspaceTools) commitContainedBytes(target, relPath string, outBytes []byte, existed bool, requestedPerm os.FileMode) (string, error) {
	mode := requestedPerm
	var diskOrig []byte
	if existed {
		if fi, err := os.Stat(target); err == nil && mode == 0 {
			mode = fi.Mode().Perm()
		}
		if w.shadow != nil {
			diskOrig, _ = os.ReadFile(target)
		}
	}
	if mode == 0 {
		mode = 0o644
	}
	if w.shadow != nil {
		w.shadow.Stage(relPath, diskOrig, existed, outBytes, mode)
		if existed {
			return fmt.Sprintf("[shadow staged] wrote %s (%d bytes)", relPath, len(outBytes)), nil
		}
		return fmt.Sprintf("[shadow staged] created %s (%d bytes)", relPath, len(outBytes)), nil
	}
	parentDir := filepath.Dir(target)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir parent for %q: %w", relPath, err)
	}
	realParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil || (realParent != w.realRoot && !isContained(w.realRoot, realParent)) {
		return "", fmt.Errorf("%w: parent of %q escapes work_dir", ErrPathEscape, relPath)
	}
	safeTarget := filepath.Join(realParent, filepath.Base(target))
	if err := writeFileNoFollow(safeTarget, outBytes, mode); err != nil {
		return "", fmt.Errorf("write %q: %w", relPath, err)
	}
	if existed {
		return fmt.Sprintf("wrote %s (%d bytes)", relPath, len(outBytes)), nil
	}
	return fmt.Sprintf("created %s (%d bytes)", relPath, len(outBytes)), nil
}

// maybeFormatGoSource runs stdlib go/format.Source on syntactically valid .go
// files (just like editor format-on-save) so JSON-escaped space-vs-tab drift in
// model tool calls never triggers spurious gofmt failures.
func maybeFormatGoSource(targetPath string, src []byte) []byte {
	low := strings.ToLower(targetPath)
	if strings.HasSuffix(low, ".go") {
		formatted, err := format.Source(src)
		if err != nil {
			return src
		}
		return formatted
	}
	if strings.HasSuffix(low, ".jsonnet") || strings.HasSuffix(low, ".libsonnet") {
		return maybeFormatJsonnetSource(src)
	}
	if strings.HasSuffix(low, ".tf") || strings.HasSuffix(low, ".tfvars") {
		return maybeFormatHCLSource(src)
	}
	return src
}

func maybeFormatHCLSource(src []byte) []byte {
	if len(src) == 0 || len(src) > maxEditFileBytes {
		return src
	}
	tofuBin, err := exec.LookPath("tofu")
	if err != nil || tofuBin == "" {
		if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
			for _, cand := range []string{
				filepath.Join(home, ".local", "share", "mise", "shims", "tofu"),
				filepath.Join(home, ".local", "bin", "tofu"),
			} {
				if fi, sErr := os.Stat(cand); sErr == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
					tofuBin = cand
					break
				}
			}
		}
	}
	if tofuBin == "" {
		return src
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tofuBin, "fmt", "-")
	cmd.Stdin = bytes.NewReader(src)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return src
	}
	return out
}

func maybeFormatJsonnetSource(src []byte) []byte {
	if len(src) == 0 || len(src) > maxEditFileBytes {
		return src
	}
	tkBin, err := exec.LookPath("tk")
	useTK := err == nil && tkBin != ""
	if !useTK {
		if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
			cand := filepath.Join(home, ".local", "bin", "tk")
			if fi, sErr := os.Stat(cand); sErr == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
				tkBin = cand
				useTK = true
			}
		}
	}
	jfmtBin := ""
	if !useTK {
		if p, lErr := exec.LookPath("jsonnetfmt"); lErr == nil && p != "" {
			jfmtBin = p
		} else {
			return src
		}
	}

	tmp, err := os.CreateTemp("", "galt-jfmt-*.jsonnet")
	if err != nil {
		return src
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(src); err != nil {
		_ = tmp.Close()
		return src
	}
	if err := tmp.Close(); err != nil {
		return src
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if useTK {
		// Note: `tk fmt --stdout` prepends a `// <filename>` banner; format tmpName
		// in-place instead and read back the pure canonical Jsonnet bytes.
		cmd := exec.CommandContext(ctx, tkBin, "fmt", "--log-level=disabled", tmpName)
		if err := cmd.Run(); err != nil {
			return src
		}
		out, err := os.ReadFile(tmpName)
		if err != nil || len(out) == 0 {
			return src
		}
		return out
	}
	cmd := exec.CommandContext(ctx, jfmtBin, tmpName)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return src
	}
	return out
}

// writeFileNoFollow opens path with O_NOFOLLOW so a TOCTOU final-component
// symlink replacement between EvalSymlinks and write fails at the kernel level,
// and explicitly fchmods perm so executable bits survive umask and overwrites.
func writeFileNoFollow(path string, data []byte, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o644
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: symlink race detected on %q", ErrPathEscape, filepath.Base(path))
		}
		return err
	}
	_, writeErr := f.Write(data)
	chmodErr := f.Chmod(perm)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if chmodErr != nil {
		return chmodErr
	}
	return closeErr
}

func (w *WorkspaceTools) execListDir(rawArgs string) (string, error) {
	var args struct {
		Path     string `json:"path"`
		MaxDepth int    `json:"max_depth"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &args); err != nil {
		return "", fmt.Errorf("decode list_dir args: %w", err)
	}
	relStart := strings.TrimSpace(args.Path)
	if relStart == "" {
		relStart = "."
	}
	maxDepth := args.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 2
	}
	if maxDepth > 5 {
		maxDepth = 5
	}

	startDir := w.realRoot
	relStartSlash := ""
	diskDirExists := true
	if relStart != "." {
		if _, err := w.validateRelativeLexical(relStart); err != nil {
			return "", err
		}
		normStart := normalizeRelSlash(relStart)
		var err error
		startDir, err = w.resolveExistingPath(relStart, true)
		if err != nil {
			if w.shadow != nil && w.shadow.HasVirtualDir(normStart) {
				// Verify no escaping ancestor symlink and that relStart is not an active staged file.
				if ch, staged := w.shadow.LookupChange(normStart); staged && !ch.Deleted {
					return "", fmt.Errorf("%q is not a directory", relStart)
				}
				if _, _, wErr := w.resolveWritablePath(normStart); wErr != nil {
					return "", err
				}
				relStartSlash = normStart
				diskDirExists = false
			} else {
				return "", err
			}
		} else {
			relToRoot, rErr := filepath.Rel(w.realRoot, startDir)
			if rErr == nil && relToRoot != "." {
				relStartSlash = filepath.ToSlash(relToRoot)
			}
		}
	}

	entryDepth := make(map[string]int)
	truncated := false
	if diskDirExists {
		_ = filepath.WalkDir(startDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || p == startDir {
				return nil
			}
			if d.IsDir() && isIgnoredWalkDir(d.Name()) {
				return filepath.SkipDir
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			relToStart, err := filepath.Rel(startDir, p)
			if err != nil {
				return nil
			}
			depth := strings.Count(filepath.ToSlash(relToStart), "/") + 1
			if depth > maxDepth {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			relToRoot, err := filepath.Rel(w.realRoot, p)
			if err != nil {
				return nil
			}
			relSlash := filepath.ToSlash(relToRoot)
			if !d.IsDir() && w.shadow != nil && w.shadow.IsDeleted(relSlash) {
				return nil
			}
			label := relSlash
			if d.IsDir() {
				label += "/"
			}
			entryDepth[label] = depth
			if len(entryDepth) >= maxWalkScanCap {
				truncated = true
				return fs.SkipAll
			}
			return nil
		})
	}

	if w.shadow != nil {
		for _, ch := range w.shadow.Changes() {
			if ch.Deleted {
				delete(entryDepth, ch.RelPath)
				continue
			}
			if hasIgnoredWalkSegment(ch.RelPath) {
				continue
			}
			relToStart := ch.RelPath
			if relStartSlash != "" {
				if !strings.HasPrefix(ch.RelPath, relStartSlash+"/") {
					continue
				}
				relToStart = strings.TrimPrefix(ch.RelPath, relStartSlash+"/")
			}
			parts := strings.Split(relToStart, "/")
			for idx := range parts {
				d := idx + 1
				if d > maxDepth {
					break
				}
				isDir := idx < len(parts)-1
				subRel := strings.Join(parts[:idx+1], "/")
				fullRel := subRel
				if relStartSlash != "" {
					fullRel = relStartSlash + "/" + subRel
				}
				label := fullRel
				if isDir {
					label += "/"
				}
				if prev, ok := entryDepth[label]; !ok || d < prev {
					entryDepth[label] = d
				}
			}
		}
	}

	type depthEntry struct {
		depth int
		label string
	}
	scanned := make([]depthEntry, 0, len(entryDepth))
	for lbl, d := range entryDepth {
		scanned = append(scanned, depthEntry{depth: d, label: lbl})
	}
	// Breadth-first prioritization: retain all shallow directories/files (depth 1, 2, ...)
	// before deeper leaf files can consume the entry cap, preventing DFS truncation
	// from hiding later sibling directories (e.g. `roles/haproxy`..`roles/worker`).
	sort.Slice(scanned, func(i, j int) bool {
		if scanned[i].depth != scanned[j].depth {
			return scanned[i].depth < scanned[j].depth
		}
		return scanned[i].label < scanned[j].label
	})
	totalFound := len(scanned)
	if len(scanned) > maxListEntries {
		scanned = scanned[:maxListEntries]
		truncated = true
	}
	entries := make([]string, len(scanned))
	for i, e := range scanned {
		entries[i] = e.label
	}
	sort.Strings(entries)
	out := strings.Join(entries, "\n")
	if truncated {
		out += fmt.Sprintf("\n... (truncated to shallowest %d of %d entries; pass a narrower subpath to inspect deeper leaves)", maxListEntries, totalFound)
	}
	if out == "" {
		return "(empty directory)", nil
	}
	return out, nil
}

func (w *WorkspaceTools) execSearchText(rawArgs string) (string, error) {
	var args struct {
		Pattern    string `json:"pattern"`
		Subpath    string `json:"subpath"`
		MaxMatches int    `json:"max_matches"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgs)), &args); err != nil {
		return "", fmt.Errorf("decode search_text args: %w", err)
	}
	if strings.TrimSpace(args.Pattern) == "" {
		return "", errors.New("search_text: pattern is required")
	}
	re, err := regexp.Compile(args.Pattern)
	if err != nil {
		return "", fmt.Errorf("compile regex %q: %w", args.Pattern, err)
	}
	limit := args.MaxMatches
	if limit <= 0 || limit > maxSearchMatches {
		limit = 30
	}

	searchRoot := w.realRoot
	relSubpathSlash := ""
	singleFileOnly := false
	walkDisk := true
	if sp := strings.TrimSpace(args.Subpath); sp != "" && sp != "." {
		if pruner.IsSensitiveCredentialPath(sp) {
			w.sensitiveReadsBlocked.Add(1)
			return fmt.Sprintf("[REDACTED_CREDENTIAL_FILE: direct search of %q is blocked by secret-protection policy]", filepath.Base(sp)), nil
		}
		if _, lexErr := w.validateRelativeLexical(sp); lexErr != nil {
			return "", lexErr
		}
		normSP := normalizeRelSlash(sp)
		if w.shadow != nil && w.shadow.IsDeleted(normSP) {
			return "", fmt.Errorf("stat %q: %w", sp, os.ErrNotExist)
		}
		resolved, err := w.resolveExistingPath(sp, true)
		if err != nil {
			// Also allow subpath to point to a single existing file (or staged shadow file/dir).
			fileTarget, fileErr := w.resolveExistingPath(sp, false)
			if fileErr == nil {
				searchRoot = fileTarget
				singleFileOnly = true
				if rel, rErr := filepath.Rel(w.realRoot, fileTarget); rErr == nil {
					relSubpathSlash = filepath.ToSlash(rel)
				}
			} else if w.shadow != nil {
				if ch, staged := w.shadow.LookupChange(normSP); staged && !ch.Deleted {
					if _, _, wErr := w.resolveWritablePath(sp); wErr != nil {
						return "", err
					}
					relSubpathSlash = normSP
					singleFileOnly = true
					walkDisk = false
				} else if w.shadow.HasVirtualDir(normSP) {
					if _, _, wErr := w.resolveWritablePath(sp); wErr != nil {
						return "", err
					}
					relSubpathSlash = normSP
					walkDisk = false
				} else {
					return "", err
				}
			} else {
				return "", err
			}
		} else {
			searchRoot = resolved
			if rel, rErr := filepath.Rel(w.realRoot, resolved); rErr == nil && rel != "." {
				relSubpathSlash = filepath.ToSlash(rel)
			}
		}
	}

	var matches []string
	scanReader := func(relSlash string, r io.Reader) bool {
		if pruner.IsSensitiveCredentialPath(relSlash) {
			return false
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), maxEditFileBytes+1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			txt := sc.Text()
			if re.MatchString(txt) {
				matches = append(matches, fmt.Sprintf("%s:%d: %s", relSlash, lineNo, truncateUTF8(strings.TrimSpace(txt), 200)))
				if len(matches) >= limit {
					return true
				}
			}
		}
		return false
	}

	if walkDisk {
		_ = filepath.WalkDir(searchRoot, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if isIgnoredWalkDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(w.realRoot, p)
			if err != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			if w.shadow != nil {
				if _, staged := w.shadow.LookupChange(relSlash); staged {
					// Replaced or deleted in shadow overlay; scanned from memory below if not deleted.
					return nil
				}
			}
			if pruner.IsSensitiveCredentialPath(relSlash) {
				return nil
			}
			info, err := d.Info()
			if err != nil || info.Size() > maxEditFileBytes {
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return nil
			}
			defer f.Close()

			var sample [512]byte
			n, _ := f.Read(sample[:])
			if isBinarySample(sample[:n]) {
				return nil
			}
			if _, err := f.Seek(0, 0); err != nil {
				return nil
			}
			if scanReader(relSlash, f) {
				return fs.SkipAll
			}
			return nil
		})
	}

	if w.shadow != nil && len(matches) < limit {
		for _, ch := range w.shadow.Changes() {
			if ch.Deleted || len(ch.Proposed) > maxEditFileBytes || isBinarySample(ch.Proposed) {
				continue
			}
			if hasIgnoredWalkSegment(ch.RelPath) || pruner.IsSensitiveCredentialPath(ch.RelPath) {
				continue
			}
			if singleFileOnly {
				if ch.RelPath != relSubpathSlash {
					continue
				}
			} else if relSubpathSlash != "" {
				if ch.RelPath != relSubpathSlash && !strings.HasPrefix(ch.RelPath, relSubpathSlash+"/") {
					continue
				}
			}
			if scanReader(ch.RelPath, bytes.NewReader(ch.Proposed)) {
				break
			}
		}
	}

	if len(matches) == 0 {
		return "(no matches)", nil
	}
	cleanMatches, nRed := pruner.SanitizeContextText(strings.Join(matches, "\n"))
	if nRed > 0 {
		w.patternsScrubbed.Add(int32(nRed))
	}
	return cleanMatches, nil
}

func (w *WorkspaceTools) resolveExistingPath(relPath string, wantDir bool) (string, error) {
	cleaned, err := w.validateRelativeLexical(relPath)
	if err != nil {
		return "", err
	}
	realTarget, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", relPath, err)
	}
	if realTarget != w.realRoot && !isContained(w.realRoot, realTarget) {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}
	fi, err := os.Stat(realTarget)
	if err != nil {
		return "", fmt.Errorf("stat %q: %w", relPath, err)
	}
	if wantDir && !fi.IsDir() {
		return "", fmt.Errorf("%q is not a directory", relPath)
	}
	if !wantDir && fi.IsDir() {
		return "", fmt.Errorf("%q is a directory, expected file", relPath)
	}
	return realTarget, nil
}

func (w *WorkspaceTools) resolveWritablePath(relPath string) (target string, exists bool, err error) {
	cleaned, err := w.validateRelativeLexical(relPath)
	if err != nil {
		return "", false, err
	}
	if cleaned == w.realRoot {
		return "", false, fmt.Errorf("%w: cannot overwrite work_dir root", ErrPathEscape)
	}

	lfi, lstatErr := os.Lstat(cleaned)
	if lstatErr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			realTarget, err := filepath.EvalSymlinks(cleaned)
			if err != nil || !isContained(w.realRoot, realTarget) {
				return "", false, fmt.Errorf("%w: symlink %q escapes work_dir", ErrPathEscape, relPath)
			}
			return realTarget, true, nil
		}
		if lfi.IsDir() {
			return "", false, fmt.Errorf("%q is a directory, expected file", relPath)
		}
		return cleaned, true, nil
	}
	if !errors.Is(lstatErr, os.ErrNotExist) {
		return "", false, fmt.Errorf("lstat %q: %w", relPath, lstatErr)
	}

	// Verify deepest existing ancestor directory does not escape via symlink.
	cur := filepath.Dir(cleaned)
	for {
		if _, err := os.Lstat(cur); err == nil {
			realAnc, err := filepath.EvalSymlinks(cur)
			if err != nil || (realAnc != w.realRoot && !isContained(w.realRoot, realAnc)) {
				return "", false, fmt.Errorf("%w: parent of %q escapes work_dir", ErrPathEscape, relPath)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return cleaned, false, nil
}

func (w *WorkspaceTools) validateRelativeLexical(relPath string) (string, error) {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		return "", errors.New("path is required")
	}
	if strings.ContainsRune(trimmed, '\x00') || filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}
	joined := filepath.Join(w.realRoot, trimmed)
	if joined != w.realRoot && !isContained(w.realRoot, joined) {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}
	return joined, nil
}

func isContained(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func isIgnoredWalkDir(name string) bool {
	if name == "."+brand.AppName {
		return true
	}
	switch name {
	case ".git", ".claude", ".codex", ".cursor", ".gemini", ".vagrant", "node_modules", ".venv", "venv", "__pycache__", "vendor", "target", "bin", ".terraform", ".terragrunt-cache":
		return true
	default:
		return false
	}
}

func hasIgnoredWalkSegment(relSlash string) bool {
	parts := strings.Split(filepath.ToSlash(relSlash), "/")
	for i := 0; i < len(parts)-1; i++ {
		if isIgnoredWalkDir(parts[i]) {
			return true
		}
	}
	return false
}

func isBinarySample(b []byte) bool {
	check := b
	if len(check) > 512 {
		check = check[:512]
	}
	return bytes.IndexByte(check, 0) >= 0
}

var compactionStubRegex = regexp.MustCompile(`^\[compacted \d+ bytes`)

func isCompactionPlaceholder(s string) bool {
	trimmed := strings.TrimSpace(s)
	return compactionStubRegex.MatchString(trimmed)
}

func defaultJSONObject(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}"
	}
	return trimmed
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
