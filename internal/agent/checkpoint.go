package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/pruner"
)

// ErrCheckpointDrift is returned when a file modified by an approved Shadow Mode
// run was subsequently edited manually on disk and `--force` was not supplied.
var ErrCheckpointDrift = errors.New("checkpoint undo: workspace file changed since approval (pass --force to overwrite)")

// CheckpointFileEntry stores the exact pre-approval file state and post-approval
// SHA-256 digest for one workspace path touched during Shadow Mode APPROVE.
type CheckpointFileEntry struct {
	RelPath       string      `json:"rel_path"`
	ExistedPrior  bool        `json:"existed_prior"`
	Deleted       bool        `json:"deleted,omitempty"`
	OriginalBytes []byte      `json:"original_bytes,omitempty"`
	Perm          os.FileMode `json:"perm"`
	AppliedSHA256 string      `json:"applied_sha256"`
}

// RollbackCheckpoint persists an atomic pre-image snapshot before Shadow Mode
// flushes approved changes to disk, enabling one-command `galt undo` recovery
// even in unversioned non-git ops directories.
type RollbackCheckpoint struct {
	ID            string                `json:"id"`
	CreatedAt     time.Time             `json:"created_at"`
	RevertedAt    *time.Time            `json:"reverted_at,omitempty"`
	WorkDir       string                `json:"work_dir"`
	CapabilityTag string                `json:"capability_tag,omitempty"`
	PromptSummary string                `json:"prompt_summary,omitempty"`
	Files         []CheckpointFileEntry `json:"files"`
}

// ApplyWithCheckpoint snapshots all pre-approval file bytes into checkpointDir
// (`0600`) BEFORE writing any proposed change to workDir, then commits the
// ShadowOverlay atomically. If the overlay has zero changes, no checkpoint is created.
func (s *ShadowOverlay) ApplyWithCheckpoint(
	checkpointDir string,
	workDir string,
	capabilityTag string,
	promptText string,
	now time.Time,
) (applied []string, checkpoint RollbackCheckpoint, err error) {
	changes := s.Changes()
	if len(changes) == 0 {
		return nil, RollbackCheckpoint{}, nil
	}
	realWorkDir, err := pruner.CanonicalizeWorkDir(workDir)
	if err != nil {
		return nil, RollbackCheckpoint{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	cpID := newCheckpointID(now)
	summary := strings.TrimSpace(promptText)
	if nl := strings.IndexByte(summary, '\n'); nl >= 0 {
		summary = strings.TrimSpace(summary[:nl])
	}
	if len(summary) > 120 {
		summary = truncateUTF8(summary, 120)
	}

	entries := make([]CheckpointFileEntry, 0, len(changes))
	for _, ch := range changes {
		perm := ch.Perm
		if perm == 0 {
			perm = 0o644
		}
		appliedSHA := ""
		if !ch.Deleted {
			appliedSHA = sha256Hex(ch.Proposed)
		}
		entries = append(entries, CheckpointFileEntry{
			RelPath:       ch.RelPath,
			ExistedPrior:  ch.ExistedPrior,
			Deleted:       ch.Deleted,
			OriginalBytes: append([]byte(nil), ch.Original...),
			Perm:          perm,
			AppliedSHA256: appliedSHA,
		})
	}

	cp := RollbackCheckpoint{
		ID:            cpID,
		CreatedAt:     now,
		WorkDir:       realWorkDir,
		CapabilityTag: strings.TrimSpace(capabilityTag),
		PromptSummary: summary,
		Files:         entries,
	}

	if strings.TrimSpace(checkpointDir) != "" {
		if err := os.MkdirAll(checkpointDir, 0o700); err != nil {
			return nil, RollbackCheckpoint{}, fmt.Errorf("create checkpoints dir: %w", err)
		}
		rawCP, mErr := json.MarshalIndent(cp, "", "  ")
		if mErr != nil {
			return nil, RollbackCheckpoint{}, mErr
		}
		cpPath := filepath.Join(checkpointDir, cp.ID+".json")
		if err := os.WriteFile(cpPath, rawCP, 0o600); err != nil {
			return nil, RollbackCheckpoint{}, fmt.Errorf("persist pre-apply rollback checkpoint: %w", err)
		}
	}

	applied, err = s.ApplyToWorkDir(realWorkDir)
	if err != nil {
		return applied, cp, err
	}
	return applied, cp, nil
}

// ListCheckpoints returns all saved RollbackCheckpoints in checkpointDir ordered
// newest-first. Missing checkpointDir returns (nil, nil).
func ListCheckpoints(checkpointDir string) ([]RollbackCheckpoint, error) {
	if strings.TrimSpace(checkpointDir) == "" {
		return nil, nil
	}
	dirEntries, err := os.ReadDir(checkpointDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []RollbackCheckpoint
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(checkpointDir, de.Name()))
		if rErr != nil {
			continue
		}
		var cp RollbackCheckpoint
		if json.Unmarshal(raw, &cp) == nil && cp.ID != "" {
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

// UndoCheckpoint reverts a previously approved Shadow Mode checkpoint (either by
// explicit targetID or the most recent un-reverted checkpoint for workDirFilter).
// Unless force is true, UndoCheckpoint verifies every affected file's current
// SHA-256 matches AppliedSHA256 before modifying disk so post-approval manual
// edits are never silently overwritten.
func UndoCheckpoint(
	checkpointDir string,
	workDirFilter string,
	targetID string,
	force bool,
	now time.Time,
) (RollbackCheckpoint, []string, error) {
	all, err := ListCheckpoints(checkpointDir)
	if err != nil {
		return RollbackCheckpoint{}, nil, err
	}
	if len(all) == 0 {
		return RollbackCheckpoint{}, nil, errors.New("no saved rollback checkpoints found")
	}

	var canonFilter string
	if strings.TrimSpace(workDirFilter) != "" {
		resolved, cErr := pruner.CanonicalizeWorkDir(workDirFilter)
		if cErr != nil {
			return RollbackCheckpoint{}, nil, fmt.Errorf("canonicalize work_dir %q: %w", workDirFilter, cErr)
		}
		canonFilter = resolved
	}

	var selected *RollbackCheckpoint
	trimmedID := strings.TrimSpace(targetID)
	for i := range all {
		cp := &all[i]
		if canonFilter != "" && cp.WorkDir != canonFilter {
			continue
		}
		if trimmedID != "" {
			if cp.ID == trimmedID || strings.HasSuffix(cp.ID, trimmedID) {
				if cp.RevertedAt != nil && !force {
					return RollbackCheckpoint{}, nil, fmt.Errorf("rollback checkpoint %q was already reverted at %s (pass --force to revert again)", cp.ID, cp.RevertedAt.Format(time.RFC3339))
				}
				selected = cp
				break
			}
			continue
		}
		if cp.RevertedAt != nil {
			continue
		}
		selected = cp
		break
	}
	if selected == nil {
		if trimmedID != "" {
			return RollbackCheckpoint{}, nil, fmt.Errorf("rollback checkpoint %q not found", trimmedID)
		}
		return RollbackCheckpoint{}, nil, errors.New("no active un-reverted rollback checkpoint found for this workspace")
	}

	ws, err := NewWorkspaceTools(selected.WorkDir, false)
	if err != nil {
		return *selected, nil, fmt.Errorf("open checkpoint work_dir %q: %w", selected.WorkDir, err)
	}

	// Pre-flight symlink & drift check across all files BEFORE mutating any file on disk.
	for _, f := range selected.Files {
		targetPath, exists, rErr := resolveCheckpointPathNoSymlink(ws, f.RelPath)
		if rErr != nil {
			return *selected, nil, rErr
		}
		if force {
			continue
		}
		if f.Deleted {
			if exists {
				return *selected, nil, fmt.Errorf("%w: %s", ErrCheckpointDrift, f.RelPath)
			}
			continue
		}
		if !exists {
			continue
		}
		curBytes, readErr := os.ReadFile(targetPath)
		if readErr != nil {
			return *selected, nil, readErr
		}
		if sha256Hex(curBytes) != f.AppliedSHA256 {
			return *selected, nil, fmt.Errorf("%w: %s", ErrCheckpointDrift, f.RelPath)
		}
	}

	var restored []string
	for _, f := range selected.Files {
		targetPath, exists, rErr := resolveCheckpointPathNoSymlink(ws, f.RelPath)
		if rErr != nil {
			return *selected, restored, rErr
		}
		if !f.ExistedPrior {
			if exists {
				if rmErr := os.Remove(targetPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					return *selected, restored, fmt.Errorf("remove created file %q: %w", f.RelPath, rmErr)
				}
			}
			cleanupEmptyParentDirs(ws.realRoot, filepath.Dir(targetPath))
			restored = append(restored, f.RelPath+" (removed)")
			continue
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return *selected, restored, err
		}
		if _, _, rErr := resolveCheckpointPathNoSymlink(ws, f.RelPath); rErr != nil {
			return *selected, restored, rErr
		}
		perm := f.Perm
		if perm == 0 {
			perm = 0o644
		}
		fd, oErr := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
		if oErr != nil {
			if errors.Is(oErr, syscall.ELOOP) {
				return *selected, restored, fmt.Errorf("%w: refusing to overwrite symlink %q", ErrPathEscape, f.RelPath)
			}
			return *selected, restored, fmt.Errorf("restore %q: %w", f.RelPath, oErr)
		}
		_, wErr := fd.Write(f.OriginalBytes)
		chErr := fd.Chmod(perm)
		cErr := fd.Close()
		if wErr != nil {
			return *selected, restored, wErr
		}
		if chErr != nil {
			return *selected, restored, chErr
		}
		if cErr != nil {
			return *selected, restored, cErr
		}
		restored = append(restored, f.RelPath)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	selected.RevertedAt = &now
	cpPath := filepath.Join(checkpointDir, selected.ID+".json")
	if raw, mErr := json.MarshalIndent(selected, "", "  "); mErr == nil {
		_ = os.WriteFile(cpPath, raw, 0o600)
	}
	return *selected, restored, nil
}

func newCheckpointID(now time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// resolveCheckpointPathNoSymlink inspects every existing path component from
// ws.realRoot down to the lexical target using os.Lstat BEFORE any EvalSymlinks
// so neither an escaping symlink nor an in-workspace symlink can ever trick
// UndoCheckpoint into deleting or overwriting a symlink target.
func resolveCheckpointPathNoSymlink(ws *WorkspaceTools, relPath string) (safePath string, exists bool, err error) {
	cleaned, err := ws.validateRelativeLexical(relPath)
	if err != nil {
		return "", false, err
	}
	if cleaned == ws.realRoot {
		return "", false, fmt.Errorf("%w: cannot target work_dir root", ErrPathEscape)
	}
	rel, err := filepath.Rel(ws.realRoot, cleaned)
	if err != nil {
		return "", false, fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ws.realRoot
	for _, seg := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, seg)
		fi, lErr := os.Lstat(cur)
		if errors.Is(lErr, os.ErrNotExist) {
			return cleaned, false, nil
		}
		if lErr != nil {
			return "", false, lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("%w: refusing to traverse symlink directory %q", ErrPathEscape, relPath)
		}
		if !fi.IsDir() {
			return "", false, fmt.Errorf("parent of %q is not a directory", relPath)
		}
	}
	leafPath := filepath.Join(cur, parts[len(parts)-1])
	fi, lErr := os.Lstat(leafPath)
	if errors.Is(lErr, os.ErrNotExist) {
		return leafPath, false, nil
	}
	if lErr != nil {
		return "", false, lErr
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", false, fmt.Errorf("%w: refusing to operate on symlink %q", ErrPathEscape, relPath)
	}
	if fi.IsDir() {
		return "", false, fmt.Errorf("%q is a directory, expected file", relPath)
	}
	return leafPath, true, nil
}

func cleanupEmptyParentDirs(realRoot string, startDir string) {
	for dir := filepath.Clean(startDir); dir != realRoot && isContained(realRoot, dir); dir = filepath.Dir(dir) {
		fi, lErr := os.Lstat(dir)
		if lErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			break
		}
		if err := os.Remove(dir); err != nil {
			break
		}
	}
}
