package agent

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/pruner"
)

// ShadowFileChange captures one proposed file creation, modification, or deletion
// staged in memory during `--mode shadow` (read-only diagnosis + operator approval gate).
type ShadowFileChange struct {
	RelPath      string
	Original     []byte
	Proposed     []byte
	ExistedPrior bool
	Deleted      bool
	IsBinary     bool
	Perm         os.FileMode
}

// ShadowChange aliases ShadowFileChange.
type ShadowChange = ShadowFileChange

// ShadowOverlay stages all proposed workspace writes in memory during `--mode shadow`
// so `read_file` inside the agent loop sees consistent in-turn edits while ZERO bytes
// are written to the live filesystem until the human operator approves (`[APPROVE]`).
type ShadowOverlay struct {
	mu      sync.RWMutex
	changes map[string]ShadowFileChange
}

// NewShadowOverlay constructs an empty thread-safe in-memory write overlay.
func NewShadowOverlay() *ShadowOverlay {
	return &ShadowOverlay{
		changes: make(map[string]ShadowFileChange),
	}
}

// Stage records a proposed file write in memory without mutating disk.
// Syntactically valid .go files are gofmt-normalized immediately so ch.Proposed
// matches the exact bytes written to disk upon approval.
func (s *ShadowOverlay) Stage(relPath string, orig []byte, existed bool, proposed []byte, perm os.FileMode) {
	if s == nil {
		return
	}
	norm := normalizeRelSlash(relPath)
	formatted := maybeFormatGoSource(norm, proposed)

	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, alreadyStaged := s.changes[norm]; alreadyStaged {
		orig = prev.Original
		existed = prev.ExistedPrior
		if perm == 0 && prev.Perm != 0 {
			perm = prev.Perm
		}
	}
	if perm == 0 {
		perm = 0o644
	}
	var origCopy []byte
	if existed && orig != nil {
		origCopy = append([]byte(nil), orig...)
	}
	propCopy := append([]byte(nil), formatted...)
	s.changes[norm] = ShadowFileChange{
		RelPath:      norm,
		Original:     origCopy,
		Proposed:     propCopy,
		ExistedPrior: existed,
		Deleted:      false,
		IsBinary:     isBinarySample(origCopy) || isBinarySample(propCopy),
		Perm:         perm,
	}
}

// StageDelete records a proposed file deletion in memory without mutating disk.
func (s *ShadowOverlay) StageDelete(relPath string, orig []byte, perm os.FileMode) {
	if s == nil {
		return
	}
	norm := normalizeRelSlash(relPath)
	s.mu.Lock()
	defer s.mu.Unlock()
	existed := true
	if prev, alreadyStaged := s.changes[norm]; alreadyStaged {
		if !prev.ExistedPrior {
			// Deleting a file that was newly created in this shadow session is a net no-op.
			delete(s.changes, norm)
			return
		}
		orig = prev.Original
		existed = prev.ExistedPrior
		if perm == 0 && prev.Perm != 0 {
			perm = prev.Perm
		}
	}
	if perm == 0 {
		perm = 0o644
	}
	var origCopy []byte
	if orig != nil {
		origCopy = append([]byte(nil), orig...)
	}
	s.changes[norm] = ShadowFileChange{
		RelPath:      norm,
		Original:     origCopy,
		Proposed:     nil,
		ExistedPrior: existed,
		Deleted:      true,
		IsBinary:     isBinarySample(origCopy),
		Perm:         perm,
	}
}

// Lookup returns the latest staged file bytes for relPath if staged and not deleted.
func (s *ShadowOverlay) Lookup(relPath string) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ch, ok := s.changes[normalizeRelSlash(relPath)]
	if !ok || ch.Deleted {
		return nil, false
	}
	return append([]byte(nil), ch.Proposed...), true
}

// LookupChange returns the full staged ShadowFileChange (including Deleted=true entries)
// if relPath has been staged in this shadow session.
func (s *ShadowOverlay) LookupChange(relPath string) (ShadowFileChange, bool) {
	if s == nil {
		return ShadowFileChange{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ch, ok := s.changes[normalizeRelSlash(relPath)]
	if !ok {
		return ShadowFileChange{}, false
	}
	if ch.Original != nil {
		ch.Original = append([]byte(nil), ch.Original...)
	}
	if ch.Proposed != nil {
		ch.Proposed = append([]byte(nil), ch.Proposed...)
	}
	return ch, true
}

// IsDeleted reports whether relPath is staged for deletion in this shadow session.
func (s *ShadowOverlay) IsDeleted(relPath string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ch, ok := s.changes[normalizeRelSlash(relPath)]
	return ok && ch.Deleted
}

// HasVirtualDir reports whether at least one non-deleted staged file resides under relDir.
func (s *ShadowOverlay) HasVirtualDir(relDir string) bool {
	if s == nil {
		return false
	}
	norm := normalizeRelSlash(relDir)
	prefix := ""
	if norm != "" && norm != "." {
		prefix = norm + "/"
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, ch := range s.changes {
		if ch.Deleted {
			continue
		}
		if prefix == "" || strings.HasPrefix(ch.RelPath, prefix) {
			return true
		}
	}
	return false
}

// Changes returns all staged ShadowFileChanges sorted deterministically by relative path.
func (s *ShadowOverlay) Changes() []ShadowFileChange {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ShadowFileChange, 0, len(s.changes))
	for _, ch := range s.changes {
		out = append(out, ch)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RelPath < out[j].RelPath })
	return out
}

// HasChanges reports whether at least one file modification was proposed.
func (s *ShadowOverlay) HasChanges() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.changes) > 0
}

// ModifiedPaths returns the sorted relative paths staged in the overlay.
func (s *ShadowOverlay) ModifiedPaths() []string {
	changes := s.Changes()
	paths := make([]string, len(changes))
	for i, c := range changes {
		paths[i] = c.RelPath
	}
	return paths
}

// RenderUnifiedPatch renders a complete, untruncated `git apply` / `patch -p1`
// compatible unified diff of all non-binary staged ShadowOverlay changes.
func (s *ShadowOverlay) RenderUnifiedPatch() string {
	changes := s.Changes()
	if len(changes) == 0 {
		return ""
	}
	const unlimitedLines = 1 << 30
	var buf strings.Builder
	for _, ch := range changes {
		if ch.IsBinary {
			continue
		}
		if !ch.Deleted && ch.ExistedPrior && string(ch.Original) == string(ch.Proposed) {
			continue
		}
		if ch.Deleted {
			fmt.Fprintf(&buf, "--- a/%s\n+++ /dev/null\n", ch.RelPath)
			buf.WriteString(renderDeletedLineDiff(string(ch.Original), unlimitedLines))
			continue
		}
		if !ch.ExistedPrior {
			fmt.Fprintf(&buf, "--- /dev/null\n+++ b/%s\n", ch.RelPath)
		} else {
			fmt.Fprintf(&buf, "--- a/%s\n+++ b/%s\n", ch.RelPath, ch.RelPath)
		}
		buf.WriteString(simpleLineDiff(string(ch.Original), string(ch.Proposed), ch.ExistedPrior, unlimitedLines))
	}
	if buf.Len() == 0 {
		return ""
	}
	out := strings.TrimRight(buf.String(), "\n") + "\n"
	return out
}

// RenderDiffPreview formats a clean, readable unified diff preview of all
// proposed changes suitable for 90-second terminal demos and operator review.
func (s *ShadowOverlay) RenderDiffPreview(maxLinesPerFile int) string {
	changes := s.Changes()
	if len(changes) == 0 {
		return "(no file modifications proposed)"
	}
	if maxLinesPerFile <= 0 {
		maxLinesPerFile = 60
	}
	var buf strings.Builder
	for idx, ch := range changes {
		if idx > 0 {
			buf.WriteByte('\n')
		}
		if ch.Deleted {
			if ch.IsBinary {
				fmt.Fprintf(&buf, "--- a/%s\n+++ /dev/null\n@@ delete binary (%d bytes) @@\n", ch.RelPath, len(ch.Original))
				continue
			}
			fmt.Fprintf(&buf, "--- a/%s\n+++ /dev/null\n", ch.RelPath)
			buf.WriteString(renderDeletedLineDiff(string(ch.Original), maxLinesPerFile))
			continue
		}
		if ch.IsBinary {
			action := "create binary"
			if ch.ExistedPrior {
				action = "update binary"
			}
			fmt.Fprintf(&buf, "--- a/%s\n+++ b/%s\n@@ %s (%d bytes) @@\n", ch.RelPath, ch.RelPath, action, len(ch.Proposed))
			continue
		}
		if !ch.ExistedPrior {
			fmt.Fprintf(&buf, "--- /dev/null\n+++ b/%s\n", ch.RelPath)
		} else {
			fmt.Fprintf(&buf, "--- a/%s\n+++ b/%s\n", ch.RelPath, ch.RelPath)
		}
		diffBody := simpleLineDiff(string(ch.Original), string(ch.Proposed), ch.ExistedPrior, maxLinesPerFile)
		buf.WriteString(diffBody)
	}
	return strings.TrimRight(buf.String(), "\n")
}

// ApplyToWorkDir commits all staged ShadowFileChanges atomically onto workDir
// using symlink-contained O_NOFOLLOW writes (and contained removals for Deleted
// files) once the operator approves (`APPROVE`).
func (s *ShadowOverlay) ApplyToWorkDir(workDir string) ([]string, error) {
	changes := s.Changes()
	if len(changes) == 0 {
		return nil, nil
	}
	ws, err := NewWorkspaceTools(workDir, false)
	if err != nil {
		return nil, err
	}
	var applied []string
	for _, ch := range changes {
		if ch.Deleted {
			if err := ws.removeContainedFileOnDisk(ch.RelPath); err != nil {
				return applied, err
			}
			applied = append(applied, ch.RelPath)
			continue
		}
		if _, err := ws.WriteContainedBytesWithPerm(ch.RelPath, ch.Proposed, ch.Perm); err != nil {
			return applied, err
		}
		applied = append(applied, ch.RelPath)
	}
	return applied, nil
}

// MaterializeEphemeralSnapshot copies non-sensitive, contained regular files from
// workDir into a fresh temporary directory and overlays all staged ShadowOverlay
// mutations so read-only static verification gates (`go test`, `tk eval`, `tk fmt --test`,
// `ansible-playbook --syntax-check`, `helm lint`) can run mid-loop in `--mode shadow`
// while mutating ZERO bytes in the live workDir on disk.
func (s *ShadowOverlay) MaterializeEphemeralSnapshot(workDir string) (string, func(), error) {
	realRoot, err := filepath.EvalSymlinks(strings.TrimSpace(workDir))
	if err != nil {
		return "", nil, fmt.Errorf("shadow snapshot eval root: %w", err)
	}
	scratchDir, err := os.MkdirTemp("", "shadow-verify-*")
	if err != nil {
		return "", nil, fmt.Errorf("shadow snapshot temp dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(scratchDir) }

	const (
		maxFileBytes  = 16 << 20  // 16 MiB per file
		maxTotalBytes = 128 << 20 // 128 MiB total snapshot cap
	)
	skipDirs := map[string]bool{
		".git":              true,
		"." + brand.AppName: true,
		".vagrant":          true,
		".terraform":        true,
		"node_modules":      true,
		"__pycache__":       true,
	}
	var copiedBytes int64

	walkErr := filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if path == realRoot {
			return nil
		}
		relOS, rErr := filepath.Rel(realRoot, path)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(relOS)
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(scratchDir, relOS), 0o755)
		}
		if !d.Type().IsRegular() || pruner.IsSensitiveCredentialPath(relSlash) {
			return nil
		}
		if s != nil && s.IsDeleted(relSlash) {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil || info.Size() > maxFileBytes || copiedBytes+info.Size() > maxTotalBytes {
			return nil
		}
		data, rdErr := os.ReadFile(path)
		if rdErr != nil {
			return nil
		}
		dst := filepath.Join(scratchDir, relOS)
		if mkErr := os.MkdirAll(filepath.Dir(dst), 0o755); mkErr != nil {
			return mkErr
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		if wrErr := os.WriteFile(dst, data, perm); wrErr != nil {
			return wrErr
		}
		copiedBytes += info.Size()
		return nil
	})
	if walkErr != nil {
		cleanup()
		return "", nil, walkErr
	}

	if s != nil && s.HasChanges() {
		if _, appErr := s.ApplyToWorkDir(scratchDir); appErr != nil {
			cleanup()
			return "", nil, appErr
		}
	}
	return scratchDir, cleanup, nil
}

func renderDeletedLineDiff(oldText string, maxLines int) string {
	if oldText == "" {
		return "@@ -0,0 +0,0 @@\n"
	}
	oldLines := strings.Split(strings.TrimSuffix(oldText, "\n"), "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "@@ -1,%d +0,0 @@\n", len(oldLines))
	for i, ln := range oldLines {
		if i >= maxLines {
			fmt.Fprintf(&b, "... (-%d more lines)\n", len(oldLines)-i)
			break
		}
		b.WriteByte('-')
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

func normalizeRelSlash(p string) string {
	cleaned := filepath.ToSlash(filepath.Clean(strings.TrimSpace(p)))
	return strings.TrimPrefix(cleaned, "./")
}

func simpleLineDiff(oldText, newText string, existed bool, maxLines int) string {
	newLines := strings.Split(strings.TrimSuffix(newText, "\n"), "\n")
	if !existed {
		var b strings.Builder
		fmt.Fprintf(&b, "@@ -0,0 +1,%d @@\n", len(newLines))
		for i, ln := range newLines {
			if i >= maxLines {
				fmt.Fprintf(&b, "... (+%d more lines)\n", len(newLines)-i)
				break
			}
			b.WriteString("+")
			b.WriteString(ln)
			b.WriteByte('\n')
		}
		return b.String()
	}

	if oldText == newText {
		return "@@ (identical content) @@\n"
	}
	oldLines := strings.Split(strings.TrimSuffix(oldText, "\n"), "\n")
	// Trim common prefix and common suffix for a concise hunk view.
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}

	ctxStart := max(0, prefix-2)
	oldCtxEnd := min(len(oldLines), oldEnd+2)
	newCtxEnd := min(len(newLines), newEnd+2)

	var b bytes.Buffer
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", ctxStart+1, oldCtxEnd-ctxStart, ctxStart+1, newCtxEnd-ctxStart)
	emitted := 0
	for i := ctxStart; i < prefix && emitted < maxLines; i++ {
		b.WriteByte(' ')
		b.WriteString(oldLines[i])
		b.WriteByte('\n')
		emitted++
	}
	for i := prefix; i < oldEnd && emitted < maxLines; i++ {
		b.WriteByte('-')
		b.WriteString(oldLines[i])
		b.WriteByte('\n')
		emitted++
	}
	for i := prefix; i < newEnd && emitted < maxLines; i++ {
		b.WriteByte('+')
		b.WriteString(newLines[i])
		b.WriteByte('\n')
		emitted++
	}
	for i := oldEnd; i < oldCtxEnd && emitted < maxLines; i++ {
		b.WriteByte(' ')
		b.WriteString(oldLines[i])
		b.WriteByte('\n')
		emitted++
	}
	totalHunk := (prefix - ctxStart) + (oldEnd - prefix) + (newEnd - prefix) + (oldCtxEnd - oldEnd)
	if totalHunk > emitted {
		fmt.Fprintf(&b, "... (%d more diff lines)\n", totalHunk-emitted)
	}
	return b.String()
}
