package router

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
)

// Escalation checkpoint lifecycle statuses and trigger labels.
const (
	CheckpointStatusPending   = "pending"
	CheckpointStatusApplied   = "applied"
	CheckpointStatusResumed   = "resumed"
	CheckpointStatusDismissed = "dismissed"

	HumanTriggerAskHuman       = "ask_human"
	HumanTriggerBeforeFrontier = "before_frontier_escalation"
	HumanTriggerTierExhaustion = "tier_exhaustion"
	HumanTriggerReviewHuman    = "review_human"
	HumanTriggerTriageShadow   = "triage_shadow_approval"

	DefaultHumanCheckpointTTLSeconds = 86400
	checkpointResumeLockFileName     = ".resume.lock"
	checkpointLockTimeout            = 5 * time.Second
)

var (
	// ErrCheckpointAlreadyApplied is returned when `galt resume` is invoked on a checkpoint
	// that has already been atomically claimed/applied (e.g. duplicate webhook/Slack clicks).
	ErrCheckpointAlreadyApplied = errors.New("escalation checkpoint has already been applied")

	// ErrCheckpointDismissed is returned when `galt resume` is invoked on a dismissed checkpoint.
	ErrCheckpointDismissed = errors.New("escalation checkpoint was dismissed")

	// ErrCheckpointStaleOrDrifted is returned when `galt resume` detects TTL expiration,
	// `git HEAD` movement, or on-disk SHA-256 modification of any target workspace file.
	ErrCheckpointStaleOrDrifted = errors.New("escalation checkpoint expired or workspace drifted since checkpoint creation")
)

// CheckpointFileState records the expected pre-resume on-disk state of one target workspace path.
type CheckpointFileState struct {
	RelPath string `json:"rel_path"`
	Absent  bool   `json:"absent,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// StagedShadowFile persists one uncommitted ShadowOverlay file buffer across a
// headless checkpoint/resume boundary so zero bytes touch WorkDir until final APPROVE.
type StagedShadowFile struct {
	RelPath      string      `json:"rel_path"`
	Original     []byte      `json:"original,omitempty"`
	Proposed     []byte      `json:"proposed,omitempty"`
	ExistedPrior bool        `json:"existed_prior"`
	Deleted      bool        `json:"deleted"`
	Perm         os.FileMode `json:"perm"`
}

// SnapshotShadowOverlay serializes all staged changes from ov.
func SnapshotShadowOverlay(ov *agent.ShadowOverlay) []StagedShadowFile {
	if ov == nil {
		return nil
	}
	changes := ov.Changes()
	if len(changes) == 0 {
		return nil
	}
	out := make([]StagedShadowFile, 0, len(changes))
	for _, ch := range changes {
		var orig, prop []byte
		if ch.Original != nil {
			orig = append([]byte(nil), ch.Original...)
		}
		if ch.Proposed != nil {
			prop = append([]byte(nil), ch.Proposed...)
		}
		out = append(out, StagedShadowFile{
			RelPath:      ch.RelPath,
			Original:     orig,
			Proposed:     prop,
			ExistedPrior: ch.ExistedPrior,
			Deleted:      ch.Deleted,
			Perm:         ch.Perm,
		})
	}
	return out
}

// RehydrateShadowOverlay reconstructs a ShadowOverlay from saved checkpoint entries.
func RehydrateShadowOverlay(items []StagedShadowFile) *agent.ShadowOverlay {
	ov := agent.NewShadowOverlay()
	for _, it := range items {
		if it.Deleted {
			ov.StageDelete(it.RelPath, it.Original, it.Perm)
		} else {
			ov.Stage(it.RelPath, it.Original, it.ExistedPrior, it.Proposed, it.Perm)
		}
	}
	return ov
}

// HumanEscalationCheckpoint captures the complete resumable context when a task
// escalates to a human operator in headless or deferred mode.
type HumanEscalationCheckpoint struct {
	ID                    string                `json:"id"`
	Status                string                `json:"status"`
	CreatedAt             time.Time             `json:"created_at"`
	ExpiresAt             *time.Time            `json:"expires_at,omitempty"`
	CheckpointTTLSeconds  int                   `json:"checkpoint_ttl_seconds,omitempty"`
	ResumedAt             *time.Time            `json:"resumed_at,omitempty"`
	OperatorReply         string                `json:"operator_reply,omitempty"`
	Trigger               string                `json:"trigger"`
	CapabilityTag         string                `json:"capability_tag"`
	WorkDir               string                `json:"work_dir,omitempty"`
	GitHeadSHA            string                `json:"git_head_sha,omitempty"`
	WorkspaceHashes       []CheckpointFileState `json:"workspace_hashes,omitempty"`
	OriginalPrompt        string                `json:"original_prompt"`
	RecipeQuery           string                `json:"recipe_query,omitempty"`
	ProviderID            string                `json:"provider_id,omitempty"`
	Model                 string                `json:"model,omitempty"`
	Tier                  string                `json:"tier,omitempty"`
	ExecutionMode         string                `json:"execution_mode,omitempty"`
	ShellMode             string                `json:"shell_mode,omitempty"`
	ReviewMode            string                `json:"review_mode,omitempty"`
	RunVerification       bool                  `json:"run_verification"`
	CaptureRecipe         bool                  `json:"capture_recipe"`
	BypassMeteredShield   bool                  `json:"bypass_metered_shield"`
	ForceProprietaryTaint bool                  `json:"force_proprietary_taint"`
	ParentExecutionID     string                `json:"parent_execution_id,omitempty"`
	Question              agent.HumanQuestion   `json:"question"`
	FailureExcerpt        string                `json:"failure_excerpt,omitempty"`
	WorkerOutput          string                `json:"worker_output,omitempty"`
	PriorHistory          []providers.Message   `json:"prior_history,omitempty"`
	ModifiedFiles         []string              `json:"modified_files,omitempty"`
	StagedOverlay         []StagedShadowFile    `json:"staged_overlay,omitempty"`
}

// HumanEscalationPausedError is returned when an execution pauses into a saved
// HumanEscalationCheckpoint awaiting `galt resume <id> --reply "..."`.
type HumanEscalationPausedError struct {
	Checkpoint HumanEscalationCheckpoint
	FilePath   string
}

func (e *HumanEscalationPausedError) Error() string {
	if e == nil {
		return "human escalation paused"
	}
	return fmt.Sprintf(
		"human escalation paused (id=%s trigger=%s): %s — resume with `%s resume %s --reply \"...\"`",
		e.Checkpoint.ID, e.Checkpoint.Trigger, e.Checkpoint.Question.Question, brand.AppName, e.Checkpoint.ID,
	)
}

// IsTerminalHumanOutcome reports whether err is a saved human checkpoint pause or
// an explicit operator abort that must not cascade into automated LLM escalation.
func IsTerminalHumanOutcome(err error) bool {
	if err == nil {
		return false
	}
	var paused *HumanEscalationPausedError
	var chk *agent.HumanCheckpointError
	return errors.As(err, &paused) || errors.As(err, &chk) || errors.Is(err, agent.ErrHumanAborted)
}

// DefaultEscalationsDir resolves explicitDir or falls back to ~/.config/galt/escalations.
func DefaultEscalationsDir(explicitDir string) string {
	if trimmed := strings.TrimSpace(explicitDir); trimmed != "" {
		return filepath.Clean(trimmed)
	}
	if cfgDir, err := brand.DefaultConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, brand.DefaultEscalationsSubdir)
	}
	return filepath.Join(os.TempDir(), brand.AppName+"-"+brand.DefaultEscalationsSubdir)
}

// SaveHumanCheckpoint scrubs sensitive patterns from diagnostic summaries and
// atomically writes cp as 0600 JSON inside dir.
func SaveHumanCheckpoint(dir string, cp HumanEscalationCheckpoint, now time.Time) (HumanEscalationCheckpoint, string, error) {
	targetDir := DefaultEscalationsDir(dir)
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return HumanEscalationCheckpoint{}, "", fmt.Errorf("create escalations dir %q: %w", targetDir, err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if strings.TrimSpace(cp.ID) == "" {
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		cp.ID = fmt.Sprintf("esc-%s-%s", now.Format("20060102T150405Z"), hex.EncodeToString(rnd[:]))
	}
	if strings.TrimSpace(cp.Status) == "" {
		cp.Status = CheckpointStatusPending
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	if cp.ExpiresAt == nil {
		ttlSec := cp.CheckpointTTLSeconds
		if ttlSec <= 0 {
			ttlSec = DefaultHumanCheckpointTTLSeconds
		}
		cp.CheckpointTTLSeconds = ttlSec
		exp := cp.CreatedAt.Add(time.Duration(ttlSec) * time.Second).UTC()
		cp.ExpiresAt = &exp
	}
	if strings.TrimSpace(cp.WorkDir) != "" {
		if strings.TrimSpace(cp.GitHeadSHA) == "" {
			cp.GitHeadSHA = resolveGitHeadSHABestEffort(cp.WorkDir)
		}
		if len(cp.WorkspaceHashes) == 0 {
			cp.WorkspaceHashes = captureCheckpointWorkspaceHashes(cp.WorkDir, cp.StagedOverlay, cp.ModifiedFiles)
		}
	}
	if cp.FailureExcerpt != "" {
		cp.FailureExcerpt, _ = pruner.SanitizeContextText(cp.FailureExcerpt)
	}
	if cp.WorkerOutput != "" {
		cp.WorkerOutput, _ = pruner.SanitizeContextText(cp.WorkerOutput)
	}
	if cp.Question.ContextSummary != "" {
		cp.Question.ContextSummary, _ = pruner.SanitizeContextText(cp.Question.ContextSummary)
	}

	filePath := filepath.Join(targetDir, cp.ID+".json")
	if err := writeCheckpointAtomic(filePath, cp); err != nil {
		return HumanEscalationCheckpoint{}, "", err
	}
	return cp, filePath, nil
}

// LoadHumanCheckpoint loads a checkpoint by exact ID (or unambiguous ID prefix) from dir.
func LoadHumanCheckpoint(dir string, id string) (HumanEscalationCheckpoint, string, error) {
	targetDir := DefaultEscalationsDir(dir)
	cleanID := strings.TrimSpace(strings.TrimSuffix(id, ".json"))
	if cleanID == "" || strings.ContainsAny(cleanID, `/\`) || strings.Contains(cleanID, "..") {
		return HumanEscalationCheckpoint{}, "", fmt.Errorf("invalid escalation checkpoint id %q", id)
	}

	exactPath := filepath.Join(targetDir, cleanID+".json")
	if raw, err := os.ReadFile(exactPath); err == nil {
		var cp HumanEscalationCheckpoint
		if uErr := json.Unmarshal(raw, &cp); uErr != nil {
			return HumanEscalationCheckpoint{}, "", fmt.Errorf("decode checkpoint %q: %w", exactPath, uErr)
		}
		return cp, exactPath, nil
	}

	// Support unambiguous short ID prefix (e.g. `galt resume esc-20261227`).
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return HumanEscalationCheckpoint{}, "", fmt.Errorf("escalation checkpoint %q not found", cleanID)
	}
	var matches []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		stem := strings.TrimSuffix(e.Name(), ".json")
		if strings.HasPrefix(stem, cleanID) || strings.HasSuffix(stem, cleanID) {
			matches = append(matches, filepath.Join(targetDir, e.Name()))
		}
	}
	if len(matches) == 0 {
		return HumanEscalationCheckpoint{}, "", fmt.Errorf("escalation checkpoint %q not found in %s", cleanID, targetDir)
	}
	if len(matches) > 1 {
		return HumanEscalationCheckpoint{}, "", fmt.Errorf("escalation checkpoint prefix %q is ambiguous (%d matches)", cleanID, len(matches))
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		return HumanEscalationCheckpoint{}, "", err
	}
	var cp HumanEscalationCheckpoint
	if err := json.Unmarshal(raw, &cp); err != nil {
		return HumanEscalationCheckpoint{}, "", fmt.Errorf("decode checkpoint %q: %w", matches[0], err)
	}
	return cp, matches[0], nil
}

// ListHumanCheckpoints returns saved escalation checkpoints sorted newest-first.
func ListHumanCheckpoints(dir string, includeResolved bool) ([]HumanEscalationCheckpoint, error) {
	targetDir := DefaultEscalationsDir(dir)
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []HumanEscalationCheckpoint
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(targetDir, e.Name()))
		if rErr != nil {
			continue
		}
		var cp HumanEscalationCheckpoint
		if json.Unmarshal(raw, &cp) != nil {
			continue
		}
		if !includeResolved && cp.Status != "" && cp.Status != CheckpointStatusPending {
			continue
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// ClaimHumanCheckpointForResume acquires an exclusive lock on `<dir>/.resume.lock`,
// rejects duplicate resumes (`ErrCheckpointAlreadyApplied`) or dismissed checkpoints,
// verifies TTL + `git HEAD` + target file SHA-256 parity (`ErrCheckpointStaleOrDrifted`),
// and atomically transitions the checkpoint to `status = "applied"` under lock before
// returning so duplicate webhook/Slack button clicks fail closed (Guardrail #4).
func ClaimHumanCheckpointForResume(dir string, id string, reply string, now time.Time) (HumanEscalationCheckpoint, error) {
	targetDir := DefaultEscalationsDir(dir)
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return HumanEscalationCheckpoint{}, fmt.Errorf("create escalations dir %q: %w", targetDir, err)
	}
	unlock, err := acquireCheckpointLock(filepath.Join(targetDir, checkpointResumeLockFileName), checkpointLockTimeout)
	if err != nil {
		return HumanEscalationCheckpoint{}, err
	}
	defer unlock()

	cp, filePath, err := LoadHumanCheckpoint(targetDir, id)
	if err != nil {
		return HumanEscalationCheckpoint{}, err
	}
	switch cp.Status {
	case CheckpointStatusApplied, CheckpointStatusResumed:
		return HumanEscalationCheckpoint{}, fmt.Errorf("checkpoint %s: %w", cp.ID, ErrCheckpointAlreadyApplied)
	case CheckpointStatusDismissed:
		return HumanEscalationCheckpoint{}, fmt.Errorf("checkpoint %s: %w", cp.ID, ErrCheckpointDismissed)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	if err := VerifyCheckpointFreshness(cp, now); err != nil {
		return HumanEscalationCheckpoint{}, err
	}

	cp.Status = CheckpointStatusApplied
	cp.ResumedAt = &now
	if strings.TrimSpace(reply) != "" {
		cp.OperatorReply = strings.TrimSpace(reply)
	}
	if err := writeCheckpointAtomic(filePath, cp); err != nil {
		return HumanEscalationCheckpoint{}, err
	}
	return cp, nil
}

// VerifyCheckpointFreshness checks TTL expiration, git HEAD parity, and every
// recorded target file pre-image SHA-256 / absence state on disk.
func VerifyCheckpointFreshness(cp HumanEscalationCheckpoint, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if cp.ExpiresAt != nil && now.After(cp.ExpiresAt.UTC()) {
		return fmt.Errorf(
			"%w: checkpoint %s expired at %s (now=%s)",
			ErrCheckpointStaleOrDrifted,
			cp.ID,
			cp.ExpiresAt.UTC().Format(time.RFC3339),
			now.Format(time.RFC3339),
		)
	}

	workDir := strings.TrimSpace(cp.WorkDir)
	if workDir == "" {
		return nil
	}
	if wantHead := strings.TrimSpace(cp.GitHeadSHA); wantHead != "" {
		curHead := resolveGitHeadSHABestEffort(workDir)
		if curHead == "" || !strings.EqualFold(curHead, wantHead) {
			return fmt.Errorf(
				"%w: workspace git HEAD drifted (%s -> %s)",
				ErrCheckpointStaleOrDrifted, wantHead, curHead,
			)
		}
	}

	for _, fh := range cp.WorkspaceHashes {
		rel := filepath.Clean(strings.TrimSpace(fh.RelPath))
		if rel == "" || rel == "." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
			return fmt.Errorf("%w: invalid target relative path %q in checkpoint", ErrCheckpointStaleOrDrifted, fh.RelPath)
		}
		target := filepath.Join(workDir, rel)
		gotSHA, exists, hErr := hashRegularWorkspaceFileNoFollow(target)
		if hErr != nil {
			return fmt.Errorf("%w: inspect %q: %v", ErrCheckpointStaleOrDrifted, fh.RelPath, hErr)
		}
		if fh.Absent {
			if exists {
				return fmt.Errorf("%w: target file %q was created on disk after checkpoint", ErrCheckpointStaleOrDrifted, fh.RelPath)
			}
			continue
		}
		if !exists {
			return fmt.Errorf("%w: target file %q was deleted on disk after checkpoint", ErrCheckpointStaleOrDrifted, fh.RelPath)
		}
		if !strings.EqualFold(gotSHA, fh.SHA256) {
			return fmt.Errorf("%w: target file %q SHA-256 drifted on disk (%s -> %s)", ErrCheckpointStaleOrDrifted, fh.RelPath, fh.SHA256, gotSHA)
		}
	}
	return nil
}

func captureCheckpointWorkspaceHashes(workDir string, staged []StagedShadowFile, modifiedFiles []string) []CheckpointFileState {
	byRel := make(map[string]CheckpointFileState)
	for _, it := range staged {
		rel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(it.RelPath)))
		if rel == "" || rel == "." {
			continue
		}
		if !it.ExistedPrior {
			byRel[rel] = CheckpointFileState{RelPath: rel, Absent: true}
		} else {
			sum := sha256.Sum256(it.Original)
			byRel[rel] = CheckpointFileState{RelPath: rel, SHA256: hex.EncodeToString(sum[:])}
		}
	}
	for _, mf := range modifiedFiles {
		rel := filepath.ToSlash(filepath.Clean(strings.TrimSpace(mf)))
		if rel == "" || rel == "." {
			continue
		}
		if _, already := byRel[rel]; already {
			continue
		}
		target := filepath.Join(workDir, filepath.FromSlash(rel))
		shaHex, exists, err := hashRegularWorkspaceFileNoFollow(target)
		if err != nil {
			continue
		}
		if !exists {
			byRel[rel] = CheckpointFileState{RelPath: rel, Absent: true}
		} else {
			byRel[rel] = CheckpointFileState{RelPath: rel, SHA256: shaHex}
		}
	}
	if len(byRel) == 0 {
		return nil
	}
	out := make([]CheckpointFileState, 0, len(byRel))
	for _, v := range byRel {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RelPath < out[j].RelPath })
	return out
}

func hashRegularWorkspaceFileNoFollow(path string) (shaHex string, exists bool, err error) {
	f, openErr := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if openErr != nil {
		if errors.Is(openErr, os.ErrNotExist) {
			return "", false, nil
		}
		if errors.Is(openErr, syscall.ELOOP) {
			return "", true, errors.New("target file is a symlink")
		}
		return "", false, openErr
	}
	defer f.Close()
	fi, sErr := f.Stat()
	if sErr != nil {
		return "", false, sErr
	}
	if !fi.Mode().IsRegular() {
		return "", true, errors.New("target path is not a regular file")
	}
	h := sha256.New()
	if _, cErr := io.Copy(h, f); cErr != nil {
		return "", true, cErr
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

// resolveGitHeadSHABestEffort resolves the active Git commit SHA for workDir in pure Go
// without spawning subprocesses, traversing upward to locate `.git` (directory or gitfile).
func resolveGitHeadSHABestEffort(workDir string) string {
	abs, err := filepath.Abs(strings.TrimSpace(workDir))
	if err != nil {
		return ""
	}
	cur := abs
	var gitDir, commonDir string
	for {
		dotGit := filepath.Join(cur, ".git")
		fi, err := os.Stat(dotGit)
		if err == nil {
			if fi.IsDir() {
				gitDir = dotGit
				commonDir = dotGit
			} else if raw, rErr := os.ReadFile(dotGit); rErr == nil {
				line := strings.TrimSpace(string(raw))
				if strings.HasPrefix(line, "gitdir:") {
					target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
					if !filepath.IsAbs(target) {
						target = filepath.Join(cur, target)
					}
					gitDir = filepath.Clean(target)
					commonDir = gitDir
					if commRaw, cErr := os.ReadFile(filepath.Join(gitDir, "commondir")); cErr == nil {
						cd := strings.TrimSpace(string(commRaw))
						if !filepath.IsAbs(cd) {
							cd = filepath.Join(gitDir, cd)
						}
						commonDir = filepath.Clean(cd)
					}
				}
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
	if gitDir == "" {
		return ""
	}
	headRaw, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	headLine := strings.TrimSpace(string(headRaw))
	if !strings.HasPrefix(headLine, "ref:") {
		if len(headLine) == 40 {
			return strings.ToLower(headLine)
		}
		return ""
	}
	refRel := filepath.FromSlash(strings.TrimSpace(strings.TrimPrefix(headLine, "ref:")))
	for _, base := range []string{gitDir, commonDir} {
		if base == "" {
			continue
		}
		if refRaw, rErr := os.ReadFile(filepath.Join(base, refRel)); rErr == nil {
			if sha := strings.TrimSpace(string(refRaw)); len(sha) == 40 {
				return strings.ToLower(sha)
			}
		}
		if packed, pErr := os.Open(filepath.Join(base, "packed-refs")); pErr == nil {
			wantRef := filepath.ToSlash(refRel)
			sc := bufio.NewScanner(packed)
			for sc.Scan() {
				ln := strings.TrimSpace(sc.Text())
				if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "^") {
					continue
				}
				fields := strings.Fields(ln)
				if len(fields) >= 2 && fields[1] == wantRef && len(fields[0]) == 40 {
					_ = packed.Close()
					return strings.ToLower(fields[0])
				}
			}
			_ = packed.Close()
		}
	}
	return ""
}

// UpdateHumanCheckpointStatus marks an existing checkpoint resumed or dismissed.
func UpdateHumanCheckpointStatus(dir string, id string, status string, reply string, now time.Time) (HumanEscalationCheckpoint, error) {
	cp, filePath, err := LoadHumanCheckpoint(dir, id)
	if err != nil {
		return HumanEscalationCheckpoint{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cp.Status = status
	cp.ResumedAt = &now
	if strings.TrimSpace(reply) != "" {
		cp.OperatorReply = strings.TrimSpace(reply)
	}
	if err := writeCheckpointAtomic(filePath, cp); err != nil {
		return HumanEscalationCheckpoint{}, err
	}
	return cp, nil
}

// FormatResumedPrompt composes the User-Authored follow-up prompt when resuming cp.
func FormatResumedPrompt(cp HumanEscalationCheckpoint, operatorReply string) string {
	var buf strings.Builder
	buf.WriteString(strings.TrimSpace(cp.OriginalPrompt))
	buf.WriteString("\n\n### Operator Escalation Decision (User-Authored)\n")
	if strings.TrimSpace(cp.Question.Question) != "" {
		fmt.Fprintf(&buf, "Pending Question (%s): %s\n", cp.Trigger, strings.TrimSpace(cp.Question.Question))
	}
	if strings.TrimSpace(cp.FailureExcerpt) != "" {
		fmt.Fprintf(&buf, "Prior Diagnostic Context: %s\n", strings.TrimSpace(cp.FailureExcerpt))
	}
	fmt.Fprintf(&buf, "Operator Decision / Guidance: %s\n", strings.TrimSpace(operatorReply))
	buf.WriteString("Apply this operator decision directly in the workspace and verify before finishing.\n")
	return buf.String()
}

func writeCheckpointAtomic(filePath string, cp HumanEscalationCheckpoint) error {
	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return fmt.Errorf("encode human checkpoint: %w", err)
	}
	raw = append(raw, '\n')
	tmpFile, err := os.CreateTemp(filepath.Dir(filePath), "."+filepath.Base(filePath)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp human checkpoint: %w", err)
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write human checkpoint %q: %w", tmpPath, err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsync human checkpoint %q: %w", tmpPath, err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, filePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("commit human checkpoint %q: %w", filePath, err)
	}
	return nil
}

func (r *Router) savePausedCheckpointError(
	cart interface{ CapabilityTag() string },
	providerID string,
	model string,
	tier string,
	req RunRequest,
	trigger string,
	q agent.HumanQuestion,
	failureExcerpt string,
	workerOut string,
	priorHistory []providers.Message,
	modifiedFiles []string,
	parentExecID string,
) error {
	execMode := strings.TrimSpace(req.ExecutionModeLabel)
	if execMode == "" {
		if req.ShadowOverlay != nil {
			execMode = "shadow"
		} else {
			execMode = "apply"
		}
	}
	tag := req.CapabilityTag
	if cart != nil && strings.TrimSpace(cart.CapabilityTag()) != "" {
		tag = cart.CapabilityTag()
	}
	hist := priorHistory
	if len(hist) == 0 && len(req.PriorHistory) > 0 {
		hist = append([]providers.Message(nil), req.PriorHistory...)
	}
	pID := strings.TrimSpace(parentExecID)
	if pID == "" {
		pID = strings.TrimSpace(req.ParentExecutionID)
	}
	cp := HumanEscalationCheckpoint{
		Trigger:               trigger,
		CheckpointTTLSeconds:  req.CheckpointTTLSeconds,
		CapabilityTag:         tag,
		WorkDir:               req.WorkDir,
		OriginalPrompt:        req.effectiveRecipePrompt(),
		RecipeQuery:           req.effectiveRecipePrompt(),
		ProviderID:            providerID,
		Model:                 model,
		Tier:                  tier,
		ExecutionMode:         execMode,
		ShellMode:             req.ShellMode,
		ReviewMode:            req.ReviewModeLabel,
		RunVerification:       req.RunVerification,
		CaptureRecipe:         req.CaptureRecipe,
		BypassMeteredShield:   req.BypassMeteredShield,
		ForceProprietaryTaint: req.ForceProprietaryTaint,
		ParentExecutionID:     pID,
		Question:              q,
		FailureExcerpt:        trimRouterExcerpt(failureExcerpt, 800),
		WorkerOutput:          trimRouterExcerpt(workerOut, 1200),
		PriorHistory:          hist,
		ModifiedFiles:         append([]string(nil), modifiedFiles...),
		StagedOverlay:         SnapshotShadowOverlay(req.ShadowOverlay),
	}
	saved, path, err := SaveHumanCheckpoint(req.EscalationsDir, cp, r.nowFunc().UTC())
	if err != nil {
		return err
	}
	return &HumanEscalationPausedError{
		Checkpoint: saved,
		FilePath:   path,
	}
}

func (r *Router) handleBeforeFrontierGate(
	ctx context.Context,
	plan RoutePlan,
	req RunRequest,
	tier string,
	hints []providers.RecipeHint,
	hintIDs []string,
	attempts []AttemptSummary,
	parentExecID string,
	failureDiag string,
) (RunResult, bool, context.Context, error) {
	nextTarget := "frontier tier"
	if plan.MeteredShieldProvider != nil && plan.MeteredShieldProvider.ID != plan.SelectedProvider.ID {
		nextTarget = plan.MeteredShieldProvider.ID + " (metered)"
	} else if plan.EscalationProvider != nil {
		nextTarget = plan.EscalationProvider.ID + " (frontier)"
	}
	q := agent.HumanQuestion{
		Reason:         HumanTriggerBeforeFrontier,
		Question:       fmt.Sprintf("Local %s/%s failed verification; escalate to %s or supply a local fix hint?", plan.SelectedProvider.ID, plan.SelectedModel, nextTarget),
		Options:        []string{"Escalate to " + nextTarget, "Abort run"},
		Recommended:    "Escalate to " + nextTarget,
		ContextSummary: trimRouterExcerpt(failureDiag, 400),
	}
	resp, err := req.HumanEscalator(ctx, q)
	if err != nil {
		return RunResult{}, false, ctx, err
	}
	switch resp.Action {
	case agent.HumanActionAbort:
		return RunResult{}, false, ctx, agent.ErrHumanAborted
	case agent.HumanActionCheckpoint:
		var lastMods []string
		var lastOut string
		if len(attempts) > 0 {
			lastMods = attempts[len(attempts)-1].ModifiedFiles
			lastOut = attempts[len(attempts)-1].OutputText
		}
		pausedErr := r.savePausedCheckpointError(
			plan.Cartridge, plan.SelectedProvider.ID, plan.SelectedModel, tier, req,
			HumanTriggerBeforeFrontier, q, failureDiag, lastOut, req.PriorHistory, lastMods, parentExecID,
		)
		return RunResult{}, false, ctx, pausedErr
	case agent.HumanActionEscalate:
		sc, _ := providers.SeatContextFrom(ctx)
		sc.ExplicitOperatorEscalate = true
		return RunResult{Plan: plan, Attempts: attempts}, false, providers.WithSeatContext(ctx, sc), nil
	default:
		reply := strings.TrimSpace(resp.Reply)
		if strings.EqualFold(reply, "Escalate to "+nextTarget) {
			sc, _ := providers.SeatContextFrom(ctx)
			sc.ExplicitOperatorEscalate = true
			return RunResult{Plan: plan, Attempts: attempts}, false, providers.WithSeatContext(ctx, sc), nil
		}
		if strings.EqualFold(reply, "Abort run") {
			return RunResult{}, false, ctx, agent.ErrHumanAborted
		}
		// Run 1 clean-room User-Authored local retry (preserves ADR-001 trainable=true!).
		guidedReq := req
		guidedReq.RecipeQuery = req.effectiveRecipePrompt()
		guidedReq.Prompt = fmt.Sprintf(
			"%s\n\n### Operator Escalation Guidance (User-Authored)\n%s",
			strings.TrimSpace(req.Prompt), reply,
		)
		retryAtt, retryErr := r.executeAttempt(
			ctx, plan.Cartridge, plan.SelectedProvider, plan.SelectedModel, tier,
			guidedReq, hints, hintIDs, parentExecID, failureDiag,
		)
		if retryErr != nil {
			if IsTerminalHumanOutcome(retryErr) {
				return RunResult{}, false, ctx, retryErr
			}
			if retryAtt.Execution.ID != "" {
				attempts = append(attempts, retryAtt)
			}
			return RunResult{Plan: plan, Attempts: attempts}, false, ctx, nil
		}
		attempts = append(attempts, retryAtt)
		if !req.RunVerification || retryAtt.Verification.Status == provenance.VerifyPassed {
			return RunResult{
				Plan:     plan,
				Final:    retryAtt,
				Attempts: attempts,
			}, true, ctx, nil
		}
		return RunResult{Plan: plan, Final: retryAtt, Attempts: attempts}, false, ctx, nil
	}
}

func (r *Router) handleHumanTierExhaustion(
	ctx context.Context,
	plan RoutePlan,
	req RunRequest,
	hints []providers.RecipeHint,
	hintIDs []string,
	attempts []AttemptSummary,
	parentExecID string,
	failureDiag string,
	causeErr error,
) (RunResult, error) {
	q := agent.HumanQuestion{
		Reason:         HumanTriggerTierExhaustion,
		Question:       fmt.Sprintf("All permitted model tiers exhausted for %s; provide operator fix guidance for 1 guided retry or checkpoint?", plan.Cartridge.CapabilityTag()),
		ContextSummary: trimRouterExcerpt(failureDiag, 450),
	}
	resp, err := req.HumanEscalator(ctx, q)
	if err != nil {
		return RunResult{Plan: plan, Attempts: attempts}, err
	}
	var lastMods []string
	var lastOut string
	var finalAtt AttemptSummary
	if len(attempts) > 0 {
		finalAtt = attempts[len(attempts)-1]
		lastMods = finalAtt.ModifiedFiles
		lastOut = finalAtt.OutputText
	}
	switch resp.Action {
	case agent.HumanActionCheckpoint:
		pausedErr := r.savePausedCheckpointError(
			plan.Cartridge, plan.SelectedProvider.ID, plan.SelectedModel, normalizeTier(req.Tier), req,
			HumanTriggerTierExhaustion, q, failureDiag, lastOut, req.PriorHistory, lastMods, parentExecID,
		)
		return RunResult{Plan: plan, Final: finalAtt, Attempts: attempts}, pausedErr
	case agent.HumanActionAbort:
		if causeErr != nil {
			return RunResult{Plan: plan, Final: finalAtt, Attempts: attempts}, causeErr
		}
		return RunResult{Plan: plan, Final: finalAtt, Attempts: attempts}, agent.ErrHumanAborted
	default:
		reply := strings.TrimSpace(resp.Reply)
		if reply == "" {
			pausedErr := r.savePausedCheckpointError(
				plan.Cartridge, plan.SelectedProvider.ID, plan.SelectedModel, normalizeTier(req.Tier), req,
				HumanTriggerTierExhaustion, q, failureDiag, lastOut, req.PriorHistory, lastMods, parentExecID,
			)
			return RunResult{Plan: plan, Final: finalAtt, Attempts: attempts}, pausedErr
		}
		guidedReq := req
		guidedReq.RecipeQuery = req.effectiveRecipePrompt()
		guidedReq.Prompt = fmt.Sprintf(
			"%s\n\n### Operator Escalation Guidance (User-Authored)\n%s",
			strings.TrimSpace(req.Prompt), reply,
		)
		retryAtt, retryErr := r.executeAttempt(
			ctx, plan.Cartridge, plan.SelectedProvider, plan.SelectedModel, normalizeTier(req.Tier),
			guidedReq, hints, hintIDs, parentExecID, failureDiag,
		)
		if retryErr != nil {
			if retryAtt.Execution.ID != "" {
				attempts = append(attempts, retryAtt)
				finalAtt = retryAtt
			}
			return RunResult{Plan: plan, Final: finalAtt, Attempts: attempts}, retryErr
		}
		attempts = append(attempts, retryAtt)
		return RunResult{
			Plan:     plan,
			Final:    retryAtt,
			Attempts: attempts,
		}, nil
	}
}
