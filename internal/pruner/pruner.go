package pruner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/galtops/galt/internal/brand"
)

// Search backend labels recorded on Result.SearchBackend.
const (
	SearchBackendRipgrep = "ripgrep"
	SearchBackendPureGo  = "pure-go"
)

// Budget, safety, and scoring constants.
const (
	DefaultBudgetTokens = 8192
	MaxFileBytes        = 1 << 20 // 1 MiB per source file cap
	maxSubprocessBytes  = 512 * 1024
	subprocessTimeout   = 5 * time.Second
	subprocessWaitDelay = 2 * time.Second
	maxWorkspaceFiles   = 512

	// Strict priority hierarchy: ExplicitTargetFile > GitDiff > KeywordHitCount > Skeleton.
	scoreExplicitTargetBase = 1000
	scoreGitDiff            = 800
	scoreKeywordMatchBase   = 300
	scoreSkeletonBase       = 100
)

var (
	// ErrInvalidWorkDir is returned when Request.WorkDir is empty, nonexistent,
	// or does not resolve to a directory.
	ErrInvalidWorkDir = errors.New("pruner: valid work directory is required")

	// ErrPathEscapesWorkDir is returned by ResolveContainedPath when a candidate
	// path or symlink target resolves outside the canonical WorkDir root.
	ErrPathEscapesWorkDir = errors.New("pruner: path escapes workspace root")
)

// TokenEstimator estimates prompt token usage for text blocks.
// Callers may pass Galt's internal/tokenizer implementation directly; when nil,
// Prune falls back to DefaultEstimateTokens (~3.6 UTF-8 bytes per token).
type TokenEstimator interface {
	EstimateTokens(ctx context.Context, text string) int
}

// EstimatorFunc adapts an ordinary function to TokenEstimator.
type EstimatorFunc func(ctx context.Context, text string) int

// EstimateTokens invokes f(ctx, text), falling back to DefaultEstimateTokens when f is nil.
func (f EstimatorFunc) EstimateTokens(ctx context.Context, text string) int {
	if f == nil {
		return DefaultEstimateTokens(text)
	}
	return f(ctx, text)
}

// DefaultEstimateTokens implements the conservative ~3.6 UTF-8 bytes/token
// fallback (`ceil(len(text) / 3.6)`) used when no external TokenEstimator is wired.
func DefaultEstimateTokens(text string) int {
	if len(text) == 0 {
		return 0
	}
	return (len(text)*10 + 35) / 36
}

// SliceKind classifies how a ContextSlice was extracted.
type SliceKind string

const (
	SliceGitDiff     SliceKind = "git_diff"
	SliceSymbolMatch SliceKind = "symbol_match"
	SliceSkeleton    SliceKind = "skeleton"
	SliceExcerpt     SliceKind = "excerpt"
)

// Request specifies a deterministic workspace context-pruning operation.
type Request struct {
	WorkDir           string         `json:"work_dir"`
	Query             string         `json:"query,omitempty"`
	TargetFiles       []string       `json:"target_files,omitempty"`
	BudgetTokens      int            `json:"budget_tokens,omitempty"`
	DisableGitDiff    bool           `json:"disable_git_diff,omitempty"`
	ForcePureGoSearch bool           `json:"force_pure_go_search,omitempty"`
	Estimator         TokenEstimator `json:"-"`
}

// ContextSlice represents one ranked, token-counted context fragment packed into Result.
type ContextSlice struct {
	Path    string    `json:"path"`
	Kind    SliceKind `json:"kind"`
	Score   int       `json:"score"`
	Tokens  int       `json:"tokens"`
	Content string    `json:"content"`
}

// Result holds the packed slices, prompt-ready Markdown rendering, and scan telemetry.
type Result struct {
	Slices           []ContextSlice `json:"slices"`
	Rendered         string         `json:"rendered"`
	UsedTokens       int            `json:"used_tokens"`
	BudgetTokens     int            `json:"budget_tokens"`
	DroppedSlices    int            `json:"dropped_slices"`
	FilesScanned     int            `json:"files_scanned"`
	RawBytesRead     int64          `json:"raw_bytes_read"`
	SearchBackend    string         `json:"search_backend"`
	PatternsScrubbed int            `json:"patterns_scrubbed"`
	SecretsRedacted  int            `json:"secrets_redacted"`
}

// Pruner executes workspace pruning against an optional configured TokenEstimator.
type Pruner struct {
	Estimator TokenEstimator
}

// New constructs a Pruner backed by estimator (or DefaultEstimateTokens when nil).
func New(estimator TokenEstimator) *Pruner {
	return &Pruner{Estimator: estimator}
}

// Prune runs deterministic workspace context pruning with default estimator
// resolution (req.Estimator when non-nil, otherwise DefaultEstimateTokens).
func Prune(ctx context.Context, req Request) (Result, error) {
	return New(req.Estimator).Prune(ctx, req)
}

var ignoredDirNames = map[string]bool{
	".git":                                 true,
	"." + brand.AppName:                    true,
	".vagrant":                             true,
	".claude":                              true,
	".claude.json":                         true,
	".codex":                               true,
	".cursor":                              true,
	".gemini":                              true,
	"application_default_credentials.json": true,
	"node_modules":                         true,
	".venv":                                true,
	"venv":                                 true,
	"__pycache__":                          true,
	"vendor":                               true,
	"target":                               true,
	"bin":                                  true,
	"dist":                                 true,
	".terraform":                           true,
	".terragrunt-cache":                    true,
}

var queryStopWords = map[string]bool{
	"about": true, "after": true, "all": true, "also": true, "and": true,
	"any": true, "are": true, "can": true, "code": true, "could": true,
	"does": true, "ensure": true, "file": true, "files": true,
	"fix": true, "for": true, "from": true, "func": true, "function": true,
	"has": true, "have": true, "how": true, "implement": true, "into": true,
	"its": true, "make": true, "method": true, "more": true, "must": true,
	"new": true, "not": true, "only": true, "our": true, "out": true,
	"please": true, "refactor": true, "should": true, "some": true, "such": true,
	"than": true, "that": true, "the": true, "their": true, "them": true,
	"then": true, "there": true, "these": true, "this": true, "those": true,
	"through": true, "under": true, "update": true, "use": true, "using": true,
	"was": true, "were": true, "what": true, "when": true, "where": true,
	"which": true, "while": true, "with": true, "would": true,
}

// Prune discovers, skeletonizes, ranks, and packs relevant context within req.BudgetTokens.
func (p *Pruner) Prune(ctx context.Context, req Request) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	realRoot, err := CanonicalizeWorkDir(req.WorkDir)
	if err != nil {
		return Result{}, err
	}

	budget := req.BudgetTokens
	if budget <= 0 {
		budget = DefaultBudgetTokens
	}

	est := p.resolveEstimator(req.Estimator)
	keywords, keepSymbols := extractQueryTerms(req.Query)

	res := Result{
		BudgetTokens: budget,
	}

	loader := newWorkspaceFileLoader(realRoot)
	candidatesByReal := make(map[string]*fileCandidate)

	// 1. Resolve explicit TargetFiles first (strict symlink containment enforced;
	// fail closed on any lexical or symlink escape while allowing not-yet-created
	// target files whose existing ancestor directories reside inside realRoot).
	for _, rawTarget := range req.TargetFiles {
		if strings.TrimSpace(rawTarget) == "" {
			continue
		}
		relSlash, realPath, exists, err := ValidateContainedTargetPath(realRoot, rawTarget)
		if err != nil {
			return Result{}, fmt.Errorf("target_file %q: %w", rawTarget, err)
		}
		if !exists || hasIgnoredDirSegment(relSlash) || IsSensitiveCredentialPath(relSlash) {
			continue
		}
		data, ok := loader.loadRegularTextFile(realPath)
		if !ok {
			continue
		}
		cand := getOrCreateCandidate(candidatesByReal, realPath, relSlash, data)
		cand.explicitTarget = true
	}

	// 2. Collect uncommitted `git diff --unified=2 HEAD` when enabled.
	var diffText string
	if !req.DisableGitDiff {
		diffText = collectGitDiff(ctx, realRoot)
	}

	// 3. Locate keyword-matching files via ripgrep (when available and !ForcePureGoSearch)
	// or fall back to pure-Go WalkDir scanning.
	usedRipgrep := false
	if !req.ForcePureGoSearch {
		if rgPath, lookErr := exec.LookPath("rg"); lookErr == nil {
			rgRelPaths, rgOK := searchWithRipgrep(ctx, rgPath, realRoot, keywords)
			if rgOK {
				usedRipgrep = true
				for _, rawRel := range rgRelPaths {
					relSlash, realPath, err := ResolveContainedPath(realRoot, rawRel)
					if err != nil || hasIgnoredDirSegment(relSlash) || IsSensitiveCredentialPath(relSlash) {
						continue
					}
					data, ok := loader.loadRegularTextFile(realPath)
					if !ok {
						continue
					}
					cand := getOrCreateCandidate(candidatesByReal, realPath, relSlash, data)
					cand.rgMatched = true
				}
			}
		}
	}

	if usedRipgrep {
		res.SearchBackend = SearchBackendRipgrep
		// Discover remaining .go, .py, and .rs files for low-priority architectural
		// SliceSkeleton context when token budget permits.
		walkErr := walkWorkspaceFiles(ctx, realRoot, func(relSlash, realPath string) {
			if len(candidatesByReal) >= maxWorkspaceFiles || !isSkeletonizableCodeExt(relSlash) {
				return
			}
			if _, exists := candidatesByReal[realPath]; exists {
				return
			}
			data, ok := loader.loadRegularTextFile(realPath)
			if !ok {
				return
			}
			getOrCreateCandidate(candidatesByReal, realPath, relSlash, data)
		})
		if walkErr != nil {
			return Result{}, walkErr
		}
	} else {
		res.SearchBackend = SearchBackendPureGo
		walkErr := walkWorkspaceFiles(ctx, realRoot, func(relSlash, realPath string) {
			if len(candidatesByReal) >= maxWorkspaceFiles {
				return
			}
			if _, exists := candidatesByReal[realPath]; exists {
				return
			}
			data, ok := loader.loadRegularTextFile(realPath)
			if !ok {
				return
			}
			hits := countKeywordHits(data, keywords)
			if hits > 0 || isSkeletonizableCodeExt(relSlash) || len(keywords) == 0 {
				cand := getOrCreateCandidate(candidatesByReal, realPath, relSlash, data)
				cand.hitCount = hits
			}
		})
		if walkErr != nil {
			return Result{}, walkErr
		}
	}

	res.FilesScanned = loader.filesScanned
	res.RawBytesRead = loader.rawBytesRead

	// 4. Build and score candidate ContextSlices.
	var rawSlices []ContextSlice

	if strings.TrimSpace(diffText) != "" {
		rawSlices = append(rawSlices, ContextSlice{
			Path:    "git diff HEAD",
			Kind:    SliceGitDiff,
			Score:   scoreGitDiff,
			Content: strings.TrimRight(diffText, "\n") + "\n",
		})
	}

	for _, cand := range candidatesByReal {
		if cand.hitCount == 0 && len(keywords) > 0 {
			cand.hitCount = countKeywordHits(cand.data, keywords)
		}
		if cand.rgMatched && cand.hitCount == 0 {
			cand.hitCount = 1
		}

		fileKeep := expandSymbolMatches(cand.data, keepSymbols)
		content, kind := buildFileSliceContent(cand.relPath, cand.data, fileKeep, keywords, cand.hitCount)
		if strings.TrimSpace(content) == "" {
			continue
		}

		// Skip non-target, non-code files with zero keyword matches when a query was supplied.
		if !cand.explicitTarget && cand.hitCount == 0 && !isSkeletonizableCodeExt(cand.relPath) && len(keywords) > 0 {
			continue
		}

		score := computeSliceScore(cand.explicitTarget, cand.hitCount)
		rawSlices = append(rawSlices, ContextSlice{
			Path:    cand.relPath,
			Kind:    kind,
			Score:   score,
			Content: content,
		})
	}

	// Deterministic sort: Score DESC, then Kind priority, then Path ASC.
	sort.Slice(rawSlices, func(i, j int) bool {
		if rawSlices[i].Score != rawSlices[j].Score {
			return rawSlices[i].Score > rawSlices[j].Score
		}
		if rawSlices[i].Kind != rawSlices[j].Kind {
			return sliceKindOrder(rawSlices[i].Kind) < sliceKindOrder(rawSlices[j].Kind)
		}
		return rawSlices[i].Path < rawSlices[j].Path
	})

	// 4b. Deterministically scrub raw secrets, tokens, private keys, and raw
	// `/home/<user>` paths from every candidate slice before token packing so
	// zero secrets ever enter model prompts, terminal logs, or frontier escalations.
	totalRedacted := 0
	for i := range rawSlices {
		cleanContent, nRed := SanitizeContextText(rawSlices[i].Content)
		rawSlices[i].Content = cleanContent
		totalRedacted += nRed
	}

	// 5. Pack greedily within hard BudgetTokens, truncating an oversized git diff
	// (or oversized initial top slice) on line boundaries when needed.
	packed, rendered, usedTokens, dropped := packWithinBudget(ctx, rawSlices, budget, est)
	res.Slices = packed
	res.Rendered = rendered
	res.UsedTokens = usedTokens
	res.DroppedSlices = dropped
	res.PatternsScrubbed = totalRedacted
	res.SecretsRedacted = totalRedacted

	return res, nil
}

func (p *Pruner) resolveEstimator(override TokenEstimator) TokenEstimator {
	if override != nil {
		return override
	}
	if p != nil && p.Estimator != nil {
		return p.Estimator
	}
	return EstimatorFunc(func(_ context.Context, text string) int {
		return DefaultEstimateTokens(text)
	})
}

// CanonicalizeWorkDir resolves workDir to an existing, symlink-evaluated directory path.
func CanonicalizeWorkDir(workDir string) (string, error) {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return "", ErrInvalidWorkDir
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidWorkDir, err)
	}
	realPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidWorkDir, err)
	}
	info, err := os.Stat(realPath)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s is not a directory", ErrInvalidWorkDir, realPath)
	}
	return realPath, nil
}

// ValidateContainedTargetPath validates that candidate (existing or not-yet-created)
// resolves strictly inside realRoot after evaluating symlinks on the target or
// its deepest existing ancestor directory. Any lexical "../", broken symlink, or
// escaping symlink returns ErrPathEscapesWorkDir.
func ValidateContainedTargetPath(realRoot, candidate string) (relSlash string, realTarget string, exists bool, err error) {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", "", false, ErrPathEscapesWorkDir
	}

	var joined string
	if filepath.IsAbs(trimmed) {
		joined = filepath.Clean(trimmed)
	} else {
		joined = filepath.Join(realRoot, trimmed)
	}

	if joined == realRoot || !isWithinRoot(realRoot, joined) {
		return "", "", false, ErrPathEscapesWorkDir
	}

	if _, lstatErr := os.Lstat(joined); lstatErr == nil {
		evaluated, evalErr := filepath.EvalSymlinks(joined)
		if evalErr != nil {
			// Broken or circular symlink fails closed.
			return "", "", false, ErrPathEscapesWorkDir
		}
		if evaluated == realRoot || !isWithinRoot(realRoot, evaluated) {
			return "", "", false, ErrPathEscapesWorkDir
		}
		rel, relErr := filepath.Rel(realRoot, evaluated)
		if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", "", false, ErrPathEscapesWorkDir
		}
		return filepath.ToSlash(rel), evaluated, true, nil
	} else if !errors.Is(lstatErr, os.ErrNotExist) {
		return "", "", false, lstatErr
	}

	// Target does not exist yet: walk up to deepest existing ancestor and evaluate symlinks.
	cur := filepath.Dir(joined)
	for {
		if _, ancErr := os.Lstat(cur); ancErr == nil {
			realAnc, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil || !isWithinRoot(realRoot, realAnc) {
				return "", "", false, ErrPathEscapesWorkDir
			}
			suffix, relAncErr := filepath.Rel(cur, joined)
			if relAncErr != nil {
				return "", "", false, ErrPathEscapesWorkDir
			}
			projected := filepath.Join(realAnc, suffix)
			if projected == realRoot || !isWithinRoot(realRoot, projected) {
				return "", "", false, ErrPathEscapesWorkDir
			}
			rel, relErr := filepath.Rel(realRoot, projected)
			if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return "", "", false, ErrPathEscapesWorkDir
			}
			return filepath.ToSlash(rel), projected, false, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", "", false, ErrPathEscapesWorkDir
		}
		cur = parent
	}
}

// ResolveContainedPath resolves an existing candidate path relative to realRoot,
// evaluates all symlinks, and rejects any path that escapes realRoot with ErrPathEscapesWorkDir.
func ResolveContainedPath(realRoot, candidate string) (relSlash string, realTarget string, err error) {
	relSlash, realTarget, exists, err := ValidateContainedTargetPath(realRoot, candidate)
	if err != nil {
		return "", "", err
	}
	if !exists {
		return "", "", os.ErrNotExist
	}
	return relSlash, realTarget, nil
}

func isWithinRoot(realRoot, target string) bool {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func hasIgnoredDirSegment(relSlash string) bool {
	parts := strings.Split(filepath.ToSlash(relSlash), "/")
	for i := 0; i < len(parts)-1; i++ {
		if ignoredDirNames[parts[i]] {
			return true
		}
	}
	return len(parts) > 0 && ignoredDirNames[parts[len(parts)-1]]
}

type workspaceFileLoader struct {
	realRoot     string
	cache        map[string][]byte
	rejected     map[string]bool
	filesScanned int
	rawBytesRead int64
}

func newWorkspaceFileLoader(realRoot string) *workspaceFileLoader {
	return &workspaceFileLoader{
		realRoot: realRoot,
		cache:    make(map[string][]byte),
		rejected: make(map[string]bool),
	}
}

func (l *workspaceFileLoader) loadRegularTextFile(realPath string) ([]byte, bool) {
	if data, ok := l.cache[realPath]; ok {
		return data, true
	}
	if l.rejected[realPath] {
		return nil, false
	}
	if !isWithinRoot(l.realRoot, realPath) {
		l.rejected[realPath] = true
		return nil, false
	}

	info, err := os.Stat(realPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxFileBytes {
		l.rejected[realPath] = true
		return nil, false
	}

	f, err := os.Open(realPath)
	if err != nil {
		l.rejected[realPath] = true
		return nil, false
	}
	defer f.Close()

	var header [binaryCheckWindowBytes]byte
	nHead, readErr := f.Read(header[:])
	if nHead == 0 && readErr != nil {
		// Empty regular file is valid text (0 bytes), any other read error rejects.
		if info.Size() != 0 {
			l.rejected[realPath] = true
			return nil, false
		}
	}
	if bytes.IndexByte(header[:nHead], 0) >= 0 {
		l.rejected[realPath] = true
		return nil, false
	}

	l.filesScanned++
	if int64(nHead) == info.Size() {
		data := make([]byte, nHead)
		copy(data, header[:nHead])
		l.rawBytesRead += int64(len(data))
		l.cache[realPath] = data
		return data, true
	}

	var buf bytes.Buffer
	buf.Grow(int(info.Size()))
	buf.Write(header[:nHead])
	rem, copyErr := buf.ReadFrom(io.LimitReader(f, MaxFileBytes-int64(nHead)+1))
	if copyErr != nil || int64(nHead)+rem > MaxFileBytes {
		l.rejected[realPath] = true
		return nil, false
	}

	data := buf.Bytes()
	l.rawBytesRead += int64(len(data))
	l.cache[realPath] = data
	return data, true
}

type fileCandidate struct {
	realPath       string
	relPath        string
	data           []byte
	explicitTarget bool
	rgMatched      bool
	hitCount       int
}

func getOrCreateCandidate(m map[string]*fileCandidate, realPath, relPath string, data []byte) *fileCandidate {
	if existing, ok := m[realPath]; ok {
		return existing
	}
	c := &fileCandidate{
		realPath: realPath,
		relPath:  relPath,
		data:     data,
	}
	m[realPath] = c
	return c
}

func walkWorkspaceFiles(ctx context.Context, realRoot string, visit func(relSlash, realPath string)) error {
	return filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return nil
		}
		if path == realRoot {
			return nil
		}

		name := d.Name()
		if d.IsDir() {
			if ignoredDirNames[name] {
				return filepath.SkipDir
			}
			return nil
		}

		// Evaluate symlinks and reject any symlink resolving outside realRoot
		// or pointing to a directory (avoiding cycles and duplicate traversal).
		if d.Type()&os.ModeSymlink != 0 {
			if ignoredDirNames[name] {
				return nil
			}
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil || !isWithinRoot(realRoot, resolved) {
				return nil
			}
			st, err := os.Stat(resolved)
			if err != nil || !st.Mode().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(realRoot, resolved)
			if err != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			if hasIgnoredDirSegment(relSlash) || IsSensitiveCredentialPath(relSlash) {
				return nil
			}
			visit(relSlash, resolved)
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(realRoot, path)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if hasIgnoredDirSegment(relSlash) || IsSensitiveCredentialPath(relSlash) {
			return nil
		}
		visit(relSlash, path)
		return nil
	})
}

// extractQueryTerms parses req.Query into deduplicated lowercase search keywords
// (len >= 3) and exact/identifier symbol candidates for keeping matching function bodies.
func extractQueryTerms(query string) (keywords []string, keepSymbols map[string]bool) {
	keepSymbols = make(map[string]bool)
	if strings.TrimSpace(query) == "" {
		return nil, keepSymbols
	}

	rawTokens := scanIdentifierTokens(query)
	seenFiltered := make(map[string]bool)
	seenFallback := make(map[string]bool)
	var filtered []string
	var fallback []string

	for _, tok := range rawTokens {
		if len(tok) < 3 {
			continue
		}
		lower := strings.ToLower(tok)
		if !seenFallback[lower] {
			seenFallback[lower] = true
			fallback = append(fallback, lower)
		}
		if queryStopWords[lower] {
			continue
		}
		keepSymbols[tok] = true
		if !seenFiltered[lower] {
			seenFiltered[lower] = true
			filtered = append(filtered, lower)
		}
	}

	if len(filtered) > 0 {
		return filtered, keepSymbols
	}
	for _, fb := range fallback {
		keepSymbols[fb] = true
	}
	return fallback, keepSymbols
}

func scanIdentifierTokens(s string) []string {
	var tokens []string
	start := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isIdent := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'
		if isIdent {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			tokens = append(tokens, s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		tokens = append(tokens, s[start:])
	}
	return tokens
}

// expandSymbolMatches augments keepSymbols with identifiers found in data whose
// case-insensitive name matches a >=4-character query symbol, so a lowercase
// prompt like "fix tryacquire" still preserves `func TryAcquire`.
func expandSymbolMatches(data []byte, baseKeep map[string]bool) map[string]bool {
	if len(baseKeep) == 0 {
		return nil
	}
	lowerTargets := make(map[string]bool, len(baseKeep))
	out := make(map[string]bool, len(baseKeep)*2)
	for sym := range baseKeep {
		out[sym] = true
		if len(sym) >= 4 {
			lowerTargets[strings.ToLower(sym)] = true
		}
	}
	if len(lowerTargets) == 0 {
		return out
	}
	for _, tok := range scanIdentifierTokens(string(data)) {
		if len(tok) >= 4 && lowerTargets[strings.ToLower(tok)] {
			out[tok] = true
		}
	}
	return out
}

func countKeywordHits(data []byte, keywords []string) int {
	if len(keywords) == 0 || len(data) == 0 {
		return 0
	}
	lowerText := strings.ToLower(string(data))
	total := 0
	for _, kw := range keywords {
		if kw == "" {
			continue
		}
		hits := strings.Count(lowerText, kw)
		if hits > 0 {
			// Weight distinct keyword presence higher than a single repeated word.
			if hits > 10 {
				hits = 10
			}
			total += 2 + hits
		}
	}
	return total
}

func collectGitDiff(parentCtx context.Context, realRoot string) string {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return ""
	}

	// Always pass --relative and `-- .` so git scopes diff output strictly to
	// realRoot even when realRoot is a subdirectory inside a larger parent git repo.
	out, ok := runGitDiffCmd(parentCtx, gitPath, realRoot, "diff", "--unified=2", "--no-color", "--no-ext-diff", "--relative", "HEAD", "--", ".")
	if ok {
		return filterContainedGitDiff(realRoot, out)
	}
	// Fallback for newly initialized git repositories before their first commit.
	out, _ = runGitDiffCmd(parentCtx, gitPath, realRoot, "diff", "--unified=2", "--no-color", "--no-ext-diff", "--relative", "--", ".")
	return filterContainedGitDiff(realRoot, out)
}

// filterContainedGitDiff parses file-level `diff --git` sections and drops any
// section whose path escapes realRoot (e.g. via symlink) or enters an ignored dir.
func filterContainedGitDiff(realRoot, rawDiff string) string {
	if strings.TrimSpace(rawDiff) == "" {
		return ""
	}
	lines := strings.Split(rawDiff, "\n")
	var keptSections []string
	var cur []string
	curAllowed := false

	flush := func() {
		if len(cur) > 0 && curAllowed {
			keptSections = append(keptSections, strings.TrimRight(strings.Join(cur, "\n"), "\n"))
		}
		cur = nil
		curAllowed = false
	}

	for _, line := range lines {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			cur = append(cur, line)
			curAllowed = isContainedDiffHeader(realRoot, line)
			continue
		}
		if len(cur) > 0 {
			cur = append(cur, line)
		}
	}
	flush()

	if len(keptSections) == 0 {
		return ""
	}
	return strings.Join(keptSections, "\n") + "\n"
}

func isContainedDiffHeader(realRoot, headerLine string) bool {
	// Standard git --relative header: `diff --git a/<rel> b/<rel>`
	rest := strings.TrimSpace(strings.TrimPrefix(headerLine, "diff --git "))
	if rest == "" {
		return false
	}
	idx := strings.Index(rest, " b/")
	if idx <= 2 || !strings.HasPrefix(rest, "a/") {
		return false
	}
	aRel := strings.Trim(rest[2:idx], `"`)
	bRel := strings.Trim(rest[idx+3:], `"`)
	for _, cand := range []string{aRel, bRel} {
		if cand == "" || cand == "/dev/null" {
			continue
		}
		relSlash, _, _, err := ValidateContainedTargetPath(realRoot, cand)
		if err != nil || hasIgnoredDirSegment(relSlash) || IsSensitiveCredentialPath(relSlash) {
			return false
		}
	}
	return true
}

func runGitDiffCmd(parentCtx context.Context, gitPath, realRoot string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(parentCtx, subprocessTimeout)
	defer cancel()

	fullArgs := append([]string{"-C", realRoot}, args...)
	cmd := exec.CommandContext(ctx, gitPath, fullArgs...)
	cmd.WaitDelay = subprocessWaitDelay

	var stdout boundedBuffer
	stdout.max = maxSubprocessBytes
	cmd.Stdout = &stdout
	cmd.Stderr = nil

	if err := cmd.Run(); err != nil {
		return "", false
	}
	return stdout.String(), true
}

func searchWithRipgrep(parentCtx context.Context, rgPath, realRoot string, keywords []string) ([]string, bool) {
	ctx, cancel := context.WithTimeout(parentCtx, subprocessTimeout)
	defer cancel()

	args := []string{
		"--no-ignore-global",
		"--no-ignore-parent",
		"--no-messages",
		"--color=never",
		"--max-filesize", "1M",
	}
	// Deterministic sorted exclusion globs matching ignoredDirNames.
	ignored := make([]string, 0, len(ignoredDirNames))
	for dir := range ignoredDirNames {
		ignored = append(ignored, dir)
	}
	sort.Strings(ignored)
	for _, dir := range ignored {
		args = append(args, "--glob", "!"+dir)
	}

	if len(keywords) == 0 {
		args = append(args, "--files", "--", ".")
	} else {
		escaped := make([]string, 0, len(keywords))
		for _, kw := range keywords {
			escaped = append(escaped, regexp.QuoteMeta(kw))
		}
		pattern := "(?:" + strings.Join(escaped, "|") + ")"
		args = append(args, "--files-with-matches", "--ignore-case", "-e", pattern, "--", ".")
	}

	cmd := exec.CommandContext(ctx, rgPath, args...)
	cmd.Dir = realRoot
	cmd.WaitDelay = subprocessWaitDelay

	var stdout boundedBuffer
	stdout.max = maxSubprocessBytes
	cmd.Stdout = &stdout
	cmd.Stderr = nil

	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		// ripgrep exit status 1 means "completed cleanly with 0 matching files".
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return nil, true
		}
		return nil, false
	}

	raw := strings.TrimSpace(stdout.String())
	if raw == "" {
		return nil, true
	}
	lines := strings.Split(raw, "\n")
	var out []string
	for _, line := range lines {
		cleaned := strings.TrimSpace(strings.TrimPrefix(line, "./"))
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out, true
}

type boundedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if b.max <= 0 || b.buf.Len() >= b.max {
		b.truncated = true
		return origLen, nil
	}
	rem := b.max - b.buf.Len()
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.truncated = true
		return origLen, nil
	}
	b.buf.Write(p)
	return origLen, nil
}

func (b *boundedBuffer) String() string {
	s := b.buf.String()
	if b.truncated {
		if !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		s += "... [output truncated at 512 KiB]\n"
	}
	return s
}

func isSkeletonizableCodeExt(relPath string) bool {
	switch strings.ToLower(filepath.Ext(relPath)) {
	case ".go", ".py", ".rs":
		return true
	default:
		return false
	}
}

func buildFileSliceContent(relPath string, data []byte, keepSymbols map[string]bool, keywords []string, hitCount int) (string, SliceKind) {
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".go":
		skel, kept, fallback, err := skeletonizeGoDetail(data, keepSymbols)
		if err != nil {
			return "", SliceExcerpt
		}
		if fallback {
			return skel, SliceExcerpt
		}
		if kept > 0 || hitCount > 0 {
			return skel, SliceSymbolMatch
		}
		return skel, SliceSkeleton

	case ".py":
		skel, kept := skeletonizePythonDetail(data, keepSymbols)
		if kept > 0 || hitCount > 0 {
			return skel, SliceSymbolMatch
		}
		return skel, SliceSkeleton

	case ".rs":
		skel, kept := skeletonizeRustDetail(data, keepSymbols)
		if kept > 0 || hitCount > 0 {
			return skel, SliceSymbolMatch
		}
		return skel, SliceSkeleton

	default:
		return buildKeywordWindowExcerpt(data, keywords), SliceExcerpt
	}
}

func buildKeywordWindowExcerpt(data []byte, keywords []string) string {
	if len(keywords) == 0 {
		return buildHeadTailExcerpt(data, 50, 20)
	}
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(normalized, "\n"), "\n")
	if len(lines) <= 72 {
		return strings.TrimRight(normalized, "\n") + "\n"
	}

	keepLine := make([]bool, len(lines))
	matchedAny := false
	for idx, line := range lines {
		lower := strings.ToLower(line)
		for _, kw := range keywords {
			if kw != "" && strings.Contains(lower, kw) {
				matchedAny = true
				lo := idx - 4
				if lo < 0 {
					lo = 0
				}
				hi := idx + 4
				if hi >= len(lines) {
					hi = len(lines) - 1
				}
				for k := lo; k <= hi; k++ {
					keepLine[k] = true
				}
				break
			}
		}
	}
	if !matchedAny {
		return buildHeadTailExcerpt(data, 50, 20)
	}

	var out []string
	const maxExcerptLines = 80
	skipping := false
	for idx, line := range lines {
		if !keepLine[idx] {
			if !skipping && len(out) > 0 {
				out = append(out, "...")
				skipping = true
			}
			continue
		}
		skipping = false
		out = append(out, line)
		if len(out) >= maxExcerptLines {
			out = append(out, "...")
			break
		}
	}
	return strings.Join(out, "\n") + "\n"
}

func computeSliceScore(explicitTarget bool, hitCount int) int {
	if explicitTarget {
		bonus := hitCount * 10
		if bonus > 500 {
			bonus = 500
		}
		return scoreExplicitTargetBase + bonus
	}
	if hitCount > 0 {
		bonus := hitCount * 10
		if bonus > 450 {
			bonus = 450
		}
		return scoreKeywordMatchBase + bonus
	}
	return scoreSkeletonBase
}

func sliceKindOrder(k SliceKind) int {
	switch k {
	case SliceGitDiff:
		return 0
	case SliceSymbolMatch:
		return 1
	case SliceSkeleton:
		return 2
	default:
		return 3
	}
}

func packWithinBudget(ctx context.Context, candidates []ContextSlice, budget int, est TokenEstimator) ([]ContextSlice, string, int, int) {
	if len(candidates) == 0 || budget <= 0 {
		return nil, "", 0, len(candidates)
	}

	var packed []ContextSlice
	rendered := ""
	used := 0
	dropped := 0
	hasCodeSlice := false

	for _, cand := range candidates {
		// Prevent a massive multi-file git diff from starving out explicit symbol
		// matches and AST skeletons when budget >= 256 and other slices exist:
		// cap SliceGitDiff to at most 40% of the total budget, leaving >=60% for
		// query-matched functions and repository structure.
		sliceCeiling := budget
		if cand.Kind == SliceGitDiff && budget >= 256 && len(candidates) > 1 {
			diffCap := (budget * 40) / 100
			if used+diffCap < sliceCeiling {
				sliceCeiling = used + diffCap
			}
		}

		block := renderSliceMarkdown(cand.Path, cand.Kind, cand.Content)
		prospective := joinRendered(rendered, block)
		nextUsed := est.EstimateTokens(ctx, prospective)

		if nextUsed <= sliceCeiling {
			delta := nextUsed - used
			if delta <= 0 {
				delta = est.EstimateTokens(ctx, block)
			}
			cand.Tokens = delta
			packed = append(packed, cand)
			rendered = prospective
			used = nextUsed
			if cand.Kind != SliceGitDiff {
				hasCodeSlice = true
			}
			continue
		}

		// Truncate an oversized git diff (within sliceCeiling) or the highest-ranked
		// code slice when no code slice has packed yet on line boundaries so a large
		// matched function body still contributes its signature + leading lines.
		if cand.Kind == SliceGitDiff || !hasCodeSlice {
			truncContent, truncProspective, truncUsed, ok := truncateSliceToFit(ctx, rendered, cand, sliceCeiling, est)
			if ok {
				delta := truncUsed - used
				if delta <= 0 {
					delta = est.EstimateTokens(ctx, renderSliceMarkdown(cand.Path, cand.Kind, truncContent))
				}
				cand.Content = truncContent
				cand.Tokens = delta
				packed = append(packed, cand)
				rendered = truncProspective
				used = truncUsed
				if cand.Kind != SliceGitDiff {
					hasCodeSlice = true
				}
				continue
			}
		}

		dropped++
	}

	return packed, rendered, used, dropped
}

func truncateSliceToFit(ctx context.Context, currentRendered string, cand ContextSlice, budget int, est TokenEstimator) (string, string, int, bool) {
	trimmed := strings.TrimRight(cand.Content, "\n")
	lines := strings.Split(trimmed, "\n")
	if len(lines) == 0 {
		return "", "", 0, false
	}

	marker := "... [truncated to fit token budget]"
	if cand.Kind == SliceGitDiff {
		marker = "... [git diff truncated to fit token budget]"
	}

	buildCandidate := func(keepLines int) (string, string, int) {
		var b strings.Builder
		for i := 0; i < keepLines; i++ {
			b.WriteString(lines[i])
			b.WriteByte('\n')
		}
		b.WriteString(marker)
		b.WriteByte('\n')
		content := b.String()
		block := renderSliceMarkdown(cand.Path, cand.Kind, content)
		prospective := joinRendered(currentRendered, block)
		return content, prospective, est.EstimateTokens(ctx, prospective)
	}

	// Verify at least 1 line + truncation marker fits within budget.
	minContent, minProspective, minUsed := buildCandidate(1)
	if minUsed > budget {
		return "", "", 0, false
	}

	bestContent, bestProspective, bestUsed := minContent, minProspective, minUsed
	lo, hi := 1, len(lines)
	for lo <= hi {
		mid := (lo + hi) / 2
		c, p, u := buildCandidate(mid)
		if u <= budget {
			bestContent, bestProspective, bestUsed = c, p, u
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return bestContent, bestProspective, bestUsed, true
}

func joinRendered(existing, nextBlock string) string {
	if existing == "" {
		return nextBlock
	}
	return existing + "\n\n" + nextBlock
}

func renderSliceMarkdown(path string, kind SliceKind, content string) string {
	lang := fenceLangForSlice(path, kind)
	fence := markdownFenceFor(content)
	cleanContent := strings.TrimRight(content, "\n")
	return fmt.Sprintf("### `%s` [%s]\n%s%s\n%s\n%s", path, kind, fence, lang, cleanContent, fence)
}

func markdownFenceFor(content string) string {
	maxRun := 0
	run := 0
	for i := 0; i < len(content); i++ {
		if content[i] == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	if maxRun < 3 {
		return "```"
	}
	return strings.Repeat("`", maxRun+1)
}

func fenceLangForSlice(path string, kind SliceKind) string {
	if kind == SliceGitDiff {
		return "diff"
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".rs":
		return "rust"
	case ".toml":
		return "toml"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".sh", ".bash":
		return "bash"
	case ".sql":
		return "sql"
	case ".md":
		return "markdown"
	default:
		return "text"
	}
}
