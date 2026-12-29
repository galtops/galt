package pruner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const realisticGoSource = `// Package limiter implements token-bucket admission control and adaptive windowing.
package limiter

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

// DefaultRefillInterval bounds background token replenishment ticks.
const DefaultRefillInterval = 50 * time.Millisecond

// ErrRateLimited indicates the caller exceeded its configured burst budget.
var ErrRateLimited = errors.New("limiter: rate limit exceeded")

// Clock abstracts monotonic wall-clock reads for deterministic unit testing.
type Clock interface {
	Now() time.Time
}

// DurationAlias demonstrates type alias preservation in AST skeletons.
type DurationAlias = time.Duration

// BucketConfig configures capacity and sustained refill throughput.
type BucketConfig struct {
	Capacity   int64         ` + "`json:\"capacity\"`" + `
	RefillPerS float64       ` + "`json:\"refill_per_s\"`" + `
	BurstCap   int64         ` + "`json:\"burst_cap\"`" + `
	Window     DurationAlias ` + "`json:\"window\"`" + `
}

// TokenBucket enforces thread-safe token accounting per tenant key.
type TokenBucket struct {
	mu         sync.Mutex
	cfg        BucketConfig
	clock      Clock
	available  float64
	lastRefill time.Time
	admitted   uint64
	rejected   uint64
}

// NewTokenBucket validates cfg and initializes a full TokenBucket.
func NewTokenBucket(cfg BucketConfig, clock Clock) (*TokenBucket, error) {
	if cfg.Capacity <= 0 {
		return nil, fmt.Errorf("invalid capacity %d: must be positive", cfg.Capacity)
	}
	if cfg.RefillPerS <= 0 || math.IsNaN(cfg.RefillPerS) || math.IsInf(cfg.RefillPerS, 0) {
		return nil, fmt.Errorf("invalid refill rate %v: must be finite positive", cfg.RefillPerS)
	}
	if cfg.BurstCap < cfg.Capacity {
		cfg.BurstCap = cfg.Capacity
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.Window > 24*time.Hour {
		return nil, fmt.Errorf("window %s exceeds 24h maximum", cfg.Window)
	}
	now := time.Now().UTC()
	if clock != nil {
		now = clock.Now()
	}
	initialTokens := float64(cfg.Capacity)
	if initialTokens > float64(cfg.BurstCap) {
		initialTokens = float64(cfg.BurstCap)
	}
	return &TokenBucket{
		cfg:        cfg,
		clock:      clock,
		available:  initialTokens,
		lastRefill: now,
	}, nil
}

// TryAcquire attempts to consume cost tokens immediately without blocking.
func (b *TokenBucket) TryAcquire(cost int64) (bool, time.Duration) {
	if cost <= 0 {
		cost = 1
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.currentTimeLocked()
	b.refillLocked(now)

	needed := float64(cost)
	if needed > float64(b.cfg.BurstCap) {
		b.rejected++
		maxWait := float64(b.cfg.BurstCap) / b.cfg.RefillPerS
		return false, time.Duration(math.Ceil(maxWait * float64(time.Second)))
	}
	if b.available >= needed {
		b.available -= needed
		b.admitted++
		return true, 0
	}

	b.rejected++
	deficit := needed - b.available
	waitSeconds := deficit / b.cfg.RefillPerS
	waitDur := time.Duration(math.Ceil(waitSeconds * float64(time.Second)))
	if waitDur < time.Millisecond {
		waitDur = time.Millisecond
	}
	if waitDur > b.cfg.Window {
		waitDur = b.cfg.Window
	}
	return false, waitDur
}

// WaitAcquire blocks until cost tokens become available or ctx expires.
func (b *TokenBucket) WaitAcquire(ctx context.Context, cost int64) error {
	if ctx == nil {
		ctx = context.Background()
	}
	attempts := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, retryAfter := b.TryAcquire(cost)
		if ok {
			return nil
		}
		attempts++
		if attempts > 32 && retryAfter < 10*time.Millisecond {
			retryAfter = 10 * time.Millisecond
		}
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			if remaining := time.Until(deadline); remaining < retryAfter {
				return fmt.Errorf("%w: retry_after=%s exceeds deadline=%s", ErrRateLimited, retryAfter, remaining)
			}
		}
		timer := time.NewTimer(retryAfter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// SnapshotStats returns cumulative admitted, rejected, and current fill ratio.
func (b *TokenBucket) SnapshotStats() (admitted uint64, rejected uint64, ratio float64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.currentTimeLocked()
	b.refillLocked(now)
	if b.cfg.BurstCap > 0 {
		ratio = b.available / float64(b.cfg.BurstCap)
	}
	if math.IsNaN(ratio) || ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	return b.admitted, b.rejected, ratio
}

// Reconfigure updates capacity and refill parameters dynamically at runtime.
func (b *TokenBucket) Reconfigure(next BucketConfig) error {
	if next.Capacity <= 0 || next.RefillPerS <= 0 {
		return errors.New("limiter: invalid dynamic configuration")
	}
	if math.IsNaN(next.RefillPerS) || math.IsInf(next.RefillPerS, 0) {
		return errors.New("limiter: non-finite refill rate")
	}
	if next.BurstCap < next.Capacity {
		next.BurstCap = next.Capacity
	}
	if next.Window <= 0 {
		next.Window = b.cfg.Window
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.currentTimeLocked()
	b.refillLocked(now)
	prevBurst := float64(b.cfg.BurstCap)
	nextBurst := float64(next.BurstCap)
	if prevBurst > 0 && nextBurst > prevBurst {
		scale := nextBurst / prevBurst
		b.available = math.Min(nextBurst, b.available*scale)
	}
	b.cfg = next
	if b.available > nextBurst {
		b.available = nextBurst
	}
	return nil
}

func (b *TokenBucket) currentTimeLocked() time.Time {
	if b.clock != nil {
		t := b.clock.Now()
		if !t.IsZero() {
			return t
		}
	}
	return time.Now().UTC()
}

func (b *TokenBucket) refillLocked(now time.Time) {
	if b.lastRefill.IsZero() {
		b.lastRefill = now
		return
	}
	if now.Before(b.lastRefill) {
		return
	}
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed <= 0 {
		return
	}
	delta := elapsed * b.cfg.RefillPerS
	if math.IsNaN(delta) || delta <= 0 {
		return
	}
	b.available += delta
	maxCap := float64(b.cfg.BurstCap)
	if b.available > maxCap {
		b.available = maxCap
	}
	b.lastRefill = now
}

// FormatDiagnostic renders a human-readable summary of bucket utilization.
func FormatDiagnostic(tenant string, b *TokenBucket) string {
	cleanTenant := tenant
	if cleanTenant == "" {
		cleanTenant = "anonymous"
	}
	if b == nil {
		return fmt.Sprintf("tenant=%s status=UNINITIALIZED fill=0.0%% admitted=0 rejected=0 drop=0.00%%", cleanTenant)
	}
	adm, rej, ratio := b.SnapshotStats()
	total := adm + rej
	dropPct := 0.0
	if total > 0 {
		dropPct = (float64(rej) / float64(total)) * 100.0
	}
	status := "HEALTHY"
	switch {
	case dropPct > 60.0:
		status = "SATURATED"
	case dropPct > 25.0:
		status = "DEGRADED"
	case ratio < 0.15 && total > 100:
		status = "LOW_HEADROOM"
	}
	return fmt.Sprintf("tenant=%s status=%s fill=%.1f%% admitted=%d rejected=%d drop=%.2f%%",
		cleanTenant, status, ratio*100.0, adm, rej, dropPct)
}
`

func TestSkeletonizeGoReductionAndKeptBodies(t *testing.T) {
	src := []byte(realisticGoSource)
	skel, err := SkeletonizeGo(src, nil)
	if err != nil {
		t.Fatalf("SkeletonizeGo returned unexpected error: %v", err)
	}

	rawBytes := len(src)
	skelBytes := len(skel)
	byteReduction := 1.0 - float64(skelBytes)/float64(rawBytes)

	rawTokens := DefaultEstimateTokens(string(src))
	skelTokens := DefaultEstimateTokens(skel)
	tokenReduction := 1.0 - float64(skelTokens)/float64(rawTokens)

	t.Logf("Go skeleton reduction: bytes %d -> %d (%.1f%%), tokens %d -> %d (%.1f%%)",
		rawBytes, skelBytes, byteReduction*100, rawTokens, skelTokens, tokenReduction*100)

	if byteReduction <= 0.65 || tokenReduction <= 0.65 {
		t.Fatalf("expected >65%% byte & token reduction, got byte=%.2f%% token=%.2f%%\nSkeleton:\n%s",
			byteReduction*100, tokenReduction*100, skel)
	}

	// Verify package, imports, const, var, struct, interface, alias, doc comments,
	// and signatures remain intact while bodies are replaced with `{ /* ... */ }`.
	mustContain := []string{
		"package limiter",
		`"context"`,
		"const DefaultRefillInterval",
		"var ErrRateLimited",
		"type Clock interface",
		"type DurationAlias = time.Duration",
		"type BucketConfig struct",
		"// TryAcquire attempts to consume cost tokens immediately without blocking.",
		"func (b *TokenBucket) TryAcquire(cost int64) (bool, time.Duration) { /* ... */ }",
		"func NewTokenBucket(cfg BucketConfig, clock Clock) (*TokenBucket, error) { /* ... */ }",
	}
	for _, needle := range mustContain {
		if !strings.Contains(skel, needle) {
			t.Errorf("expected skeleton to contain %q, got:\n%s", needle, skel)
		}
	}
	if strings.Contains(skel, "deficit := needed - b.available") {
		t.Errorf("expected TryAcquire body to be elided when keepBodies is nil")
	}

	// Verify keeping a specific function body preserves it verbatim while eliding others.
	withKept, err := SkeletonizeGo(src, map[string]bool{"TryAcquire": true})
	if err != nil {
		t.Fatalf("SkeletonizeGo with keepBodies failed: %v", err)
	}
	if !strings.Contains(withKept, "deficit := needed - b.available") {
		t.Errorf("expected TryAcquire body to be preserved when keepBodies[TryAcquire]=true")
	}
	if strings.Contains(withKept, "timer := time.NewTimer(retryAfter)") {
		t.Errorf("expected WaitAcquire body to remain elided")
	}
}

func TestSkeletonizeGoBrokenSyntaxGracefulFallback(t *testing.T) {
	var broken strings.Builder
	broken.WriteString("package wip\n\nimport \"fmt\"\n\n")
	for i := 0; i < 90; i++ {
		fmt.Fprintf(&broken, "// line %d of work-in-progress file\nvar item%d = %d\n", i, i, i)
	}
	// Introduce deliberate WIP syntax error mid-edit.
	broken.WriteString("\nfunc HalfWritten(ctx context.Context, x int) (\n    fmt.Println(\"unclosed signature\"\n")

	out, err := SkeletonizeGo([]byte(broken.String()), nil)
	if err != nil {
		t.Fatalf("expected graceful fallback without error on broken Go syntax, got err=%v", err)
	}
	if !strings.Contains(out, "package wip") {
		t.Errorf("expected head of broken file in fallback excerpt, got:\n%s", out)
	}
	if !strings.Contains(out, "[omitted ") {
		t.Errorf("expected line-bounded omission marker in large broken Go excerpt, got:\n%s", out)
	}
	if !strings.Contains(out, "unclosed signature") {
		t.Errorf("expected tail of broken file in fallback excerpt, got:\n%s", out)
	}
}

func TestSkeletonizePythonMultiLineAsyncTypedAndDocstrings(t *testing.T) {
	pySrc := `"""Async batch ingestion pipeline for clean-room recipe telemetry."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Sequence,
)

DEFAULT_BATCH_LIMIT: int = 128


@dataclass(frozen=True)
class IngestRecord:
    """Immutable record validated prior to persistence."""

    record_id: str
    payload_bytes: int


class BatchProcessor:
    """Coordinates bounded async workers over IngestRecord streams."""

    def __init__(self, concurrency: int = 4) -> None:
        self.concurrency = max(1, concurrency)
        self._closed = False

    @staticmethod
    async def transform_batch(
        records: Sequence[IngestRecord],
        *,
        max_tokens: int = 4096,
        on_drop: Callable[[str], None] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Transform validated records into prompt-ready dicts.

        Preserves deterministic ordering across concurrent shards.
        """
        sql_probe = """
SELECT record_id, payload_bytes
FROM staging_records
WHERE trainable = 1
"""
        accepted: list[dict[str, Any]] = []
        used = 0
        for rec in records:
            est = (rec.payload_bytes * 10 + 35) // 36
            if used + est > max_tokens:
                if on_drop is not None:
                    on_drop(rec.record_id)
                continue
            accepted.append({"id": rec.record_id, "sql": sql_probe})
            used += est
        await asyncio.sleep(0)
        return accepted, used


async def flush_metrics(endpoint: str, counts: dict[str, int]) -> bool:
    """Publish aggregated batch counters."""
    if not endpoint.startswith("https://"):
        raise ValueError("TLS required")
    total = sum(counts.values())
    return total >= 0
`

	skel := SkeletonizePython([]byte(pySrc), map[string]bool{"flush_metrics": true})

	mustContain := []string{
		`"""Async batch ingestion pipeline for clean-room recipe telemetry."""`,
		"from typing import (",
		"DEFAULT_BATCH_LIMIT: int = 128",
		"@dataclass(frozen=True)",
		"class IngestRecord:",
		`"""Immutable record validated prior to persistence."""`,
		"record_id: str",
		"class BatchProcessor:",
		"async def transform_batch(",
		") -> tuple[list[dict[str, Any]], int]:",
		"Preserves deterministic ordering across concurrent shards.",
		"        ...",
		// Kept symbol flush_metrics retains its full body:
		`if not endpoint.startswith("https://"):`,
		"total = sum(counts.values())",
	}
	for _, needle := range mustContain {
		if !strings.Contains(skel, needle) {
			t.Errorf("Python skeleton missing %q:\n%s", needle, skel)
		}
	}

	mustElide := []string{
		"SELECT record_id, payload_bytes",
		"self._closed = False",
		"await asyncio.sleep(0)",
	}
	for _, forbidden := range mustElide {
		if strings.Contains(skel, forbidden) {
			t.Errorf("Python skeleton leaked elided body fragment %q:\n%s", forbidden, skel)
		}
	}
}

func TestSkeletonizeRustStringBracesLifetimesAndImpls(t *testing.T) {
	rustSrc := `//! Clean-room frame decoder with strict brace-in-string lexical resilience.

use std::collections::HashMap;
use std::fmt;

/// Maximum wire frame payload in bytes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Decoded frame metadata and zero-copy slice borrow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Logical channel identifier.
    pub channel: &'a str,
    pub seq: u64,
}

/// FrameCodec defines stateless wire framing hooks.
pub trait FrameCodec {
    /// Return canonical codec wire identifier.
    fn codec_name(&self) -> &'static str;

    /// Validate header magic with a default fallback implementation.
    fn verify_magic(&self, buf: &[u8]) -> bool {
        let debug_hint = "unbalanced opening braces {{{ inside string literal";
        !buf.is_empty() && !debug_hint.is_empty()
    }
}

impl<'a> Frame<'a> {
    /// Construct a new borrowed Frame after checking channel syntax.
    pub fn new(channel: &'a str, seq: u64) -> Result<Self, String> {
        /* Nested comment with tricky braces: /* { { */ } */
        let raw_json = r#"{"unbalanced_open": "{{{", "quote": "\""}"#;
        let open_brace_char = '{';
        let quote_char = '"';
        if channel.is_empty() || channel.contains(open_brace_char) || channel.contains(quote_char) {
            return Err(format!("invalid channel {{}} against schema {}", raw_json));
        }
        Ok(Self { channel, seq })
    }

    /// Format frame summary with a custom mapper closure.
    pub fn map_seq<F: Fn(u64) -> u64>(&self, f: F) -> u64 {
        let mapped = f(self.seq);
        mapped.saturating_add(1)
    }
}

impl<'a> fmt::Display for Frame<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.channel, self.seq)
    }
}
`

	skel := SkeletonizeRust([]byte(rustSrc), map[string]bool{"map_seq": true})

	mustContain := []string{
		"//! Clean-room frame decoder",
		"pub const MAX_FRAME_BYTES: usize = 64 * 1024;",
		"#[derive(Debug, Clone, PartialEq, Eq)]",
		"pub struct Frame<'a> {",
		"pub channel: &'a str,",
		"pub trait FrameCodec {",
		"fn codec_name(&self) -> &'static str;",
		"fn verify_magic(&self, buf: &[u8]) -> bool { /* ... */ }",
		"impl<'a> Frame<'a> {",
		"/// Construct a new borrowed Frame after checking channel syntax.",
		"pub fn new(channel: &'a str, seq: u64) -> Result<Self, String> { /* ... */ }",
		// Kept method map_seq retains its body:
		"pub fn map_seq<F: Fn(u64) -> u64>(&self, f: F) -> u64 {",
		"mapped.saturating_add(1)",
		// Display::fmt elided cleanly without losing closing impl brace:
		"fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { /* ... */ }",
	}
	for _, needle := range mustContain {
		if !strings.Contains(skel, needle) {
			t.Errorf("Rust skeleton missing %q:\n%s", needle, skel)
		}
	}

	mustElide := []string{
		"unbalanced_open",
		"open_brace_char",
		"unbalanced opening braces",
		`write!(f, "{}#{}"`,
	}
	for _, forbidden := range mustElide {
		if strings.Contains(skel, forbidden) {
			t.Errorf("Rust skeleton leaked elided body fragment %q:\n%s", forbidden, skel)
		}
	}
}

func TestPruneEndToEndPipelineContainmentAndBudgets(t *testing.T) {
	parentDir := t.TempDir()
	workDir := filepath.Join(parentDir, "repo")
	outsideDir := filepath.Join(parentDir, "outside_secrets")

	if err := os.MkdirAll(filepath.Join(workDir, "internal", "auth"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "crates", "signer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Secret file outside workDir + escaping symlink inside workDir.
	outsideSecret := filepath.Join(outsideDir, "secret.go")
	if err := os.WriteFile(outsideSecret, []byte(`package secret
// VerifyHmacSignature leaked outside workspace root!
const MasterKey = "TOP_SECRET_DO_NOT_READ"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	escapingSymlink := filepath.Join(workDir, "internal", "auth", "escaped_link.go")
	if err := os.Symlink(outsideSecret, escapingSymlink); err != nil {
		t.Fatal(err)
	}

	// 2. Binary file containing NUL bytes AND the query keyword.
	binaryPath := filepath.Join(workDir, "internal", "auth", "fixture.bin")
	binaryPayload := append([]byte{0x89, 'P', 'N', 'G', 0x00, 0x0d, 0x0a}, []byte("VerifyHmacSignature BINARY_SENTINEL")...)
	if err := os.WriteFile(binaryPath, binaryPayload, 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Ignored directory file containing the query keyword.
	ignoredFile := filepath.Join(workDir, "node_modules", "pkg", "index.go")
	if err := os.WriteFile(ignoredFile, []byte("package pkg\n// VerifyHmacSignature NODE_MODULES_SENTINEL\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. Legitimate Go, Python, and Rust source files in the workspace.
	goAuthPath := filepath.Join(workDir, "internal", "auth", "hmac.go")
	initialGoAuth := `package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// ErrInvalidSignature reports HMAC verification failure.
var ErrInvalidSignature = errors.New("auth: invalid hmac signature")

// VerifyHmacSignature validates payload MAC in constant time.
func VerifyHmacSignature(key, payload, expectedMAC []byte) error {
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	computed := mac.Sum(nil)
	if !hmac.Equal(computed, expectedMAC) {
		return ErrInvalidSignature
	}
	return nil
}

// RotateSigningKey derives a subkey for key rotation windows.
func RotateSigningKey(master []byte, epoch uint64) []byte {
	h := sha256.New()
	h.Write(master)
	buf := make([]byte, 8)
	buf[0] = byte(epoch >> 56)
	h.Write(buf)
	return h.Sum(nil)
}
`
	if err := os.WriteFile(goAuthPath, []byte(initialGoAuth), 0o644); err != nil {
		t.Fatal(err)
	}

	pyWorkerPath := filepath.Join(workDir, "scripts", "audit_worker.py")
	pyWorkerSrc := `"""Audit log verifier for signed webhook batches."""

import hmac
import hashlib


async def verify_webhook_batch(
    secret: bytes,
    records: list[bytes],
) -> int:
    """Verify HMAC digests for an incoming batch."""
    valid = 0
    for item in records:
        digest = hmac.new(secret, item, hashlib.sha256).digest()
        if len(digest) == 32:
            valid += 1
    return valid


def unrelated_cleanup(tmp_dir: str) -> None:
    """Purge stale temporary audit shards."""
    target = tmp_dir.strip()
    if not target:
        raise ValueError("empty dir")
`
	if err := os.WriteFile(pyWorkerPath, []byte(pyWorkerSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	rsSignerPath := filepath.Join(workDir, "crates", "signer", "lib.rs")
	rsSignerSrc := `//! Rust Ed25519/HMAC frame envelope helpers.

/// Envelope header carrying key ID and signature bytes.
pub struct SignedEnvelope {
    pub key_id: String,
    pub mac: Vec<u8>,
}

impl SignedEnvelope {
    /// Encode envelope to wire bytes.
    pub fn encode_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.key_id.len() + self.mac.len() + 4);
        let fmt_brace = "{wire_envelope}";
        if !fmt_brace.is_empty() {
            out.extend_from_slice(self.key_id.as_bytes());
            out.extend_from_slice(&self.mac);
        }
        out
    }
}
`
	if err := os.WriteFile(rsSignerPath, []byte(rsSignerSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 5. Initialize git repo, commit baseline, then introduce an uncommitted edit.
	runGitOrFail(t, workDir, "init")
	runGitOrFail(t, workDir, "config", "user.email", "galt-test@example.com")
	runGitOrFail(t, workDir, "config", "user.name", "Galt Test")
	runGitOrFail(t, workDir, "add", "internal/auth/hmac.go", "scripts/audit_worker.py", "crates/signer/lib.rs")
	runGitOrFail(t, workDir, "commit", "-m", "initial baseline")

	modifiedGoAuth := strings.Replace(
		initialGoAuth,
		"mac := hmac.New(sha256.New, key)",
		"if len(key) == 0 {\n\t\treturn ErrInvalidSignature\n\t}\n\tmac := hmac.New(sha256.New, key)",
		1,
	)
	if err := os.WriteFile(goAuthPath, []byte(modifiedGoAuth), 0o644); err != nil {
		t.Fatal(err)
	}

	// Direct containment verification on escaping symlink & traversal paths.
	realRoot, err := CanonicalizeWorkDir(workDir)
	if err != nil {
		t.Fatalf("canonicalizeWorkDir: %v", err)
	}
	if _, _, err := ResolveContainedPath(realRoot, "internal/auth/escaped_link.go"); !errors.Is(err, ErrPathEscapesWorkDir) {
		t.Fatalf("expected ErrPathEscapesWorkDir for escaping symlink, got %v", err)
	}
	if _, _, err := ResolveContainedPath(realRoot, "../outside_secrets/secret.go"); !errors.Is(err, ErrPathEscapesWorkDir) {
		t.Fatalf("expected ErrPathEscapesWorkDir for parent traversal, got %v", err)
	}

	// Run full Prune pipeline under both pure-Go search and default search (ripgrep when available).
	_, rgInstalledErr := exec.LookPath("rg")
	modes := []struct {
		name        string
		forcePureGo bool
		wantBackend string
	}{
		{name: "pure-go", forcePureGo: true, wantBackend: SearchBackendPureGo},
		{
			name:        "default",
			forcePureGo: false,
			wantBackend: func() string {
				if rgInstalledErr == nil {
					return SearchBackendRipgrep
				}
				return SearchBackendPureGo
			}(),
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			// Explicit escaping symlink in TargetFiles MUST fail closed.
			_, escErr := Prune(context.Background(), Request{
				WorkDir:           workDir,
				TargetFiles:       []string{"crates/signer/lib.rs", "internal/auth/escaped_link.go"},
				ForcePureGoSearch: tc.forcePureGo,
			})
			if !errors.Is(escErr, ErrPathEscapesWorkDir) {
				t.Fatalf("expected ErrPathEscapesWorkDir on escaping TargetFiles entry, got %v", escErr)
			}

			res, err := Prune(context.Background(), Request{
				WorkDir:           workDir,
				Query:             "Check VerifyHmacSignature and verify_webhook_batch empty key handling",
				TargetFiles:       []string{"crates/signer/lib.rs"},
				BudgetTokens:      4096,
				ForcePureGoSearch: tc.forcePureGo,
			})
			if err != nil {
				t.Fatalf("Prune(%s) error: %v", tc.name, err)
			}
			if res.SearchBackend != tc.wantBackend {
				t.Fatalf("SearchBackend = %q, want %q", res.SearchBackend, tc.wantBackend)
			}
			if res.UsedTokens <= 0 || res.UsedTokens > res.BudgetTokens {
				t.Fatalf("UsedTokens = %d out of bounds (budget=%d)", res.UsedTokens, res.BudgetTokens)
			}
			if estUsed := DefaultEstimateTokens(res.Rendered); estUsed != res.UsedTokens {
				t.Fatalf("UsedTokens=%d mismatches estimator(Rendered)=%d", res.UsedTokens, estUsed)
			}

			// Security & hygiene checks: escaping symlink, binary file, and node_modules must never leak.
			for _, forbidden := range []string{"TOP_SECRET_DO_NOT_READ", "BINARY_SENTINEL", "NODE_MODULES_SENTINEL", "escaped_link.go"} {
				if strings.Contains(res.Rendered, forbidden) {
					t.Fatalf("Rendered leaked forbidden content %q:\n%s", forbidden, res.Rendered)
				}
			}

			// Priority ordering check:
			// Slice 0: ExplicitTargetFile ("crates/signer/lib.rs", score >= 1000)
			// Slice 1: GitDiff ("git diff HEAD", score == 800)
			// Slice 2+: KeywordHitCount matches ("internal/auth/hmac.go", "scripts/audit_worker.py")
			if len(res.Slices) < 4 {
				t.Fatalf("expected at least 4 slices (target rs, git diff, go, py), got %d: %+v", len(res.Slices), res.Slices)
			}
			if res.Slices[0].Path != "crates/signer/lib.rs" {
				t.Errorf("Slices[0].Path = %q, want explicit target crates/signer/lib.rs", res.Slices[0].Path)
			}
			if res.Slices[1].Kind != SliceGitDiff {
				t.Errorf("Slices[1].Kind = %q, want %q", res.Slices[1].Kind, SliceGitDiff)
			}
			if !strings.Contains(res.Slices[1].Content, "+	if len(key) == 0 {") {
				t.Errorf("git diff slice missing uncommitted hunk:\n%s", res.Slices[1].Content)
			}

			// Verify VerifyHmacSignature and verify_webhook_batch kept their bodies while
			// unreferenced sibling functions (RotateSigningKey, unrelated_cleanup, encode_wire) were elided!
			if !strings.Contains(res.Rendered, "hmac.Equal(computed, expectedMAC)") {
				t.Errorf("expected matched Go symbol VerifyHmacSignature body preserved:\n%s", res.Rendered)
			}
			if strings.Contains(res.Rendered, "epoch >> 56") {
				t.Errorf("expected unreferenced Go symbol RotateSigningKey body elided:\n%s", res.Rendered)
			}
			if !strings.Contains(res.Rendered, "hashlib.sha256") {
				t.Errorf("expected matched Python symbol verify_webhook_batch body preserved:\n%s", res.Rendered)
			}
			if strings.Contains(res.Rendered, `raise ValueError("empty dir")`) {
				t.Errorf("expected unreferenced Python symbol unrelated_cleanup body elided:\n%s", res.Rendered)
			}
			if strings.Contains(res.Rendered, "{wire_envelope}") {
				t.Errorf("expected unreferenced Rust method encode_wire body elided:\n%s", res.Rendered)
			}
		})
	}

	// 6. Strict BudgetTokens enforcement & oversized git diff truncation under a tight custom estimator.
	wordEstimator := EstimatorFunc(func(_ context.Context, text string) int {
		// Deterministic ~4 bytes/token synthetic estimator.
		if len(text) == 0 {
			return 0
		}
		return (len(text) + 3) / 4
	})
	p := New(wordEstimator)

	for _, tightBudget := range []int{90, 180, 320} {
		res, err := p.Prune(context.Background(), Request{
			WorkDir:           workDir,
			Query:             "VerifyHmacSignature verify_webhook_batch",
			BudgetTokens:      tightBudget,
			ForcePureGoSearch: true,
		})
		if err != nil {
			t.Fatalf("Prune(budget=%d) failed: %v", tightBudget, err)
		}
		if res.UsedTokens > res.BudgetTokens {
			t.Fatalf("budget exceeded: UsedTokens=%d > BudgetTokens=%d", res.UsedTokens, res.BudgetTokens)
		}
		if actual := wordEstimator.EstimateTokens(context.Background(), res.Rendered); actual > tightBudget {
			t.Fatalf("actual estimator tokens=%d > tightBudget=%d", actual, tightBudget)
		}
		if res.DroppedSlices == 0 {
			t.Errorf("expected DroppedSlices > 0 under tightBudget=%d", tightBudget)
		}
	}

	// 7. Concurrent invocations on shared *Pruner instance (verified with `go test -race`).
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			r, err := p.Prune(context.Background(), Request{
				WorkDir:           workDir,
				Query:             "VerifyHmacSignature",
				BudgetTokens:      600,
				ForcePureGoSearch: id%2 == 0,
			})
			if err != nil {
				t.Errorf("concurrent Prune(%d) error: %v", id, err)
				return
			}
			if r.UsedTokens > r.BudgetTokens {
				t.Errorf("concurrent Prune(%d) exceeded budget: %d > %d", id, r.UsedTokens, r.BudgetTokens)
			}
		}(g)
	}
	wg.Wait()
}

func TestSkeletonizeGoDogfoodSelf(t *testing.T) {
	src, err := os.ReadFile("pruner.go")
	if err != nil {
		t.Fatalf("read pruner.go: %v", err)
	}
	skel, err := SkeletonizeGo(src, nil)
	if err != nil {
		t.Fatalf("SkeletonizeGo(pruner.go): %v", err)
	}
	byteReduction := 1.0 - float64(len(skel))/float64(len(src))
	tokReduction := 1.0 - float64(DefaultEstimateTokens(skel))/float64(DefaultEstimateTokens(string(src)))
	t.Logf("pruner.go dogfood reduction: bytes %d -> %d (%.1f%%), tokens %d -> %d (%.1f%%)",
		len(src), len(skel), byteReduction*100, DefaultEstimateTokens(string(src)), DefaultEstimateTokens(skel), tokReduction*100)
	if byteReduction <= 0.65 || tokReduction <= 0.65 {
		t.Fatalf("expected >65%% reduction on pruner.go, got byte=%.1f%% token=%.1f%%", byteReduction*100, tokReduction*100)
	}
	for _, want := range []string{"type TokenEstimator interface", "type Request struct", "type Result struct", "func (p *Pruner) Prune("} {
		if !strings.Contains(skel, want) {
			t.Errorf("dogfood skeleton missing %q", want)
		}
	}
}

func TestPruneOversizedDiffTruncationDisableDiffAndOver1MiBGuard(t *testing.T) {
	workDir := t.TempDir()

	mainGo := filepath.Join(workDir, "service.go")
	if err := os.WriteFile(mainGo, []byte("package main\n\nfunc Serve() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Oversized (>1 MiB) text file containing query keyword must be ignored.
	hugeFile := filepath.Join(workDir, "generated_huge.go")
	hugePayload := "package main\n// HugeKeywordTarget\n" + strings.Repeat("// padding line for 1MiB threshold test\n", 30000)
	if len(hugePayload) <= MaxFileBytes {
		t.Fatalf("expected hugePayload > MaxFileBytes, got %d", len(hugePayload))
	}
	if err := os.WriteFile(hugeFile, []byte(hugePayload), 0o644); err != nil {
		t.Fatal(err)
	}

	runGitOrFail(t, workDir, "init")
	runGitOrFail(t, workDir, "config", "user.email", "galt-test@example.com")
	runGitOrFail(t, workDir, "config", "user.name", "Galt Test")
	runGitOrFail(t, workDir, "add", "service.go")
	runGitOrFail(t, workDir, "commit", "-m", "init")

	// Create a large uncommitted diff (> 600 tokens) and pack into a 140-token budget.
	var edited strings.Builder
	edited.WriteString("package main\n\nfunc Serve() {\n")
	for i := 0; i < 120; i++ {
		fmt.Fprintf(&edited, "\t_ = \"uncommitted diff line %03d with realistic identifier payload\"\n", i)
	}
	edited.WriteString("}\n")
	if err := os.WriteFile(mainGo, []byte(edited.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := Prune(context.Background(), Request{
		WorkDir:           workDir,
		Query:             "HugeKeywordTarget",
		BudgetTokens:      140,
		ForcePureGoSearch: true,
	})
	if err != nil {
		t.Fatalf("Prune error: %v", err)
	}
	if res.UsedTokens > res.BudgetTokens {
		t.Fatalf("UsedTokens=%d > BudgetTokens=%d", res.UsedTokens, res.BudgetTokens)
	}
	if strings.Contains(res.Rendered, "HugeKeywordTarget") {
		t.Fatalf(">1 MiB file should have been skipped, but leaked into Rendered")
	}
	if len(res.Slices) == 0 || res.Slices[0].Kind != SliceGitDiff {
		t.Fatalf("expected truncated SliceGitDiff at Slices[0], got %+v", res.Slices)
	}
	if !strings.Contains(res.Slices[0].Content, "[git diff truncated to fit token budget]") {
		t.Errorf("expected git diff truncation marker, got:\n%s", res.Slices[0].Content)
	}

	// Verify DisableGitDiff suppresses SliceGitDiff completely.
	noDiffRes, err := Prune(context.Background(), Request{
		WorkDir:           workDir,
		Query:             "Serve",
		BudgetTokens:      1024,
		DisableGitDiff:    true,
		ForcePureGoSearch: true,
	})
	if err != nil {
		t.Fatalf("Prune(DisableGitDiff) error: %v", err)
	}
	for _, sl := range noDiffRes.Slices {
		if sl.Kind == SliceGitDiff {
			t.Fatalf("unexpected SliceGitDiff when DisableGitDiff=true")
		}
	}

	// Verify a large uncommitted git diff under a >=256-token budget is capped at
	// 40% so query-matched symbol definitions (Serve) are NEVER starved out.
	balancedRes, err := Prune(context.Background(), Request{
		WorkDir:           workDir,
		Query:             "Serve",
		BudgetTokens:      512,
		ForcePureGoSearch: true,
	})
	if err != nil {
		t.Fatalf("Prune(balanced 512) error: %v", err)
	}
	if balancedRes.UsedTokens > balancedRes.BudgetTokens {
		t.Fatalf("UsedTokens=%d > BudgetTokens=%d", balancedRes.UsedTokens, balancedRes.BudgetTokens)
	}
	hasDiff := false
	hasCodeSlice := false
	for _, sl := range balancedRes.Slices {
		if sl.Kind == SliceGitDiff {
			hasDiff = true
		} else if sl.Path == "service.go" {
			hasCodeSlice = true
		}
	}
	if !hasDiff || !hasCodeSlice {
		t.Fatalf("expected BOTH truncated git_diff and service.go symbol slice in 512-token budget, got slices=%+v", balancedRes.Slices)
	}

	// Explicit TargetFiles pointing to an escaping symlink MUST fail closed with ErrPathEscapesWorkDir.
	outsideTarget := filepath.Join(t.TempDir(), "outside.go")
	_ = os.WriteFile(outsideTarget, []byte("package outside\n"), 0o600)
	escapeLink := filepath.Join(workDir, "escape_target.go")
	_ = os.Symlink(outsideTarget, escapeLink)
	_, err = Prune(context.Background(), Request{
		WorkDir:     workDir,
		TargetFiles: []string{"escape_target.go"},
	})
	if !errors.Is(err, ErrPathEscapesWorkDir) {
		t.Fatalf("expected explicit escaping symlink TargetFile to fail with ErrPathEscapesWorkDir, got %v", err)
	}
}

func TestPruneSubdirectoryWorkDirConfinesGitDiff(t *testing.T) {
	repoRoot := t.TempDir()
	subDir := filepath.Join(repoRoot, "subpkg")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	parentSecret := filepath.Join(repoRoot, "parent_only.go")
	subFile := filepath.Join(subDir, "worker.go")
	_ = os.WriteFile(parentSecret, []byte("package root\nconst ParentVal = 1\n"), 0o644)
	_ = os.WriteFile(subFile, []byte("package subpkg\nconst SubVal = 1\n"), 0o644)

	runGitOrFail(t, repoRoot, "init")
	runGitOrFail(t, repoRoot, "config", "user.email", "galt-test@example.com")
	runGitOrFail(t, repoRoot, "config", "user.name", "Galt Test")
	runGitOrFail(t, repoRoot, "add", ".")
	runGitOrFail(t, repoRoot, "commit", "-m", "initial")

	// Modify BOTH parent_only.go (outside subDir!) and subpkg/worker.go (inside subDir).
	_ = os.WriteFile(parentSecret, []byte("package root\nconst ParentVal = 999 // PARENT_DIFF_LEAK_SENTINEL\n"), 0o644)
	_ = os.WriteFile(subFile, []byte("package subpkg\nconst SubVal = 42 // SUBDIR_DIFF_OK\n"), 0o644)

	res, err := Prune(context.Background(), Request{
		WorkDir:           subDir,
		Query:             "SubVal",
		BudgetTokens:      2048,
		ForcePureGoSearch: true,
	})
	if err != nil {
		t.Fatalf("Prune(subDir) error: %v", err)
	}
	if strings.Contains(res.Rendered, "PARENT_DIFF_LEAK_SENTINEL") || strings.Contains(res.Rendered, "parent_only.go") {
		t.Fatalf("parent repository diff outside WorkDir leaked into subdirectory prune:\n%s", res.Rendered)
	}
	if !strings.Contains(res.Rendered, "SUBDIR_DIFF_OK") {
		t.Fatalf("expected in-scope subdirectory git diff to remain present:\n%s", res.Rendered)
	}
}

func runGitOrFail(t *testing.T, dir string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH")
	}
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestPruneSkipsSensitiveCredentialsVagrantAndGaltDirs(t *testing.T) {
	workDir := t.TempDir()
	for _, dir := range []string{
		filepath.Join(workDir, "certs"),
		filepath.Join(workDir, ".vagrant", "machines", "cp1", "libvirt"),
		filepath.Join(workDir, ".galt"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Sensitive credential & metadata files containing the exact query keyword "HandleIncident":
	sensitiveFiles := map[string]string{
		".env":             "HandleIncident=1\nENV_SENTINEL_DO_NOT_READ=topsecret\n",
		"certs/server.key": "HandleIncident KEY_SENTINEL_DO_NOT_READ\n",
		"kubeconfig":       "HandleIncident KUBECONFIG_SENTINEL_DO_NOT_READ\n",
		".vagrant/machines/cp1/libvirt/private_key": "HandleIncident VAGRANT_KEY_SENTINEL\n",
		".galt/policy.yaml":                         "HandleIncident GALT_DIR_SENTINEL\n",
	}
	for rel, body := range sensitiveFiles {
		if err := os.WriteFile(filepath.Join(workDir, filepath.FromSlash(rel)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Safe files: .env.example, incident.log (whose raw secrets must be scrubbed and counted!), and server.go.
	if err := os.WriteFile(filepath.Join(workDir, ".env.example"), []byte("# HandleIncident sample\nPORT=8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	incidentLog := strings.Join([]string{
		"2026-12-26 ERROR HandleIncident failed connecting to postgres://svc:LeakPgPass9988@db.local:5432/prod",
		"2026-12-26 DEBUG upstream key sk-proj-abcdef1234567890abcdef1234 rejected",
	}, "\n")
	if err := os.WriteFile(filepath.Join(workDir, "incident.log"), []byte(incidentLog), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "server.go"), []byte("package app\n\nfunc HandleIncident() error { return nil }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Commit .env and server.go, then modify both to ensure even git diff filters sensitive credential files.
	if _, err := exec.LookPath("git"); err == nil {
		runGitOrFail(t, workDir, "init")
		runGitOrFail(t, workDir, "config", "user.email", "galt-test@example.com")
		runGitOrFail(t, workDir, "config", "user.name", "Galt Test")
		runGitOrFail(t, workDir, "add", "-f", ".env", "server.go")
		runGitOrFail(t, workDir, "commit", "-m", "baseline")
		_ = os.WriteFile(filepath.Join(workDir, ".env"), []byte("HandleIncident=2\nENV_DIFF_SENTINEL_DO_NOT_READ=rotated\n"), 0o600)
		_ = os.WriteFile(filepath.Join(workDir, "server.go"), []byte("package app\n\nfunc HandleIncident() error {\n\t// SERVER_DIFF_OK\n\treturn nil\n}\n"), 0o644)
	}

	for _, pureGo := range []bool{true, false} {
		res, err := Prune(context.Background(), Request{
			WorkDir:           workDir,
			Query:             "HandleIncident",
			TargetFiles:       []string{".env", "kubeconfig", "incident.log"},
			BudgetTokens:      4096,
			ForcePureGoSearch: pureGo,
		})
		if err != nil {
			t.Fatalf("Prune(pureGo=%v) failed: %v", pureGo, err)
		}
		for _, forbidden := range []string{
			"ENV_SENTINEL_DO_NOT_READ",
			"ENV_DIFF_SENTINEL_DO_NOT_READ",
			"KEY_SENTINEL_DO_NOT_READ",
			"KUBECONFIG_SENTINEL_DO_NOT_READ",
			"VAGRANT_KEY_SENTINEL",
			"GALT_DIR_SENTINEL",
			"LeakPgPass9988",
			"sk-proj-abcdef1234567890abcdef1234",
		} {
			if strings.Contains(res.Rendered, forbidden) {
				t.Fatalf("pureGo=%v leaked %q into Rendered:\n%s", pureGo, forbidden, res.Rendered)
			}
		}
		for _, sl := range res.Slices {
			if sl.Path == ".env" || sl.Path == "kubeconfig" || sl.Path == "certs/server.key" ||
				strings.HasPrefix(sl.Path, ".vagrant/") || strings.HasPrefix(sl.Path, ".galt/") {
				t.Fatalf("pureGo=%v unexpectedly included sensitive/ignored slice %q", pureGo, sl.Path)
			}
		}
		if !strings.Contains(res.Rendered, "incident.log") || res.PatternsScrubbed < 2 {
			t.Fatalf("pureGo=%v expected incident.log slice with >=2 scrubbed secrets, got PatternsScrubbed=%d\n%s", pureGo, res.PatternsScrubbed, res.Rendered)
		}
	}
}
