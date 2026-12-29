// Package forge implements Galt's clean-room SFT/DPO dataset exporter,
// deterministic credential scrubber, and SHA-256 provenance attestation writer.
//
// Architectural overview:
//   - Defense-in-Depth Provenance (ADR-001): SQLite already enforces CHECK
//     constraints, BEFORE INSERT/UPDATE triggers, and filtered export queries.
//     However, training dataset generation is the irreversible boundary where
//     private local state leaves SQLite and enters model weights. Package forge
//     therefore re-evaluates every candidate execution, recipe, and DPO pair in
//     Go via internal/provenance and fails closed (ErrCleanRoomViolation) on any
//     anomaly rather than silently skipping tainted rows.
//   - Linear-Time Secret Redaction: Go's standard regexp engine implements RE2
//     (Thompson NFA execution with zero catastrophic backtracking), guaranteeing
//     O(N) scrubbing time even over multi-megabyte agent tool traces or PEM dumps.
//   - Streaming Atomic Persistence: JSONL records stream through a single
//     io.MultiWriter feeding both a 0600 temporary file and crypto/sha256 so the
//     dataset hash in attestation.json is computed in one pass without buffering
//     the entire corpus in RAM.
package forge

import (
	"regexp"
	"strings"
)

const (
	// RedactedSecretPlaceholder replaces inline API keys, PATs, and Bearer credentials.
	RedactedSecretPlaceholder = "[REDACTED_SECRET]"

	// RedactedPrivateKeyPlaceholder replaces multi-line PEM private key blocks.
	RedactedPrivateKeyPlaceholder = "[REDACTED_PRIVATE_KEY]"
)

// Pre-compiled package-level RE2 expressions.
//
// Go mentorship note: Compiling regexes once at package initialization via
// regexp.MustCompile avoids repeated AST parsing and NFA construction per record
// while failing fast at startup/test time if a pattern ever contains a typo.
// Because *regexp.Regexp is immutable after compilation (all mutable match state
// lives in stack/pool scratch buffers per call), sharing these across concurrent
// goroutines is completely race-free without a mutex.
var (
	// pemPrivateKeyRE matches multi-line PKCS#1, PKCS#8, EC, and OpenSSH PEM blocks.
	// (?s) lets '.' match newlines; '.*?' uses non-greedy matching so two separate
	// PEM blocks in the same trace redact as two distinct placeholders instead of
	// swallowing intermediate code between the first BEGIN and last END banner.
	pemPrivateKeyRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// bearerHeaderRE captures HTTP Authorization Bearer headers case-insensitively.
	// Submatch 1 isolates the raw credential token so ScrubSecrets remains
	// idempotent when re-run over text that already contains [REDACTED_SECRET].
	bearerHeaderRE = regexp.MustCompile(`(?i)Authorization:\s*Bearer\s+([^\s"'` + "`" + `]+)`)

	// standaloneBearerRE redacts bare "Bearer <opaque-token>" credentials (e.g. in curl -H or logs).
	standaloneBearerRE = regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})`)

	// inlineSecretREs ordered from specific vendor prefixes to generic sk-* prefixes.
	inlineSecretREs = []*regexp.Regexp{
		// Galt customer X25519 decryption private keys, Ed25519 release signing private keys, and entitlement tokens.
		regexp.MustCompile(`\bgalt-(?:x25519|ed25519)-priv:[A-Za-z0-9_.:+/=-]{16,}`),
		regexp.MustCompile(`\bgalt_(?:seat|ci|ami|sub)_[A-Za-z0-9_-]{12,}`),

		// GaltForge & legacy InsightForge live & test API keys.
		regexp.MustCompile(`(?:gf|fb|if)_(?:live|test)_[A-Za-z0-9_-]{12,}`),

		// OpenAI, OpenRouter (sk-or-v1-*), and Anthropic (sk-ant-*) secret keys.
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{16,}`),

		// GitHub classic tokens (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained PATs.
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),

		// AWS long-lived IAM Access Key IDs.
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	}
)

// ScrubSecrets deterministically redacts accidental credentials, API tokens,
// HTTP Bearer headers, and PEM private keys from text before it is serialized
// into a fine-tuning dataset.
//
// Ordering & idempotency guarantees:
//  1. Multi-line PEM private keys are replaced first so base64 lines inside a
//     key block cannot partially trigger inline token patterns.
//  2. Authorization: Bearer headers run before raw token patterns so a header
//     like "Authorization: Bearer sk-proj-..." normalizes cleanly to
//     "Authorization: Bearer [REDACTED_SECRET]" and counts as 1 redaction.
//  3. Re-running ScrubSecrets on already-scrubbed output returns the exact same
//     string with redactionCount == 0.
func ScrubSecrets(text string) (scrubbed string, redactionCount int) {
	if text == "" {
		return "", 0
	}

	out := pemPrivateKeyRE.ReplaceAllStringFunc(text, func(_ string) string {
		redactionCount++
		return RedactedPrivateKeyPlaceholder
	})

	out = bearerHeaderRE.ReplaceAllStringFunc(out, func(match string) string {
		sub := bearerHeaderRE.FindStringSubmatch(match)
		if len(sub) == 2 {
			tok := strings.TrimSpace(sub[1])
			if tok == RedactedSecretPlaceholder || tok == RedactedPrivateKeyPlaceholder {
				return match
			}
		}
		redactionCount++
		return "Authorization: Bearer " + RedactedSecretPlaceholder
	})

	out = standaloneBearerRE.ReplaceAllStringFunc(out, func(match string) string {
		sub := standaloneBearerRE.FindStringSubmatch(match)
		if len(sub) == 2 {
			tok := strings.TrimSpace(sub[1])
			if tok == RedactedSecretPlaceholder || tok == RedactedPrivateKeyPlaceholder {
				return match
			}
		}
		redactionCount++
		return "Bearer " + RedactedSecretPlaceholder
	})

	for _, re := range inlineSecretREs {
		out = re.ReplaceAllStringFunc(out, func(_ string) string {
			redactionCount++
			return RedactedSecretPlaceholder
		})
	}

	return out, redactionCount
}
