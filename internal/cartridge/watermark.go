package cartridge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

const watermarkFormatVersion = 1

// WatermarkMetadata models the encrypted `watermark.json` record inside every `.cartridge.enc` bundle.
type WatermarkMetadata struct {
	FormatVersion int    `json:"format_version"`
	LicenseeID    string `json:"licensee_id"`
	BundleSerial  string `json:"bundle_serial"`
	CustomerKeyID string `json:"customer_key_id"`
	IssuedAt      string `json:"issued_at"`
	CorpusHMAC    string `json:"corpus_hmac"`
}

// ApplyForensicWatermark deterministically watermarks system.md and recipes.jsonl
// for a specific (licenseeID, bundleSerial, customerKeyID) tuple before encryption
// and Ed25519 signing:
//  1. Permutes independent single-line unordered Markdown bullet runs (`- ` / `* ` of >= 2 items)
//     in system.md using HMAC-SHA256(wmSecret, bundleSerial || "|sys|" || blockIdx).
//  2. Selects deterministic prose variants from optional SeedRecipe.IntentVariants
//     using HMAC-SHA256(wmSecret, bundleSerial || "|rec|" || recipeIdx) and clears
//     IntentVariants on the emitted seed slice.
//  3. Computes an authenticated CorpusHMAC over the resulting watermarked assets.
func ApplyForensicWatermark(
	systemPrompt string,
	seeds []SeedRecipe,
	licenseeID string,
	bundleSerial string,
	customerKeyID string,
	wmSecret []byte,
	issuedAt time.Time,
) (string, []SeedRecipe, WatermarkMetadata) {
	effKey := wmSecret
	if len(effKey) == 0 {
		sum := sha256.Sum256([]byte("galtops-default-wm-key|" + bundleSerial + "|" + licenseeID + "|" + customerKeyID))
		effKey = sum[:]
	}

	wmSystem := permuteIndependentMarkdownBullets(systemPrompt, effKey, bundleSerial)

	wmSeeds := make([]SeedRecipe, len(seeds))
	for i, sr := range seeds {
		cp := sr
		if len(sr.IntentVariants) > 0 {
			candidates := make([]string, 0, len(sr.IntentVariants)+1)
			if strings.TrimSpace(sr.Intent) != "" {
				candidates = append(candidates, strings.TrimSpace(sr.Intent))
			}
			for _, v := range sr.IntentVariants {
				trimmed := strings.TrimSpace(v)
				if trimmed != "" && !containsExactString(candidates, trimmed) {
					candidates = append(candidates, trimmed)
				}
			}
			if len(candidates) > 0 {
				idx := deterministicHMACUint64(effKey, fmt.Sprintf("%s|rec|%d", bundleSerial, i)) % uint64(len(candidates))
				cp.Intent = candidates[idx]
			}
		}
		cp.IntentVariants = nil
		wmSeeds[i] = cp
	}

	if issuedAt.IsZero() {
		issuedAt = time.Unix(0, 0).UTC()
	} else {
		issuedAt = issuedAt.UTC()
	}
	issuedStr := issuedAt.Format(time.RFC3339)

	mac := hmac.New(sha256.New, effKey)
	fmt.Fprintf(mac, "%s|%s|%s|%s\n", licenseeID, bundleSerial, customerKeyID, issuedStr)
	mac.Write([]byte(wmSystem))
	mac.Write([]byte("\n---\n"))
	for i, sr := range wmSeeds {
		fmt.Fprintf(mac, "%d:%s|%s|%s\n", i, sr.Title, sr.Intent, sr.SolutionPattern)
	}

	meta := WatermarkMetadata{
		FormatVersion: watermarkFormatVersion,
		LicenseeID:    licenseeID,
		BundleSerial:  bundleSerial,
		CustomerKeyID: customerKeyID,
		IssuedAt:      issuedStr,
		CorpusHMAC:    hex.EncodeToString(mac.Sum(nil)),
	}
	return wmSystem, wmSeeds, meta
}

func permuteIndependentMarkdownBullets(src string, key []byte, serial string) string {
	normalized := strings.ReplaceAll(src, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines))

	inCodeFence := false
	blockIdx := 0

	for i := 0; i < len(lines); {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inCodeFence = !inCodeFence
			out = append(out, line)
			i++
			continue
		}
		if inCodeFence || !isTopLevelUnorderedBullet(line) {
			out = append(out, line)
			i++
			continue
		}

		// Collect contiguous top-level single-line unordered bullets (`- ` or `* `).
		j := i
		validRun := true
		for j < len(lines) {
			cur := lines[j]
			if strings.HasPrefix(strings.TrimSpace(cur), "```") {
				break
			}
			if isTopLevelUnorderedBullet(cur) {
				j++
				continue
			}
			// If a bullet has indented continuation lines immediately following it,
			// treat the whole run conservatively and leave its order untouched.
			if strings.HasPrefix(cur, "  ") || strings.HasPrefix(cur, "\t") {
				validRun = false
			}
			break
		}

		runLen := j - i
		if !validRun || runLen < 2 {
			out = append(out, lines[i])
			i++
			continue
		}

		runCopy := append([]string(nil), lines[i:j]...)
		deterministicPermuteStrings(runCopy, key, fmt.Sprintf("%s|sys|%d", serial, blockIdx))
		blockIdx++
		out = append(out, runCopy...)
		i = j
	}
	return strings.Join(out, "\n")
}

func isTopLevelUnorderedBullet(line string) bool {
	return strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* ")
}

func deterministicPermuteStrings(items []string, key []byte, contextLabel string) {
	for i := len(items) - 1; i > 0; i-- {
		r := deterministicHMACUint64(key, fmt.Sprintf("%s|swap|%d", contextLabel, i))
		j := int(r % uint64(i+1))
		items[i], items[j] = items[j], items[i]
	}
}

func deterministicHMACUint64(key []byte, msg string) uint64 {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8])
}

func containsExactString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
