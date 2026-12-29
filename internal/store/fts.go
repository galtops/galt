package store

import (
	"strings"
	"unicode"
)

// SanitizeFTS5Query converts arbitrary user text, stack traces, or Go/SQL/YAML
// code snippets into a safe SQLite FTS5 MATCH expression.
//
// Why this matters: Raw FTS5 syntax interprets characters like ':', '"', '*',
// '^', '(', ')', '-', '+', and bare words like AND/OR/NOT/NEAR as query
// operators, causing syntax errors on strings such as `lang:go`, `fmt.Errorf("...: %w")`,
// or `--dry-run`. By extracting unicode letters/digits/underscores, deduplicating
// tokens while preserving order, and double-quoting every token joined by OR,
// FTS5 never throws a syntax error and BM25 naturally ranks multi-term matches highest.
func SanitizeFTS5Query(raw string) string {
	var tokens []string
	seen := make(map[string]struct{})

	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := cur.String()
		cur.Reset()
		lower := strings.ToLower(tok)
		if _, exists := seen[lower]; exists {
			return
		}
		seen[lower] = struct{}{}
		// Escape any double quotes defensively (none can enter given rune filter)
		// and wrap in quotes so FTS5 treats keywords like "AND", "NOT", "NEAR" as literals.
		tokens = append(tokens, `"`+strings.ReplaceAll(tok, `"`, `""`)+`"`)
	}

	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()

	if len(tokens) == 0 {
		return ""
	}
	// Cap query token fan-out on huge stack traces so FTS5 stays sub-millisecond.
	const maxQueryTokens = 32
	if len(tokens) > maxQueryTokens {
		tokens = tokens[:maxQueryTokens]
	}
	return strings.Join(tokens, " OR ")
}
