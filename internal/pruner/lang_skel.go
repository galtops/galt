package pruner

import (
	"strings"
	"unicode/utf8"
)

// SkeletonizePython extracts a zero-CGO structural skeleton from Python source.
//
// Preserved:
//   - Module-level comments and module triple-quoted docstrings
//   - `import ...` and `from ... import ...` (including multi-line parenthesized imports)
//   - Decorators (`@...`, including multi-line call arguments)
//   - `class ...:` headers, class docstrings, and class-level field type annotations
//   - `def ...:` and `async def ...:` signatures (including multi-line typed
//     parameter lists and return annotations) plus immediate triple-quoted docstrings
//   - Full bodies for functions, methods, or classes present in keepSymbols
//
// Unreferenced function and method bodies are elided to `    ...` (indented to
// match the function's body level).
func SkeletonizePython(src []byte, keepSymbols map[string]bool) string {
	out, _ := skeletonizePythonDetail(src, keepSymbols)
	return out
}

type pyClassScope struct {
	indent  int
	name    string
	keepAll bool
}

func skeletonizePythonDetail(src []byte, keepSymbols map[string]bool) (string, int) {
	if isBinaryBuffer(src) {
		return "", 0
	}
	normalized := strings.ReplaceAll(string(src), "\r\n", "\n")
	if strings.TrimSpace(normalized) == "" {
		return "", 0
	}

	lines := strings.Split(normalized, "\n")
	var out []string
	var classStack []pyClassScope
	keptCount := 0
	seenTopCode := false

	n := len(lines)
	i := 0
	for i < n {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if trimmed == "" {
			out = append(out, "")
			i++
			continue
		}

		indent := pyIndentWidth(line)
		if strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			i++
			continue
		}

		// Pop any enclosing classes whose indentation is >= current statement's indentation.
		for len(classStack) > 0 && indent <= classStack[len(classStack)-1].indent {
			classStack = classStack[:len(classStack)-1]
		}

		// Module-level leading triple-quoted docstring.
		if !seenTopCode && indent == 0 {
			if _, ok := pyStartsDocstring(trimmed); ok {
				endIdx := pyEmitTripleStringOrStmt(lines, i, &out)
				seenTopCode = true
				i = endIdx
				continue
			}
		}
		seenTopCode = true

		// Decorator `@...` (single or multi-line).
		if strings.HasPrefix(trimmed, "@") {
			i = pyEmitContinuationStmt(lines, i, &out)
			continue
		}

		// `import ...` / `from ... import ...`
		if pyHasKeywordPrefix(trimmed, "import") || pyHasKeywordPrefix(trimmed, "from") {
			i = pyEmitContinuationStmt(lines, i, &out)
			continue
		}

		// `class Name...:`
		if pyHasKeywordPrefix(trimmed, "class") {
			className := pyExtractDeclName(trimmed[len("class"):])
			parentKept := len(classStack) > 0 && classStack[len(classStack)-1].keepAll
			keepClass := parentKept || (className != "" && keepSymbols[className])
			if keepClass && !parentKept {
				keptCount++
			}

			headerEnd, colonIdx := pyFindHeaderEnd(lines, i)
			for k := i; k <= headerEnd && k < n; k++ {
				out = append(out, lines[k])
			}
			inlineAfter := ""
			if headerEnd < n && colonIdx >= 0 && colonIdx+1 < len(lines[headerEnd]) {
				inlineAfter = strings.TrimSpace(pyStripCommentOutsideStrings(lines[headerEnd][colonIdx+1:]))
			}
			i = headerEnd + 1
			if inlineAfter != "" {
				continue
			}

			classStack = append(classStack, pyClassScope{
				indent:  indent,
				name:    className,
				keepAll: keepClass,
			})

			// Preserve immediate class docstring if present.
			i = pyEmitOptionalImmediateDocstring(lines, i, indent, &out)
			continue
		}

		// `def name...:` or `async def name...:`
		if fnName, isDef := pyParseDefKeyword(trimmed); isDef {
			keepFn := fnName != "" && keepSymbols[fnName]
			if len(classStack) > 0 {
				top := classStack[len(classStack)-1]
				if top.keepAll || keepSymbols[top.name] || (fnName != "" && keepSymbols[top.name+"."+fnName]) {
					keepFn = true
				}
			}
			if keepFn {
				keptCount++
			}

			headerEnd, colonIdx := pyFindHeaderEnd(lines, i)
			defWS := pyLeadingWS(line)

			inlineAfter := ""
			if headerEnd < n && colonIdx >= 0 && colonIdx+1 < len(lines[headerEnd]) {
				inlineAfter = strings.TrimSpace(pyStripCommentOutsideStrings(lines[headerEnd][colonIdx+1:]))
			}

			if inlineAfter != "" {
				if keepFn {
					for k := i; k <= headerEnd && k < n; k++ {
						out = append(out, lines[k])
					}
				} else {
					for k := i; k < headerEnd && k < n; k++ {
						out = append(out, lines[k])
					}
					if headerEnd < n && colonIdx >= 0 {
						out = append(out, lines[headerEnd][:colonIdx+1])
					}
					out = append(out, defWS+"    ...")
				}
				i = headerEnd + 1
				continue
			}

			for k := i; k <= headerEnd && k < n; k++ {
				out = append(out, lines[k])
			}
			i = headerEnd + 1

			if keepFn {
				i = pyConsumeIndentedBlock(lines, i, indent, true, &out)
			} else {
				bodyWS := pyInferBodyIndent(lines, i, indent, defWS+"    ")
				i = pyEmitOptionalImmediateDocstring(lines, i, indent, &out)
				i = pyConsumeIndentedBlock(lines, i, indent, false, nil)
				out = append(out, bodyWS+"...")
			}
			continue
		}

		// Preserve `if TYPE_CHECKING:` blocks so type-only imports remain visible,
		// while eliding `if __name__ == "__main__":` script entrypoints.
		if pyHasKeywordPrefix(trimmed, "if") && strings.Contains(trimmed, "__name__") {
			headerEnd, _ := pyFindHeaderEnd(lines, i)
			for k := i; k <= headerEnd && k < n; k++ {
				out = append(out, lines[k])
			}
			defWS := pyLeadingWS(line)
			i = pyConsumeIndentedBlock(lines, headerEnd+1, indent, false, nil)
			out = append(out, defWS+"    ...")
			continue
		}

		// Module-level or class-level assignments, constants, and typed fields.
		i = pyEmitContinuationStmt(lines, i, &out)
	}

	return normalizeSkeletonWhitespace(strings.Join(out, "\n")), keptCount
}

func pyIndentWidth(line string) int {
	w := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			w++
		case '\t':
			w += 4
		default:
			return w
		}
	}
	return w
}

func pyLeadingWS(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

func pyHasKeywordPrefix(trimmed, kw string) bool {
	if !strings.HasPrefix(trimmed, kw) {
		return false
	}
	if len(trimmed) == len(kw) {
		return true
	}
	ch := trimmed[len(kw)]
	return ch == ' ' || ch == '\t' || ch == ':' || ch == '('
}

func pyParseDefKeyword(trimmed string) (string, bool) {
	if pyHasKeywordPrefix(trimmed, "def") {
		return pyExtractDeclName(trimmed[len("def"):]), true
	}
	if strings.HasPrefix(trimmed, "async") {
		rest := strings.TrimLeft(trimmed[len("async"):], " \t")
		if pyHasKeywordPrefix(rest, "def") {
			return pyExtractDeclName(rest[len("def"):]), true
		}
	}
	return "", false
}

func pyExtractDeclName(afterKeyword string) string {
	s := strings.TrimLeft(afterKeyword, " \t")
	end := 0
	for end < len(s) {
		ch := s[end]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || (end > 0 && ch >= '0' && ch <= '9') {
			end++
		} else {
			break
		}
	}
	return s[:end]
}

func pyStartsDocstring(trimmed string) (string, bool) {
	p := 0
	// Optional up-to-2-char string prefix (r, u, f, b, fr, rf, br, rb).
	for p < len(trimmed) && p < 2 {
		c := trimmed[p] | 0x20
		if c == 'r' || c == 'u' || c == 'f' || c == 'b' {
			p++
		} else {
			break
		}
	}
	rest := trimmed[p:]
	if strings.HasPrefix(rest, `"""`) {
		return `"""`, true
	}
	if strings.HasPrefix(rest, `'''`) {
		return `'''`, true
	}
	return "", false
}

// pyAdvanceLineState scans a single Python line updating open bracket count and
// triple-quoted string state, and reports the byte index of the first `:` at
// bracketDepth == 0 outside strings and `#` comments.
func pyAdvanceLineState(line string, bracketDepth int, inTriple string) (int, string, int) {
	colonIdx := -1
	i := 0
	n := len(line)
	for i < n {
		if inTriple != "" {
			if line[i] == '\\' {
				i += 2
				continue
			}
			if strings.HasPrefix(line[i:], inTriple) {
				inTriple = ""
				i += 3
				continue
			}
			i++
			continue
		}

		ch := line[i]
		if ch == '#' {
			break
		}
		if strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`) {
			inTriple = line[i : i+3]
			i += 3
			continue
		}
		if ch == '"' || ch == '\'' {
			quote := ch
			i++
			for i < n {
				if line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		switch ch {
		case '(', '[', '{':
			bracketDepth++
		case ')', ']', '}':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ':':
			if bracketDepth == 0 && colonIdx < 0 {
				colonIdx = i
			}
		}
		i++
	}
	return bracketDepth, inTriple, colonIdx
}

func pyEndsWithBackslash(line string) bool {
	trimmed := strings.TrimRight(pyStripCommentOutsideStrings(line), " \t\r")
	if !strings.HasSuffix(trimmed, `\`) {
		return false
	}
	backslashes := 0
	for i := len(trimmed) - 1; i >= 0 && trimmed[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func pyStripCommentOutsideStrings(line string) string {
	i := 0
	n := len(line)
	for i < n {
		ch := line[i]
		if ch == '#' {
			return line[:i]
		}
		if strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`) {
			q := line[i : i+3]
			i += 3
			for i < n {
				if line[i] == '\\' {
					i += 2
					continue
				}
				if strings.HasPrefix(line[i:], q) {
					i += 3
					break
				}
				i++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			q := ch
			i++
			for i < n {
				if line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == q {
					i++
					break
				}
				i++
			}
			continue
		}
		i++
	}
	return line
}

func pyFindHeaderEnd(lines []string, start int) (int, int) {
	depth := 0
	inTriple := ""
	for i := start; i < len(lines); i++ {
		var colonIdx int
		depth, inTriple, colonIdx = pyAdvanceLineState(lines[i], depth, inTriple)
		if depth == 0 && inTriple == "" && colonIdx >= 0 && !pyEndsWithBackslash(lines[i]) {
			return i, colonIdx
		}
	}
	return len(lines) - 1, -1
}

func pyEmitTripleStringOrStmt(lines []string, start int, out *[]string) int {
	return pyEmitContinuationStmt(lines, start, out)
}

func pyEmitContinuationStmt(lines []string, start int, out *[]string) int {
	depth := 0
	inTriple := ""
	i := start
	for i < len(lines) {
		if out != nil {
			*out = append(*out, lines[i])
		}
		depth, inTriple, _ = pyAdvanceLineState(lines[i], depth, inTriple)
		if depth == 0 && inTriple == "" && !pyEndsWithBackslash(lines[i]) {
			return i + 1
		}
		i++
	}
	return len(lines)
}

func pyInferBodyIndent(lines []string, start, parentIndent int, fallback string) string {
	for i := start; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		if pyIndentWidth(lines[i]) > parentIndent {
			return pyLeadingWS(lines[i])
		}
		return fallback
	}
	return fallback
}

func pyEmitOptionalImmediateDocstring(lines []string, start, parentIndent int, out *[]string) int {
	probe := start
	for probe < len(lines) {
		trimmed := strings.TrimSpace(lines[probe])
		if trimmed == "" {
			probe++
			continue
		}
		if pyIndentWidth(lines[probe]) <= parentIndent {
			return start
		}
		if strings.HasPrefix(trimmed, "#") {
			probe++
			continue
		}
		if _, ok := pyStartsDocstring(trimmed); ok {
			return pyEmitTripleStringOrStmt(lines, probe, out)
		}
		return start
	}
	return start
}

func pyConsumeIndentedBlock(lines []string, start, parentIndent int, emit bool, out *[]string) int {
	depth := 0
	inTriple := ""
	i := start
	var pendingBlanks []string

	for i < len(lines) {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if depth == 0 && inTriple == "" {
			if trimmed == "" {
				if emit {
					pendingBlanks = append(pendingBlanks, line)
				}
				i++
				continue
			}
			if pyIndentWidth(line) <= parentIndent {
				break
			}
		}

		if emit && out != nil {
			if len(pendingBlanks) > 0 {
				*out = append(*out, pendingBlanks...)
				pendingBlanks = pendingBlanks[:0]
			}
			*out = append(*out, line)
		}
		depth, inTriple, _ = pyAdvanceLineState(line, depth, inTriple)
		i++
	}
	if emit && out != nil && len(pendingBlanks) > 0 {
		*out = append(*out, "")
	}
	return i
}

// SkeletonizeRust extracts a zero-CGO structural skeleton from Rust source
// using a brace-, string-, raw-string-, char/lifetime-, and nested-comment-aware
// lexical scanner.
//
// Preserved:
//   - Crate/item doc comments (`//!`, `///`) and attributes (`#[...]`, `#![...]`)
//   - `use`, `mod`, `const`, `static`, and `type` items
//   - `struct` and `enum` definitions (including field attributes and doc comments)
//   - `trait` and `impl` headers and member declarations
//   - `fn` signatures (including generics, lifetimes, return types, and `where` bounds)
//   - Full bodies for functions/methods or enclosing types present in keepSymbols
//
// Unreferenced `{ ... }` function bodies are elided to `{ /* ... */ }`.
func SkeletonizeRust(src []byte, keepSymbols map[string]bool) string {
	out, _ := skeletonizeRustDetail(src, keepSymbols)
	return out
}

type rustBraceScope struct {
	depth    int
	typeName string
}

func skeletonizeRustDetail(src []byte, keepSymbols map[string]bool) (string, int) {
	if isBinaryBuffer(src) {
		return "", 0
	}
	s := strings.ReplaceAll(string(src), "\r\n", "\n")
	if strings.TrimSpace(s) == "" {
		return "", 0
	}

	var spans []byteSpanReplacement
	var scopes []rustBraceScope
	keptCount := 0

	braceDepth := 0
	parenDepth := 0
	bracketDepth := 0
	pendingScopeType := ""
	awaitingScopeBrace := false

	i := 0
	n := len(s)
	for i < n {
		if next, ok := skipRustNonCode(s, i); ok {
			i = next
			continue
		}

		ch := s[i]
		switch ch {
		case '(':
			parenDepth++
			i++
			continue
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			i++
			continue
		case '[':
			bracketDepth++
			i++
			continue
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
			i++
			continue
		case '{':
			braceDepth++
			if awaitingScopeBrace {
				scopes = append(scopes, rustBraceScope{
					depth:    braceDepth,
					typeName: pendingScopeType,
				})
				pendingScopeType = ""
				awaitingScopeBrace = false
			}
			i++
			continue
		case '}':
			for len(scopes) > 0 && scopes[len(scopes)-1].depth >= braceDepth {
				scopes = scopes[:len(scopes)-1]
			}
			if braceDepth > 0 {
				braceDepth--
			}
			i++
			continue
		case ';':
			if parenDepth == 0 && bracketDepth == 0 {
				awaitingScopeBrace = false
				pendingScopeType = ""
			}
			i++
			continue
		}

		if !isRustIdentStart(ch) {
			i++
			continue
		}

		word, nextIdx := readRustIdent(s, i)
		if parenDepth != 0 || bracketDepth != 0 {
			i = nextIdx
			continue
		}

		switch word {
		case "macro_rules":
			// Skip macro_rules! definition blocks verbatim so macro pattern
			// fragments do not trigger top-level fn body elision.
			p := skipRustWSAndComments(s, nextIdx)
			if p < n && s[p] == '!' {
				if endMacro, ok := skipRustMacroRulesBody(s, p+1); ok {
					i = endMacro
					continue
				}
			}
			i = nextIdx

		case "trait":
			namePos := skipRustWSAndComments(s, nextIdx)
			if namePos < n && isRustIdentStart(s[namePos]) {
				tName, _ := readRustIdent(s, namePos)
				pendingScopeType = strings.TrimPrefix(tName, "r#")
				awaitingScopeBrace = true
			}
			i = nextIdx

		case "impl":
			targetName, afterHeader := scanRustImplTargetName(s, nextIdx)
			pendingScopeType = targetName
			awaitingScopeBrace = true
			i = afterHeader

		case "fn":
			namePos := skipRustWSAndComments(s, nextIdx)
			// Distinguish `fn name(...)` item declarations from `fn(...) -> T`
			// function-pointer type expressions.
			if namePos >= n || !isRustIdentStart(s[namePos]) {
				i = nextIdx
				continue
			}
			rawFnName, afterName := readRustIdent(s, namePos)
			fnName := strings.TrimPrefix(rawFnName, "r#")

			bodyStart, bodyEnd, hasBody := scanRustFnBodySpan(s, afterName)
			if !hasBody {
				i = bodyEnd
				continue
			}

			keep := keepSymbols[fnName]
			if !keep && len(scopes) > 0 {
				enclosing := scopes[len(scopes)-1].typeName
				if enclosing != "" && (keepSymbols[enclosing] || keepSymbols[enclosing+"::"+fnName] || keepSymbols[enclosing+"."+fnName]) {
					keep = true
				}
			}
			if keep {
				keptCount++
			} else {
				spans = append(spans, byteSpanReplacement{
					start:       bodyStart,
					end:         bodyEnd,
					replacement: "{ /* ... */ }",
				})
			}
			i = bodyEnd

		default:
			i = nextIdx
		}
	}

	spliced, ok := applySpanReplacements([]byte(s), spans)
	if !ok {
		return normalizeSkeletonWhitespace(s), keptCount
	}
	return normalizeSkeletonWhitespace(spliced), keptCount
}

// skipRustNonCode skips line comments (`//`, `///`, `//!`), nested block
// comments (`/* ... */`), raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`),
// standard/byte/C strings (`"..."`), and char literals (`'{'`, `'\”`) vs
// lifetimes (`'a`).
func skipRustNonCode(s string, i int) (int, bool) {
	n := len(s)
	if i >= n {
		return i, false
	}

	// Line comment.
	if strings.HasPrefix(s[i:], "//") {
		j := i + 2
		for j < n && s[j] != '\n' {
			j++
		}
		return j, true
	}

	// Nested block comment.
	if strings.HasPrefix(s[i:], "/*") {
		depth := 1
		j := i + 2
		for j < n && depth > 0 {
			if strings.HasPrefix(s[j:], "/*") {
				depth++
				j += 2
				continue
			}
			if strings.HasPrefix(s[j:], "*/") {
				depth--
				j += 2
				continue
			}
			j++
		}
		return j, true
	}

	// Raw string literal (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`).
	if end, ok := skipRustRawString(s, i); ok {
		return end, true
	}

	// Standard, byte (`b"..."`), or C (`c"..."`) string literal.
	if s[i] == '"' {
		return skipRustDoubleQuotedString(s, i+1), true
	}
	if (s[i] == 'b' || s[i] == 'c') && i+1 < n && s[i+1] == '"' && (i == 0 || !isRustIdentContinue(s[i-1])) {
		return skipRustDoubleQuotedString(s, i+2), true
	}

	// Byte char literal `b'x'` or char literal `'x'` / lifetime `'a`.
	if s[i] == 'b' && i+1 < n && s[i+1] == '\'' && (i == 0 || !isRustIdentContinue(s[i-1])) {
		if end, ok := skipRustSingleQuoteToken(s, i+1); ok {
			return end, true
		}
	}
	if s[i] == '\'' {
		if end, ok := skipRustSingleQuoteToken(s, i); ok {
			return end, true
		}
	}

	return i, false
}

func skipRustRawString(s string, i int) (int, bool) {
	if i > 0 && isRustIdentContinue(s[i-1]) {
		return 0, false
	}
	n := len(s)
	p := i
	if p < n && (s[p] == 'b' || s[p] == 'c') {
		p++
	}
	if p >= n || s[p] != 'r' {
		return 0, false
	}
	p++
	hashes := 0
	for p < n && s[p] == '#' {
		hashes++
		p++
	}
	if p >= n || s[p] != '"' {
		return 0, false
	}
	p++ // consume opening '"'
	for p < n {
		if s[p] == '"' {
			matched := true
			for h := 0; h < hashes; h++ {
				if p+1+h >= n || s[p+1+h] != '#' {
					matched = false
					break
				}
			}
			if matched {
				return p + 1 + hashes, true
			}
		}
		p++
	}
	return n, true
}

func skipRustDoubleQuotedString(s string, afterOpenQuote int) int {
	n := len(s)
	p := afterOpenQuote
	for p < n {
		if s[p] == '\\' {
			p += 2
			continue
		}
		if s[p] == '"' {
			return p + 1
		}
		p++
	}
	return n
}

func skipRustSingleQuoteToken(s string, i int) (int, bool) {
	n := len(s)
	if i >= n || s[i] != '\'' {
		return 0, false
	}
	if i+1 >= n {
		return n, true
	}

	// Escaped char literal: `'\''`, `'\n'`, `'\x7f'`, `'\u{1F980}'`.
	if s[i+1] == '\\' {
		limit := i + 16
		if limit > n {
			limit = n
		}
		for q := i + 2; q < limit; q++ {
			if s[q] == '\n' || s[q] == '\r' {
				break
			}
			if s[q] == '\'' {
				return q + 1, true
			}
		}
		return i + 1, true
	}

	// Single-rune char literal: `'{'`, `'"'`, `'x'`, `'🦀'`.
	r, width := utf8.DecodeRuneInString(s[i+1:])
	if r != '\'' && r != '\n' && r != '\r' && i+1+width < n && s[i+1+width] == '\'' {
		return i + 1 + width + 1, true
	}

	// Lifetime or loop label: `'a`, `'static`, `'_`.
	q := i + 1
	for q < n && isRustIdentContinue(s[q]) {
		q++
	}
	return q, true
}

func isRustIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isRustIdentContinue(ch byte) bool {
	return isRustIdentStart(ch) || (ch >= '0' && ch <= '9')
}

func readRustIdent(s string, i int) (string, int) {
	n := len(s)
	if strings.HasPrefix(s[i:], "r#") && i+2 < n && isRustIdentStart(s[i+2]) {
		end := i + 3
		for end < n && isRustIdentContinue(s[end]) {
			end++
		}
		return s[i:end], end
	}
	end := i
	for end < n && isRustIdentContinue(s[end]) {
		end++
	}
	return s[i:end], end
}

func skipRustWSAndComments(s string, i int) int {
	n := len(s)
	for i < n {
		ch := s[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], "//") || strings.HasPrefix(s[i:], "/*") {
			next, _ := skipRustNonCode(s, i)
			i = next
			continue
		}
		break
	}
	return i
}

// scanRustImplTargetName extracts the implemented struct/enum type name from
// headers such as `impl Foo {`, `impl<T> MyTrait<T> for Bar<T> where T: Clone {`,
// stopping right before the opening `{` so the caller processes `{` normally.
func scanRustImplTargetName(s string, start int) (string, int) {
	n := len(s)
	p := start
	angle := 0
	paren := 0
	bracket := 0
	inWhere := false
	lastTypeIdent := ""

	for p < n {
		if next, ok := skipRustNonCode(s, p); ok {
			p = next
			continue
		}
		if strings.HasPrefix(s[p:], "->") {
			p += 2
			continue
		}
		ch := s[p]
		switch ch {
		case '<':
			angle++
			p++
			continue
		case '>':
			if angle > 0 {
				angle--
			}
			p++
			continue
		case '(':
			paren++
			p++
			continue
		case ')':
			if paren > 0 {
				paren--
			}
			p++
			continue
		case '[':
			bracket++
			p++
			continue
		case ']':
			if bracket > 0 {
				bracket--
			}
			p++
			continue
		case '{', ';':
			if angle == 0 && paren == 0 && bracket == 0 {
				return lastTypeIdent, p
			}
			p++
			continue
		}

		if isRustIdentStart(ch) {
			word, nextIdx := readRustIdent(s, p)
			if angle == 0 && paren == 0 && bracket == 0 {
				switch word {
				case "where":
					inWhere = true
				case "for":
					if !inWhere {
						lastTypeIdent = ""
					}
				case "unsafe", "const", "default", "dyn", "impl":
				default:
					if !inWhere {
						lastTypeIdent = strings.TrimPrefix(word, "r#")
					}
				}
			}
			p = nextIdx
			continue
		}
		p++
	}
	return lastTypeIdent, p
}

// scanRustFnBodySpan scans from right after `fn <name>` to either `;` (bodyless
// trait/extern declaration) or the matching `{ ... }` block of the function body.
func scanRustFnBodySpan(s string, afterName int) (bodyStart, bodyEnd int, hasBody bool) {
	n := len(s)
	p := afterName
	paren := 0
	bracket := 0
	angle := 0
	seenParams := false

	for p < n {
		if next, ok := skipRustNonCode(s, p); ok {
			p = next
			continue
		}
		if strings.HasPrefix(s[p:], "->") || strings.HasPrefix(s[p:], "=>") {
			p += 2
			continue
		}

		ch := s[p]
		switch ch {
		case '(':
			paren++
			p++
			continue
		case ')':
			if paren > 0 {
				paren--
				if paren == 0 && angle == 0 && bracket == 0 && !seenParams {
					seenParams = true
				}
			}
			p++
			continue
		case '[':
			bracket++
			p++
			continue
		case ']':
			if bracket > 0 {
				bracket--
			}
			p++
			continue
		case '<':
			if paren == 0 && bracket == 0 {
				angle++
			}
			p++
			continue
		case '>':
			if paren == 0 && bracket == 0 && angle > 0 {
				angle--
			}
			p++
			continue
		case ';':
			if seenParams && paren == 0 && bracket == 0 && angle == 0 {
				return p, p + 1, false
			}
			p++
			continue
		case '{':
			if seenParams && paren == 0 && bracket == 0 && angle == 0 {
				endBrace := scanRustBalancedBlock(s, p)
				return p, endBrace, true
			}
			p++
			continue
		}
		p++
	}
	return n, n, false
}

func scanRustBalancedBlock(s string, openBraceIdx int) int {
	n := len(s)
	depth := 1
	p := openBraceIdx + 1
	for p < n && depth > 0 {
		if next, ok := skipRustNonCode(s, p); ok {
			p = next
			continue
		}
		switch s[p] {
		case '{':
			depth++
		case '}':
			depth--
		}
		p++
	}
	return p
}

func skipRustMacroRulesBody(s string, start int) (int, bool) {
	n := len(s)
	p := skipRustWSAndComments(s, start)
	if p < n && isRustIdentStart(s[p]) {
		_, p = readRustIdent(s, p)
		p = skipRustWSAndComments(s, p)
	}
	if p >= n {
		return p, false
	}
	var openCh, closeCh byte
	switch s[p] {
	case '{':
		openCh, closeCh = '{', '}'
	case '(':
		openCh, closeCh = '(', ')'
	case '[':
		openCh, closeCh = '[', ']'
	default:
		return p, false
	}
	depth := 1
	p++
	for p < n && depth > 0 {
		if next, ok := skipRustNonCode(s, p); ok {
			p = next
			continue
		}
		if s[p] == openCh {
			depth++
		} else if s[p] == closeCh {
			depth--
		}
		p++
	}
	if openCh != '{' {
		p = skipRustWSAndComments(s, p)
		if p < n && s[p] == ';' {
			p++
		}
	}
	return p, true
}
