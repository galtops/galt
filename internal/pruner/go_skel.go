// Package pruner implements deterministic workspace context pruning, AST and
// lexical signature skeletonization for Go, Python, and Rust, git diff hunk
// extraction, symlink-contained file search, and greedy token-budget packing.
//
// Why skeletonize before prompt assembly:
// Raw repository files typically spend 75-85% of their tokens inside imperative
// function bodies that are irrelevant unless the task specifically modifies or
// calls into their internals. Replacing unreferenced function bodies with
// `{ /* ... */ }` (Go/Rust) or `    ...` (Python) while preserving package
// headers, imports, types/structs/interfaces/traits, doc comments, and full
// function signatures retains complete architectural and type-checking context
// at roughly 15-25% of the raw token cost.
package pruner

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

// ErrBinaryContent is returned when a buffer contains NUL bytes in its header
// window and cannot be safely skeletonized as UTF-8 source text.
var ErrBinaryContent = errors.New("pruner: binary content rejected")

const (
	binaryCheckWindowBytes  = 512
	defaultExcerptHeadLines = 40
	defaultExcerptTailLines = 20
)

type byteSpanReplacement struct {
	start       int
	end         int
	replacement string
}

// SkeletonizeGo parses Go source bytes using go/token and go/parser
// (parser.ParseComments) and elides unreferenced function and method bodies to
// `{ /* ... */ }`.
//
// Preserved verbatim:
//   - Package doc comments and package clause
//   - Import declarations
//   - const, var, and type declarations (structs, interfaces, type aliases,
//     generic type parameters, field tags, and doc comments)
//   - Function and method signatures (receivers, generic parameters, parameter
//     names/types, return types) and their doc comments
//   - Full bodies for any *ast.FuncDecl whose name (fn.Name.Name), receiver
//     type name (RecvType), or qualified method name (RecvType.Method) is marked
//     true in keepBodies
//
// If src contains WIP syntax errors, SkeletonizeGo gracefully falls back to a
// line-bounded head/tail excerpt rather than failing the pruner pipeline.
func SkeletonizeGo(src []byte, keepBodies map[string]bool) (string, error) {
	out, _, _, err := skeletonizeGoDetail(src, keepBodies)
	return out, err
}

func skeletonizeGoDetail(src []byte, keepBodies map[string]bool) (out string, keptBodies int, usedFallback bool, err error) {
	if isBinaryBuffer(src) {
		return "", 0, false, ErrBinaryContent
	}
	if len(bytes.TrimSpace(src)) == 0 {
		return "", 0, false, nil
	}

	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, "src.go", src, parser.ParseComments)
	if parseErr != nil || file == nil {
		return buildHeadTailExcerpt(src, defaultExcerptHeadLines, defaultExcerptTailLines), 0, true, nil
	}

	var spans []byteSpanReplacement

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			if shouldKeepGoFunc(d, keepBodies) {
				keptBodies++
				continue
			}
			span, ok := blockReplacementSpan(fset, src, d.Body)
			if !ok {
				return buildHeadTailExcerpt(src, defaultExcerptHeadLines, defaultExcerptTailLines), 0, true, nil
			}
			spans = append(spans, span)

		case *ast.GenDecl:
			// Preserve const, type, and import blocks verbatim. For top-level var
			// declarations initialized to multi-line function literals, elide the
			// closure body unless the variable name is in keepBodies.
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if shouldKeepGoValueSpec(vs, keepBodies) {
					keptBodies++
					continue
				}
				for _, val := range vs.Values {
					lit, ok := val.(*ast.FuncLit)
					if !ok || lit.Body == nil {
						continue
					}
					startPos := fset.PositionFor(lit.Body.Lbrace, false)
					endPos := fset.PositionFor(lit.Body.Rbrace, false)
					if endPos.Line <= startPos.Line {
						continue
					}
					span, ok := blockReplacementSpan(fset, src, lit.Body)
					if ok {
						spans = append(spans, span)
					}
				}
			}
		}
	}

	spliced, ok := applySpanReplacements(src, spans)
	if !ok {
		return buildHeadTailExcerpt(src, defaultExcerptHeadLines, defaultExcerptTailLines), 0, true, nil
	}
	return normalizeSkeletonWhitespace(spliced), keptBodies, false, nil
}

func shouldKeepGoFunc(fn *ast.FuncDecl, keepBodies map[string]bool) bool {
	if len(keepBodies) == 0 || fn == nil || fn.Name == nil {
		return false
	}
	if keepBodies[fn.Name.Name] {
		return true
	}
	if recv := receiverTypeName(fn.Recv); recv != "" {
		if keepBodies[recv] || keepBodies[recv+"."+fn.Name.Name] {
			return true
		}
	}
	return false
}

func shouldKeepGoValueSpec(vs *ast.ValueSpec, keepBodies map[string]bool) bool {
	if len(keepBodies) == 0 || vs == nil {
		return false
	}
	for _, ident := range vs.Names {
		if ident != nil && keepBodies[ident.Name] {
			return true
		}
	}
	return false
}

// receiverTypeName extracts the base type identifier from a method receiver
// such as `(p *Pruner)`, `(p Pruner)`, `(s *Set[T])`, or `(m *Map[K, V])`.
func receiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return unwrapTypeExprName(recv.List[0].Type)
}

func unwrapTypeExprName(expr ast.Expr) string {
	for expr != nil {
		switch t := expr.(type) {
		case *ast.Ident:
			return t.Name
		case *ast.StarExpr:
			expr = t.X
		case *ast.IndexExpr:
			expr = t.X
		case *ast.IndexListExpr:
			expr = t.X
		case *ast.ParenExpr:
			expr = t.X
		default:
			return ""
		}
	}
	return ""
}

func blockReplacementSpan(fset *token.FileSet, src []byte, body *ast.BlockStmt) (byteSpanReplacement, bool) {
	if body == nil || !body.Lbrace.IsValid() || !body.Rbrace.IsValid() {
		return byteSpanReplacement{}, false
	}
	start := fset.PositionFor(body.Lbrace, false).Offset
	rbrace := fset.PositionFor(body.Rbrace, false).Offset
	if start < 0 || rbrace <= start || rbrace >= len(src) {
		return byteSpanReplacement{}, false
	}
	if src[start] != '{' || src[rbrace] != '}' {
		return byteSpanReplacement{}, false
	}
	return byteSpanReplacement{
		start:       start,
		end:         rbrace + 1,
		replacement: "{ /* ... */ }",
	}, true
}

func applySpanReplacements(src []byte, spans []byteSpanReplacement) (string, bool) {
	if len(spans) == 0 {
		return string(src), true
	}
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].start < spans[j].start
	})
	var b strings.Builder
	b.Grow(len(src) / 2)
	cursor := 0
	for _, sp := range spans {
		if sp.start < cursor || sp.end < sp.start || sp.end > len(src) {
			return "", false
		}
		b.Write(src[cursor:sp.start])
		b.WriteString(sp.replacement)
		cursor = sp.end
	}
	b.Write(src[cursor:])
	return b.String(), true
}

func isBinaryBuffer(data []byte) bool {
	window := data
	if len(window) > binaryCheckWindowBytes {
		window = window[:binaryCheckWindowBytes]
	}
	return bytes.IndexByte(window, 0) >= 0
}

// buildHeadTailExcerpt produces a deterministic line-bounded head/tail excerpt
// for files that cannot be AST-skeletonized (such as WIP files with syntax
// errors or unstructured text files).
func buildHeadTailExcerpt(src []byte, headLines, tailLines int) string {
	normalized := strings.ReplaceAll(string(src), "\r\n", "\n")
	trimmedAll := strings.TrimRight(normalized, "\n")
	if strings.TrimSpace(trimmedAll) == "" {
		return ""
	}
	lines := strings.Split(trimmedAll, "\n")
	if headLines <= 0 {
		headLines = defaultExcerptHeadLines
	}
	if tailLines < 0 {
		tailLines = defaultExcerptTailLines
	}
	if len(lines) <= headLines+tailLines+2 {
		return trimmedAll + "\n"
	}
	omitted := len(lines) - headLines - tailLines
	var b strings.Builder
	for i := 0; i < headLines; i++ {
		b.WriteString(lines[i])
		b.WriteByte('\n')
	}
	fmt.Fprintf(&b, "// ... [omitted %d lines] ...\n", omitted)
	for i := len(lines) - tailLines; i < len(lines); i++ {
		b.WriteString(lines[i])
		b.WriteByte('\n')
	}
	return b.String()
}

func normalizeSkeletonWhitespace(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	var out []string
	blankRun := 0
	for _, line := range lines {
		clean := strings.TrimRight(line, " \t\r")
		if clean == "" {
			blankRun++
			if blankRun > 1 {
				continue
			}
			out = append(out, "")
			continue
		}
		blankRun = 0
		out = append(out, clean)
	}
	res := strings.TrimSpace(strings.Join(out, "\n"))
	if res == "" {
		return ""
	}
	return res + "\n"
}
