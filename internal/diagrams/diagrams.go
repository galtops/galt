// Package diagrams provides a zero-CGO (CGO_ENABLED=0) deterministic diagram
// DSL validator, layout engine, vector SVG compiler, and pure-Go PNG rasterizer
// supporting Mermaid (sequenceDiagram, flowchart/graph, erDiagram, stateDiagram),
// Terrastruct D2 (cloud/VPC/Kubernetes topologies), Graphviz DOT (DAGs), and
// XSS/SSRF-sanitized raw SVG.
//
// Why this package exists inside Galt:
//   - When paired with InsightForge (`POST /v1/diagrams/render`), Galt delegates
//     to InsightForge's studio-sandbox first and falls back seamlessly to this
//     built-in pure-Go compiler during rolling container deploys or offline use.
//   - Standalone open-source and commercial BYOK users get instant, deterministic,
//     line-validated SVG + PNG engineering diagrams out of the single static
//     `galt` binary with zero host Node/Chromium/Graphviz dependencies.
package diagrams

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"html"
	"image/color"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/galtops/galt/internal/brand"
)

const (
	EngineAuto     = "auto"
	EngineMermaid  = "mermaid"
	EngineD2       = "d2"
	EngineGraphviz = "graphviz"
	EngineSVG      = "svg"

	FormatSVG  = "svg"
	FormatPNG  = "png"
	FormatBoth = "both"

	ThemeLight   = "light"
	ThemeDark    = "dark"
	ThemeNeutral = "neutral"

	MaxDiagramSourceBytes = 256 * 1024
)

// RenderRequest configures a deterministic diagram compilation pass.
type RenderRequest struct {
	Engine       string  `json:"engine"`        // auto | mermaid | d2 | graphviz | svg
	Source       string  `json:"source"`        // Declarative diagram DSL or SVG source
	OutputFormat string  `json:"output_format"` // svg | png | both
	Theme        string  `json:"theme"`         // light | dark | neutral
	Title        string  `json:"title,omitempty"`
	Scale        float64 `json:"scale,omitempty"`
}

// RenderResult matches InsightForge's structured agent-friendly diagram contract.
// Syntax errors return Valid=false with Line and Error populated (and nil Go error)
// so autonomous LLM tool loops self-repair bad DSL syntax in one turn.
type RenderResult struct {
	Valid     bool     `json:"valid"`
	Engine    string   `json:"engine"`
	Diagram   string   `json:"diagram_kind,omitempty"`
	SVG       string   `json:"svg,omitempty"`
	PNGBytes  []byte   `json:"-"`
	PNGBase64 string   `json:"png_base64,omitempty"`
	Width     int      `json:"width,omitempty"`
	Height    int      `json:"height,omitempty"`
	Line      int      `json:"line,omitempty"`
	Error     string   `json:"error,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
	RenderMS  int64    `json:"render_ms"`
	Backend   string   `json:"backend,omitempty"`
}

// DetectEngine inspects source headers to determine the diagram DSL engine.
func DetectEngine(requested, source string) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	switch req {
	case EngineMermaid, "mmd":
		return EngineMermaid
	case EngineD2:
		return EngineD2
	case EngineGraphviz, "dot":
		return EngineGraphviz
	case EngineSVG:
		return EngineSVG
	}

	trimmed := strings.TrimSpace(source)
	lower := strings.ToLower(trimmed)
	for _, rawLine := range strings.Split(trimmed, "\n") {
		ln := strings.TrimSpace(rawLine)
		if ln == "" || strings.HasPrefix(ln, "%%") || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") {
			continue
		}
		ll := strings.ToLower(ln)
		switch {
		case strings.HasPrefix(ll, "<svg") || strings.HasPrefix(ll, "<?xml"):
			return EngineSVG
		case strings.HasPrefix(ll, "flowchart ") || ll == "flowchart" ||
			strings.HasPrefix(ll, "graph ") ||
			strings.HasPrefix(ll, "sequencediagram") ||
			strings.HasPrefix(ll, "erdiagram") ||
			strings.HasPrefix(ll, "statediagram") ||
			strings.HasPrefix(ll, "classdiagram"):
			return EngineMermaid
		case strings.HasPrefix(ll, "digraph") || strings.HasPrefix(ll, "strict digraph") ||
			strings.HasPrefix(ll, "strict graph") || (strings.HasPrefix(ll, "graph ") && strings.Contains(lower, "{")):
			return EngineGraphviz
		default:
			return EngineD2
		}
	}
	return EngineMermaid
}

// SourceExtension returns the canonical source file suffix for engine.
func SourceExtension(engine string) string {
	switch DetectEngine(engine, "") {
	case EngineD2:
		return ".d2"
	case EngineGraphviz:
		return ".dot"
	case EngineSVG:
		return ".svg"
	default:
		return ".mmd"
	}
}

// Render validates and compiles req into crisp SVG and/or PNG outputs.
func Render(req RenderRequest) (RenderResult, error) {
	start := time.Now()
	if len(req.Source) > MaxDiagramSourceBytes {
		return RenderResult{}, fmt.Errorf("diagrams: source size %d exceeds %d-byte safety limit", len(req.Source), MaxDiagramSourceBytes)
	}
	src := strings.TrimSpace(req.Source)
	if src == "" {
		return RenderResult{
			Valid:    false,
			Engine:   DetectEngine(req.Engine, ""),
			Line:     1,
			Error:    "diagram source is empty",
			RenderMS: time.Since(start).Milliseconds(),
			Backend:  brand.AppName + ":builtin",
		}, nil
	}
	// Strip accidental surrounding ```mermaid / ```d2 markdown fences if a model included them.
	src = stripMarkdownDiagramFence(src)

	engine := DetectEngine(req.Engine, src)
	outFmt := normalizeOutputFormat(req.OutputFormat)
	theme := normalizeTheme(req.Theme)
	palette := PaletteForTheme(theme)
	scale := req.Scale
	if scale <= 0 {
		scale = 2.0
	}

	var svgText string
	var scene drawScene
	var diagKind string
	var warnings []string

	switch engine {
	case EngineSVG:
		sanitized, w, h, lineNo, synErr := sanitizeAndValidateRawSVG(src)
		if synErr != "" {
			return RenderResult{
				Valid:    false,
				Engine:   engine,
				Line:     lineNo,
				Error:    synErr,
				RenderMS: time.Since(start).Milliseconds(),
				Backend:  brand.AppName + ":builtin",
			}, nil
		}
		svgText = sanitized
		diagKind = "raw_svg"
		scene = buildFallbackSVGPreviewScene(w, h, req.Title, palette)

	case EngineMermaid:
		var lineNo int
		var synErr string
		svgText, scene, diagKind, warnings, lineNo, synErr = compileMermaid(src, req.Title, palette)
		if synErr != "" {
			return RenderResult{
				Valid:    false,
				Engine:   engine,
				Line:     lineNo,
				Error:    synErr,
				RenderMS: time.Since(start).Milliseconds(),
				Backend:  brand.AppName + ":builtin",
			}, nil
		}

	case EngineD2:
		var lineNo int
		var synErr string
		svgText, scene, diagKind, warnings, lineNo, synErr = compileD2(src, req.Title, palette)
		if synErr != "" {
			return RenderResult{
				Valid:    false,
				Engine:   engine,
				Line:     lineNo,
				Error:    synErr,
				RenderMS: time.Since(start).Milliseconds(),
				Backend:  brand.AppName + ":builtin",
			}, nil
		}

	case EngineGraphviz:
		var lineNo int
		var synErr string
		svgText, scene, diagKind, warnings, lineNo, synErr = compileGraphviz(src, req.Title, palette)
		if synErr != "" {
			return RenderResult{
				Valid:    false,
				Engine:   engine,
				Line:     lineNo,
				Error:    synErr,
				RenderMS: time.Since(start).Milliseconds(),
				Backend:  brand.AppName + ":builtin",
			}, nil
		}

	default:
		return RenderResult{}, fmt.Errorf("diagrams: unsupported engine %q", req.Engine)
	}

	res := RenderResult{
		Valid:    true,
		Engine:   engine,
		Diagram:  diagKind,
		Width:    scene.Width,
		Height:   scene.Height,
		Warnings: warnings,
		Backend:  brand.AppName + ":builtin",
	}
	if outFmt == FormatSVG || outFmt == FormatBoth {
		res.SVG = svgText
	}
	if outFmt == FormatPNG || outFmt == FormatBoth {
		pngBytes, err := rasterizeScenePNG(scene, scale)
		if err != nil {
			return RenderResult{}, fmt.Errorf("diagrams: rasterize png: %w", err)
		}
		res.PNGBytes = pngBytes
		res.PNGBase64 = base64.StdEncoding.EncodeToString(pngBytes)
	}
	res.RenderMS = time.Since(start).Milliseconds()
	return res, nil
}

// --- Intermediate Topology / Sequence / ERD IR ---

type nodeShape string

const (
	shapeRect     nodeShape = "rect"
	shapeRounded  nodeShape = "rounded"
	shapeCylinder nodeShape = "cylinder"
	shapeDiamond  nodeShape = "diamond"
	shapeHexagon  nodeShape = "hexagon"
	shapeTable    nodeShape = "table"
)

type graphIR struct {
	Direction string // "LR" or "TD"
	Title     string
	Zones     []*zoneIR
	Nodes     []*nodeIR
	NodeMap   map[string]*nodeIR
	Edges     []edgeIR
}

type zoneIR struct {
	ID       string
	Label    string
	ParentID string
	NodeIDs  []string
}

type tableCol struct {
	Type    string
	Name    string
	Key     string // PK, FK, UK
	Comment string
}

type nodeIR struct {
	ID      string
	Label   string
	Shape   nodeShape
	ZoneID  string
	Columns []tableCol
}

type edgeIR struct {
	From       string
	To         string
	Label      string
	Dashed     bool
	Bidirect   bool
	LeftCard   string
	RightCard  string
	SourceLine int
}

type seqParticipant struct {
	ID    string
	Label string
	Actor bool
}

type seqEvent struct {
	Kind       string // "msg", "note", "block_start", "block_else", "block_end"
	From       string
	To         string
	Label      string
	Dashed     bool
	BlockTitle string
}

type sequenceIR struct {
	Title        string
	AutoNumber   bool
	Participants []seqParticipant
	PartIndex    map[string]int
	Events       []seqEvent
}

// --- Mermaid Compiler (sequenceDiagram, flowchart/graph, erDiagram, stateDiagram) ---

func splitUnquotedMermaidSemicolons(line string) []string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "%%") || !strings.Contains(trimmed, ";") {
		return []string{line}
	}
	var out []string
	var cur strings.Builder
	var quote byte
	depth := 0
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == quote && (i == 0 || line[i-1] != '\\') {
				quote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
			cur.WriteByte(ch)
		case '[', '(', '{':
			depth++
			cur.WriteByte(ch)
		case ']', ')', '}':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(ch)
		case ';':
			// Do not split HTML character entities like `&quot;` or `&#59;`.
			isEntity := false
			s := cur.String()
			if amp := strings.LastIndexByte(s, '&'); amp >= 0 && len(s)-amp <= 10 {
				entityBody := s[amp+1:]
				if entityBody != "" && !strings.ContainsAny(entityBody, " \t<>\"'") {
					isEntity = true
				}
			}
			if depth == 0 && !isEntity {
				if seg := strings.TrimSpace(cur.String()); seg != "" {
					out = append(out, seg)
				}
				cur.Reset()
				continue
			}
			cur.WriteByte(ch)
		default:
			cur.WriteByte(ch)
		}
	}
	if seg := strings.TrimSpace(cur.String()); seg != "" {
		out = append(out, seg)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

func compileMermaid(src, titleOverride string, pal ThemePalette) (string, drawScene, string, []string, int, string) {
	rawLines := strings.Split(src, "\n")
	var lines []string
	for _, raw := range rawLines {
		lines = append(lines, splitUnquotedMermaidSemicolons(raw)...)
	}
	headerIdx := -1
	var headerLine string
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "%%") {
			continue
		}
		headerIdx = i
		headerLine = trimmed
		break
	}
	if headerIdx < 0 {
		return "", drawScene{}, "", nil, 1, "Mermaid source contains only comments or whitespace"
	}

	hl := strings.ToLower(headerLine)
	switch {
	case strings.HasPrefix(hl, "sequencediagram"):
		seq, lineNo, errMsg := parseMermaidSequence(lines, headerIdx+1, titleOverride)
		if errMsg != "" {
			return "", drawScene{}, "", nil, lineNo, errMsg
		}
		svg, sc := renderSequenceDiagram(seq, pal)
		return svg, sc, "sequence", nil, 0, ""

	case strings.HasPrefix(hl, "erdiagram"):
		g, lineNo, errMsg := parseMermaidERD(lines, headerIdx+1, titleOverride)
		if errMsg != "" {
			return "", drawScene{}, "", nil, lineNo, errMsg
		}
		svg, sc := renderGraphDiagram(g, pal)
		return svg, sc, "erd", nil, 0, ""

	case strings.HasPrefix(hl, "statediagram"):
		g, lineNo, errMsg := parseMermaidState(lines, headerIdx+1, titleOverride)
		if errMsg != "" {
			return "", drawScene{}, "", nil, lineNo, errMsg
		}
		svg, sc := renderGraphDiagram(g, pal)
		return svg, sc, "state", nil, 0, ""

	case strings.HasPrefix(hl, "flowchart") || strings.HasPrefix(hl, "graph"):
		dir := "TD"
		fields := strings.Fields(headerLine)
		if len(fields) >= 2 {
			switch strings.ToUpper(strings.TrimSuffix(fields[1], ";")) {
			case "LR", "RL":
				dir = "LR"
			case "TD", "TB", "BT":
				dir = "TD"
			default:
				return "", drawScene{}, "", nil, headerIdx + 1, fmt.Sprintf("invalid flowchart direction %q (expected LR, TD, TB, RL, or BT)", fields[1])
			}
		}
		g, warnings, lineNo, errMsg := parseMermaidFlowchart(lines, headerIdx+1, dir, titleOverride)
		if errMsg != "" {
			return "", drawScene{}, "", nil, lineNo, errMsg
		}
		svg, sc := renderGraphDiagram(g, pal)
		return svg, sc, "flowchart", warnings, 0, ""

	default:
		return "", drawScene{}, "", nil, headerIdx + 1,
			fmt.Sprintf("unrecognized Mermaid diagram header %q (expected flowchart, graph, sequenceDiagram, erDiagram, or stateDiagram-v2)", headerLine)
	}
}

var seqMsgRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+?)\s*(-->>|--[xX]|--\)|-->|->>|-[xX]|-\)|->)\s*([+-]?)([A-Za-z0-9_.-]+)\s*:\s*(.+)$`)

func parseMermaidSequence(lines []string, startIdx int, titleOverride string) (sequenceIR, int, string) {
	ir := sequenceIR{
		Title:     strings.TrimSpace(titleOverride),
		PartIndex: make(map[string]int),
	}
	ensurePart := func(id, label string, actor bool) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if idx, ok := ir.PartIndex[id]; ok {
			if label != "" && ir.Participants[idx].Label == id {
				ir.Participants[idx].Label = label
			}
			return
		}
		if strings.TrimSpace(label) == "" {
			label = id
		}
		ir.PartIndex[id] = len(ir.Participants)
		ir.Participants = append(ir.Participants, seqParticipant{
			ID:    id,
			Label: cleanQuotes(label),
			Actor: actor,
		})
	}

	var blockStack []int
	for i := startIdx; i < len(lines); i++ {
		lineNo := i + 1
		ln := strings.TrimSpace(lines[i])
		if ln == "" || strings.HasPrefix(ln, "%%") {
			continue
		}
		lower := strings.ToLower(ln)

		switch {
		case strings.HasPrefix(lower, "title:") || strings.HasPrefix(lower, "title "):
			t := strings.TrimSpace(ln[len("title"):])
			t = strings.TrimPrefix(t, ":")
			if ir.Title == "" {
				ir.Title = cleanQuotes(strings.TrimSpace(t))
			}

		case lower == "autonumber":
			ir.AutoNumber = true

		case strings.HasPrefix(lower, "participant ") || strings.HasPrefix(lower, "actor "):
			isActor := strings.HasPrefix(lower, "actor ")
			rest := strings.TrimSpace(ln[strings.IndexByte(ln, ' ')+1:])
			id, alias := splitParticipantAlias(rest)
			if id == "" {
				return ir, lineNo, "invalid participant declaration: missing identifier"
			}
			ensurePart(id, alias, isActor)

		case strings.HasPrefix(lower, "activate ") || strings.HasPrefix(lower, "deactivate "):
			continue

		case strings.HasPrefix(lower, "note "):
			colonIdx := strings.IndexByte(ln, ':')
			if colonIdx < 0 {
				return ir, lineNo, "sequence Note requires ': <text>'"
			}
			targetSpec := strings.TrimSpace(ln[len("note "):colonIdx])
			noteText := strings.TrimSpace(ln[colonIdx+1:])
			for _, kw := range []string{"right of ", "left of ", "over "} {
				if strings.HasPrefix(strings.ToLower(targetSpec), kw) {
					targetSpec = strings.TrimSpace(targetSpec[len(kw):])
					break
				}
			}
			parts := strings.Split(targetSpec, ",")
			fromID := strings.TrimSpace(parts[0])
			toID := fromID
			if len(parts) > 1 {
				toID = strings.TrimSpace(parts[1])
			}
			ensurePart(fromID, "", false)
			ensurePart(toID, "", false)
			ir.Events = append(ir.Events, seqEvent{
				Kind:  "note",
				From:  fromID,
				To:    toID,
				Label: cleanQuotes(noteText),
			})

		case hasAnyWordPrefix(lower, "alt", "opt", "loop", "par", "critical", "rect", "box"):
			kw, tail := splitFirstToken(ln)
			blockStack = append(blockStack, lineNo)
			ir.Events = append(ir.Events, seqEvent{
				Kind:       "block_start",
				BlockTitle: strings.ToUpper(kw) + " " + cleanQuotes(tail),
			})

		case strings.HasPrefix(lower, "else") || strings.HasPrefix(lower, "and "):
			if len(blockStack) == 0 {
				return ir, lineNo, fmt.Sprintf("unexpected %q outside alt/par block", ln)
			}
			_, tail := splitFirstToken(ln)
			ir.Events = append(ir.Events, seqEvent{
				Kind:       "block_else",
				BlockTitle: "ELSE " + cleanQuotes(tail),
			})

		case lower == "end":
			if len(blockStack) == 0 {
				return ir, lineNo, "unmatched 'end' in sequenceDiagram"
			}
			blockStack = blockStack[:len(blockStack)-1]
			ir.Events = append(ir.Events, seqEvent{Kind: "block_end"})

		default:
			m := seqMsgRe.FindStringSubmatch(ln)
			if m == nil {
				return ir, lineNo, fmt.Sprintf("invalid sequenceDiagram statement %q (expected 'A->>B: message', participant, Note, or alt/loop/end)", ln)
			}
			fromID, arrow, toID, msgText := m[1], m[2], m[4], strings.TrimSpace(m[5])
			ensurePart(fromID, "", false)
			ensurePart(toID, "", false)
			ir.Events = append(ir.Events, seqEvent{
				Kind:   "msg",
				From:   fromID,
				To:     toID,
				Label:  cleanQuotes(msgText),
				Dashed: strings.HasPrefix(arrow, "--"),
			})
		}
	}

	if len(blockStack) > 0 {
		return ir, blockStack[len(blockStack)-1], "unclosed block in sequenceDiagram (missing 'end')"
	}
	if len(ir.Participants) == 0 {
		return ir, startIdx + 1, "sequenceDiagram has zero participants or messages"
	}
	return ir, 0, ""
}

func parseMermaidFlowchart(lines []string, startIdx int, dir, titleOverride string) (*graphIR, []string, int, string) {
	g := newGraphIR(dir, titleOverride)
	var zoneStack []string
	var zoneLineStack []int
	var warnings []string

	for i := startIdx; i < len(lines); i++ {
		lineNo := i + 1
		ln := strings.TrimSpace(lines[i])
		ln = strings.TrimSuffix(ln, ";")
		if ln == "" || strings.HasPrefix(ln, "%%") {
			continue
		}
		lower := strings.ToLower(ln)

		if strings.HasPrefix(lower, "classdef ") || strings.HasPrefix(lower, "class ") ||
			strings.HasPrefix(lower, "style ") || strings.HasPrefix(lower, "linkstyle ") ||
			strings.HasPrefix(lower, "click ") || strings.HasPrefix(lower, "direction ") {
			continue
		}

		if strings.HasPrefix(lower, "subgraph ") {
			rest := strings.TrimSpace(ln[len("subgraph "):])
			zid, zlabel, zErr := parseSubgraphHeader(rest, len(g.Zones)+1)
			if zErr != "" {
				return nil, nil, lineNo, zErr
			}
			parent := ""
			if len(zoneStack) > 0 {
				parent = zoneStack[len(zoneStack)-1]
			}
			g.Zones = append(g.Zones, &zoneIR{
				ID:       zid,
				Label:    zlabel,
				ParentID: parent,
			})
			zoneStack = append(zoneStack, zid)
			zoneLineStack = append(zoneLineStack, lineNo)
			continue
		}

		if lower == "end" {
			if len(zoneStack) == 0 {
				return nil, nil, lineNo, "unmatched 'end' in flowchart (no open subgraph)"
			}
			zoneStack = zoneStack[:len(zoneStack)-1]
			zoneLineStack = zoneLineStack[:len(zoneLineStack)-1]
			continue
		}

		if errMsg := validateBalancedDelimiters(ln); errMsg != "" {
			return nil, nil, lineNo, errMsg
		}

		activeZone := ""
		if len(zoneStack) > 0 {
			activeZone = zoneStack[len(zoneStack)-1]
		}
		if errMsg := parseFlowchartStatement(g, ln, activeZone, lineNo); errMsg != "" {
			return nil, nil, lineNo, errMsg
		}
	}

	if len(zoneLineStack) > 0 {
		return nil, nil, zoneLineStack[len(zoneLineStack)-1], "unclosed 'subgraph' in flowchart (missing 'end')"
	}
	if len(g.Nodes) == 0 {
		return nil, nil, startIdx + 1, "flowchart defines zero nodes"
	}
	return g, warnings, 0, ""
}

func parseFlowchartStatement(g *graphIR, ln string, zoneID string, lineNo int) string {
	// Tokenize edge operators: `-->|label|`, `-.->|label|`, `-->`, `-.->`, `==>`, `<-->`, `---`, `-- text -->`
	segments, ops, errMsg := splitFlowchartChain(ln)
	if errMsg != "" {
		return errMsg
	}
	if len(segments) == 1 {
		id, label, shape, nErr := parseMermaidNodeSpec(segments[0])
		if nErr != "" {
			return nErr
		}
		g.upsertNode(id, label, shape, zoneID)
		return ""
	}

	var prevIDs []string
	for idx, seg := range segments {
		parts := strings.Split(seg, "&")
		var curIDs []string
		for _, p := range parts {
			id, label, shape, nErr := parseMermaidNodeSpec(strings.TrimSpace(p))
			if nErr != "" {
				return nErr
			}
			g.upsertNode(id, label, shape, zoneID)
			curIDs = append(curIDs, id)
		}
		if idx > 0 {
			op := ops[idx-1]
			for _, pid := range prevIDs {
				for _, cid := range curIDs {
					g.Edges = append(g.Edges, edgeIR{
						From:       pid,
						To:         cid,
						Label:      op.label,
						Dashed:     op.dashed,
						Bidirect:   op.bidirect,
						SourceLine: lineNo,
					})
				}
			}
		}
		prevIDs = curIDs
	}
	return ""
}

type flowEdgeOp struct {
	label    string
	dashed   bool
	bidirect bool
}

func splitFlowchartChain(ln string) ([]string, []flowEdgeOp, string) {
	var segs []string
	var ops []flowEdgeOp
	inQuote := byte(0)
	bracketDepth := 0
	segStart := 0

	for i := 0; i < len(ln); i++ {
		ch := ln[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || ln[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		switch ch {
		case '[', '(', '{':
			bracketDepth++
			continue
		case ']', ')', '}':
			if bracketDepth > 0 {
				bracketDepth--
			}
			continue
		}
		if bracketDepth > 0 {
			continue
		}

		op, opLen, ok := matchFlowOperatorAt(ln[i:])
		if !ok {
			continue
		}
		left := strings.TrimSpace(ln[segStart:i])
		if left == "" {
			return nil, nil, fmt.Sprintf("missing source node before arrow in %q", ln)
		}
		segs = append(segs, left)
		i += opLen
		// Optional `|label|` immediately after arrow when inline text was not already embedded.
		rest := strings.TrimLeft(ln[i:], " \t")
		consumedWS := len(ln[i:]) - len(rest)
		if op.label == "" && strings.HasPrefix(rest, "|") {
			endPipe := strings.IndexByte(rest[1:], '|')
			if endPipe < 0 {
				return nil, nil, fmt.Sprintf("unterminated '|label|' edge label in %q", ln)
			}
			op.label = cleanQuotes(strings.TrimSpace(rest[1 : 1+endPipe]))
			i += consumedWS + 1 + endPipe + 1
		}
		ops = append(ops, op)
		segStart = i
		i-- // compensate for loop i++
	}

	tail := strings.TrimSpace(ln[segStart:])
	if len(ops) > 0 && tail == "" {
		return nil, nil, fmt.Sprintf("missing target node after arrow in %q", ln)
	}
	if tail != "" {
		segs = append(segs, tail)
	}
	return segs, ops, ""
}

func matchFlowOperatorAt(s string) (flowEdgeOp, int, bool) {
	prefixes := []struct {
		tok      string
		dashed   bool
		bidirect bool
	}{
		{"<-->", false, true},
		{"<-.->", true, true},
		{"-.->", true, false},
		{"-..->", true, false},
		{"==>", false, false},
		{"-->", false, false},
		{"---", false, false},
		{"-.-", true, false},
	}
	for _, p := range prefixes {
		if strings.HasPrefix(s, p.tok) {
			return flowEdgeOp{dashed: p.dashed, bidirect: p.bidirect}, len(p.tok), true
		}
	}

	// Inline labeled edges outside node brackets/quotes:
	//   `-- label -->`, `-- label ---`, `-. label .->`, `-. label -.->`, `== label ==>`
	if len(s) > 3 && (s[2] == ' ' || s[2] == '\t') {
		switch s[:2] {
		case "--":
			if lbl, totalLen, dashed, ok := scanInlineFlowEdgeLabel(s, 2, []string{"-->", "-.->", "==>", "---"}); ok {
				return flowEdgeOp{label: lbl, dashed: dashed}, totalLen, true
			}
		case "-.":
			if lbl, totalLen, _, ok := scanInlineFlowEdgeLabel(s, 2, []string{"-.->", ".->", ".-"}); ok {
				return flowEdgeOp{label: lbl, dashed: true}, totalLen, true
			}
		case "==":
			if lbl, totalLen, _, ok := scanInlineFlowEdgeLabel(s, 2, []string{"==>"}); ok {
				return flowEdgeOp{label: lbl, dashed: false}, totalLen, true
			}
		}
	}
	return flowEdgeOp{}, 0, false
}

func scanInlineFlowEdgeLabel(s string, openLen int, closers []string) (label string, totalLen int, dashed bool, ok bool) {
	var quote byte
	for j := openLen + 1; j < len(s); j++ {
		ch := s[j]
		if quote != 0 {
			if ch == quote && s[j-1] != '\\' {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if s[j-1] != ' ' && s[j-1] != '\t' {
			continue
		}
		for _, cl := range closers {
			if strings.HasPrefix(s[j:], cl) {
				lbl := cleanQuotes(strings.TrimSpace(s[openLen:j]))
				if lbl == "" {
					return "", 0, false, false
				}
				return lbl, j + len(cl), strings.Contains(cl, "."), true
			}
		}
	}
	return "", 0, false, false
}

func parseMermaidNodeSpec(spec string) (id string, label string, shape nodeShape, errMsg string) {
	s := strings.TrimSpace(spec)
	// Strip Mermaid `:::className` style suffix if present.
	if idx := strings.Index(s, ":::"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return "", "", shapeRect, "empty node identifier"
	}

	delimIdx := strings.IndexAny(s, "[({>")
	if delimIdx < 0 {
		if strings.ContainsAny(s, " \t-><|") {
			return "", "", shapeRect, fmt.Sprintf("invalid node syntax %q", spec)
		}
		return s, "", shapeRect, ""
	}
	id = strings.TrimSpace(s[:delimIdx])
	if id == "" {
		return "", "", shapeRect, fmt.Sprintf("missing node ID before shape brackets in %q", spec)
	}
	body := strings.TrimSpace(s[delimIdx:])

	switch {
	case strings.HasPrefix(body, "[(") && strings.HasSuffix(body, ")]"):
		return id, cleanNodeLabel(body[2 : len(body)-2]), shapeCylinder, ""
	case strings.HasPrefix(body, "([") && strings.HasSuffix(body, "])"):
		return id, cleanNodeLabel(body[2 : len(body)-2]), shapeRounded, ""
	case strings.HasPrefix(body, "[[") && strings.HasSuffix(body, "]]"):
		return id, cleanNodeLabel(body[2 : len(body)-2]), shapeRect, ""
	case strings.HasPrefix(body, "{{") && strings.HasSuffix(body, "}}"):
		return id, cleanNodeLabel(body[2 : len(body)-2]), shapeHexagon, ""
	case strings.HasPrefix(body, "((") && strings.HasSuffix(body, "))"):
		return id, cleanNodeLabel(body[2 : len(body)-2]), shapeRounded, ""
	case strings.HasPrefix(body, "[") && strings.HasSuffix(body, "]"):
		return id, cleanNodeLabel(body[1 : len(body)-1]), shapeRect, ""
	case strings.HasPrefix(body, "(") && strings.HasSuffix(body, ")"):
		return id, cleanNodeLabel(body[1 : len(body)-1]), shapeRounded, ""
	case strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}"):
		return id, cleanNodeLabel(body[1 : len(body)-1]), shapeDiamond, ""
	case strings.HasPrefix(body, ">") && strings.HasSuffix(body, "]"):
		return id, cleanNodeLabel(body[1 : len(body)-1]), shapeRect, ""
	default:
		return "", "", shapeRect, fmt.Sprintf("mismatched shape brackets in node %q", spec)
	}
}

var erdRelRe = regexp.MustCompile(`^([A-Za-z0-9_.-]+)\s+([|o}{]+--[|o}{]+|[|o}{]+\.\.[|o}{]+)\s+([A-Za-z0-9_.-]+)\s*:\s*(.+)$`)

func parseMermaidERD(lines []string, startIdx int, titleOverride string) (*graphIR, int, string) {
	g := newGraphIR("LR", titleOverride)
	var activeEntity *nodeIR
	openLine := 0

	for i := startIdx; i < len(lines); i++ {
		lineNo := i + 1
		ln := strings.TrimSpace(lines[i])
		if ln == "" || strings.HasPrefix(ln, "%%") {
			continue
		}
		if activeEntity != nil {
			if ln == "}" {
				activeEntity = nil
				continue
			}
			fields := tokenizeRespectingQuotes(ln)
			if len(fields) < 2 {
				return nil, lineNo, fmt.Sprintf("ERD column %q requires '<type> <name> [PK|FK|UK]'", ln)
			}
			col := tableCol{Type: fields[0], Name: fields[1]}
			if len(fields) >= 3 {
				upper := strings.ToUpper(fields[2])
				if upper == "PK" || upper == "FK" || upper == "UK" {
					col.Key = upper
					if len(fields) >= 4 {
						col.Comment = cleanQuotes(strings.Join(fields[3:], " "))
					}
				} else {
					col.Comment = cleanQuotes(strings.Join(fields[2:], " "))
				}
			}
			activeEntity.Columns = append(activeEntity.Columns, col)
			continue
		}

		if strings.HasSuffix(ln, "{") {
			entName := cleanQuotes(strings.TrimSpace(strings.TrimSuffix(ln, "{")))
			if entName == "" {
				return nil, lineNo, "missing entity name before '{'"
			}
			activeEntity = g.upsertNode(entName, entName, shapeTable, "")
			openLine = lineNo
			continue
		}

		if m := erdRelRe.FindStringSubmatch(ln); m != nil {
			left, relOp, right, label := m[1], m[2], m[3], cleanQuotes(strings.TrimSpace(m[4]))
			g.upsertNode(left, left, shapeTable, "")
			g.upsertNode(right, right, shapeTable, "")
			lc, rc := describeERDCardinality(relOp)
			g.Edges = append(g.Edges, edgeIR{
				From:       left,
				To:         right,
				Label:      label,
				Dashed:     strings.Contains(relOp, ".."),
				LeftCard:   lc,
				RightCard:  rc,
				SourceLine: lineNo,
			})
			continue
		}

		if !strings.ContainsAny(ln, " \t{}") {
			g.upsertNode(ln, ln, shapeTable, "")
			continue
		}
		return nil, lineNo, fmt.Sprintf("invalid erDiagram statement %q", ln)
	}

	if activeEntity != nil {
		return nil, openLine, fmt.Sprintf("unclosed entity block %q in erDiagram (missing '}')", activeEntity.ID)
	}
	if len(g.Nodes) == 0 {
		return nil, startIdx + 1, "erDiagram defines zero entities"
	}
	return g, 0, ""
}

func parseMermaidState(lines []string, startIdx int, titleOverride string) (*graphIR, int, string) {
	g := newGraphIR("TD", titleOverride)
	for i := startIdx; i < len(lines); i++ {
		lineNo := i + 1
		ln := strings.TrimSpace(lines[i])
		if ln == "" || strings.HasPrefix(ln, "%%") || strings.HasPrefix(strings.ToLower(ln), "direction ") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(ln), "state ") && !strings.Contains(ln, "-->") {
			rest := strings.TrimSpace(ln[len("state "):])
			rest = strings.TrimSuffix(rest, "{")
			id, alias := splitParticipantAlias(rest)
			if id != "" {
				g.upsertNode(id, cleanQuotes(alias), shapeRounded, "")
			}
			continue
		}
		if ln == "}" {
			continue
		}
		if idx := strings.Index(ln, "-->"); idx >= 0 {
			left := strings.TrimSpace(ln[:idx])
			rightAndLabel := strings.TrimSpace(ln[idx+3:])
			right, label, _ := strings.Cut(rightAndLabel, ":")
			right = strings.TrimSpace(right)
			label = cleanQuotes(strings.TrimSpace(label))
			if left == "" || right == "" {
				return nil, lineNo, fmt.Sprintf("invalid state transition %q", ln)
			}
			fromID, fromLbl := normalizeStateID(left, "start")
			toID, toLbl := normalizeStateID(right, "end")
			g.upsertNode(fromID, fromLbl, shapeRounded, "")
			g.upsertNode(toID, toLbl, shapeRounded, "")
			g.Edges = append(g.Edges, edgeIR{
				From:       fromID,
				To:         toID,
				Label:      label,
				SourceLine: lineNo,
			})
			continue
		}
		return nil, lineNo, fmt.Sprintf("invalid stateDiagram statement %q", ln)
	}
	if len(g.Nodes) == 0 {
		return nil, startIdx + 1, "stateDiagram defines zero states"
	}
	return g, 0, ""
}

// --- Terrastruct D2 Compiler (Cloud, VPC, Kubernetes, & Architecture Topologies) ---

func compileD2(src, titleOverride string, pal ThemePalette) (string, drawScene, string, []string, int, string) {
	g := newGraphIR("LR", titleOverride)
	lines := strings.Split(src, "\n")

	type scopeFrame struct {
		prefix string
		zoneID string
		isZone bool
		lineNo int
	}
	var stack []scopeFrame

	currentPrefix := func() string {
		if len(stack) == 0 {
			return ""
		}
		return stack[len(stack)-1].prefix
	}
	currentZone := func() string {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].isZone {
				return stack[i].zoneID
			}
		}
		return ""
	}
	qualify := func(rawID string) string {
		id := strings.TrimSpace(rawID)
		if p := currentPrefix(); p != "" && !strings.HasPrefix(id, p+".") {
			// If top-level already defines rawID or rawID contains '.', check gracefully.
			if !strings.Contains(id, ".") {
				return p + "." + id
			}
		}
		return id
	}

	zoneIDSet := make(map[string]*zoneIR)

	for i, raw := range lines {
		lineNo := i + 1
		ln := stripD2Comment(raw)
		if ln == "" {
			continue
		}

		if errMsg := validateUnclosedQuote(ln); errMsg != "" {
			return "", drawScene{}, "", nil, lineNo, errMsg
		}

		if ln == "}" {
			if len(stack) == 0 {
				return "", drawScene{}, "", nil, lineNo, "unmatched '}' in D2 diagram"
			}
			stack = stack[:len(stack)-1]
			continue
		}

		lower := strings.ToLower(ln)
		if strings.HasPrefix(lower, "direction:") {
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(lower, "direction:")))
			switch val {
			case "right", "left", "lr":
				g.Direction = "LR"
			case "down", "up", "td", "tb":
				g.Direction = "TD"
			default:
				return "", drawScene{}, "", nil, lineNo, fmt.Sprintf("invalid D2 direction %q (expected right, down, left, or up)", val)
			}
			continue
		}

		// Handle D2 style/icon/shape properties inside a node or container scope (`shape: cylinder`, `style.stroke-dash: 3`).
		if strings.HasPrefix(lower, "shape:") {
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(lower, "shape:")))
			if p := currentPrefix(); p != "" {
				if z, isZ := zoneIDSet[p]; isZ && (val == "cylinder" || val == "sql_table" || val == "diamond" || val == "hexagon" || val == "queue") {
					// Convert empty leaf container into a shaped node!
					delete(zoneIDSet, p)
					removeZoneByID(g, z.ID)
					stack[len(stack)-1].isZone = false
					parentZone := ""
					if len(stack) >= 2 {
						parentZone = stack[len(stack)-2].zoneID
					}
					n := g.upsertNode(p, z.Label, mapD2Shape(val), parentZone)
					_ = n
				} else if node, ok := g.NodeMap[p]; ok {
					node.Shape = mapD2Shape(val)
				}
			}
			continue
		}
		if strings.HasPrefix(lower, "style.") || strings.HasPrefix(lower, "style:") || strings.HasPrefix(lower, "icon:") || strings.HasPrefix(lower, "near:") || strings.HasPrefix(lower, "grid-") {
			if strings.HasSuffix(ln, "{") {
				stack = append(stack, scopeFrame{prefix: currentPrefix(), zoneID: currentZone(), isZone: false, lineNo: lineNo})
			}
			continue
		}
		if strings.HasPrefix(lower, "title:") && g.Title == "" {
			g.Title = cleanQuotes(strings.TrimSpace(ln[len("title:"):]))
			continue
		}

		// Edge declaration: `a -> b: "HTTPS :443"` or `a <-> b` or `a -> b -> c`
		if idx, op, opLen := findD2ArrowOutsideQuotes(ln); idx >= 0 {
			openBlock := false
			stmt := ln
			if strings.HasSuffix(stmt, "{") {
				openBlock = true
				stmt = strings.TrimSpace(strings.TrimSuffix(stmt, "{"))
			}
			edgeLabel := ""
			if colonIdx := findColonOutsideQuotes(stmt[idx+opLen:]); colonIdx >= 0 {
				absColon := idx + opLen + colonIdx
				edgeLabel = cleanQuotes(strings.TrimSpace(stmt[absColon+1:]))
				stmt = strings.TrimSpace(stmt[:absColon])
			}
			parts, ops, eErr := splitD2EdgeChain(stmt)
			if eErr != "" {
				return "", drawScene{}, "", nil, lineNo, eErr
			}
			_ = op
			for k := 0; k+1 < len(parts); k++ {
				fromQ := qualify(parts[k])
				toQ := qualify(parts[k+1])
				g.ensureD2Endpoint(fromQ, currentZone(), zoneIDSet)
				g.ensureD2Endpoint(toQ, currentZone(), zoneIDSet)
				if ops[k] == "<-" {
					fromQ, toQ = toQ, fromQ
				}
				g.Edges = append(g.Edges, edgeIR{
					From:       fromQ,
					To:         toQ,
					Label:      edgeLabel,
					Bidirect:   ops[k] == "<->",
					Dashed:     ops[k] == "--",
					SourceLine: lineNo,
				})
			}
			if openBlock {
				stack = append(stack, scopeFrame{prefix: currentPrefix(), zoneID: currentZone(), isZone: false, lineNo: lineNo})
			}
			continue
		}

		// Container or node block opening: `vpc: "Prod VPC 10.0.0.0/16" {` or `vpc {`
		if strings.HasSuffix(ln, "{") {
			head := strings.TrimSpace(strings.TrimSuffix(ln, "{"))
			key, lbl := splitD2KeyLabel(head)
			if key == "" {
				return "", drawScene{}, "", nil, lineNo, fmt.Sprintf("missing identifier before '{' in %q", ln)
			}
			qID := qualify(key)
			if lbl == "" {
				lbl = shortLeafLabel(key)
			}
			parentZ := currentZone()
			// If we are currently inside a sql_table node, columns are nested rather than zones.
			z := &zoneIR{ID: qID, Label: lbl, ParentID: parentZ}
			g.Zones = append(g.Zones, z)
			zoneIDSet[qID] = z
			stack = append(stack, scopeFrame{prefix: qID, zoneID: qID, isZone: true, lineNo: lineNo})
			continue
		}

		// Inside a sql_table node, `id: uuid {constraint: primary_key}` defines a table column!
		if p := currentPrefix(); p != "" {
			if tbl, ok := g.NodeMap[p]; ok && tbl.Shape == shapeTable {
				colName, colType := splitD2KeyLabel(ln)
				if colName != "" {
					keyTag := ""
					if strings.Contains(lower, "primary_key") || strings.Contains(lower, "pk") {
						keyTag = "PK"
					} else if strings.Contains(lower, "foreign_key") || strings.Contains(lower, "fk") {
						keyTag = "FK"
					}
					tbl.Columns = append(tbl.Columns, tableCol{Name: colName, Type: cleanD2InlineProps(colType), Key: keyTag})
					continue
				}
			}
		}

		// Inline property `a.shape: cylinder` or node declaration `api: "API Server"`
		key, val := splitD2KeyLabel(ln)
		if key == "" {
			return "", drawScene{}, "", nil, lineNo, fmt.Sprintf("invalid D2 statement %q", ln)
		}
		if strings.HasSuffix(strings.ToLower(key), ".shape") {
			baseID := qualify(strings.TrimSuffix(key, key[len(key)-len(".shape"):]))
			n := g.upsertNode(baseID, shortLeafLabel(baseID), mapD2Shape(val), currentZone())
			n.Shape = mapD2Shape(val)
			continue
		}
		if strings.Contains(key, ".style.") {
			continue
		}
		qID := qualify(key)
		if val == "" {
			val = shortLeafLabel(key)
		}
		g.upsertNode(qID, val, shapeRect, currentZone())
	}

	if len(stack) > 0 {
		top := stack[len(stack)-1]
		return "", drawScene{}, "", nil, top.lineNo, fmt.Sprintf("unclosed '{' block for %q in D2 diagram", top.prefix)
	}

	// Convert any empty zone (container with 0 child nodes and 0 child zones) into a regular node
	// so `haproxy: "HAProxy" { ...style... }` renders cleanly as a node!
	promoteEmptyZonesToNodes(g, zoneIDSet)

	if len(g.Nodes) == 0 {
		return "", drawScene{}, "", nil, 1, "D2 diagram defines zero renderable nodes"
	}

	svg, sc := renderGraphDiagram(g, pal)
	return svg, sc, "topology", nil, 0, ""
}

// --- Graphviz DOT Compiler ---

var dotAttrRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|[A-Za-z0-9_.-]+)`)

type dotNumberedStmt struct {
	lineNo int
	text   string
}

func expandGraphvizStatements(src string) ([]dotNumberedStmt, int, string) {
	rawLines := strings.Split(src, "\n")
	var out []dotNumberedStmt
	for i, raw := range rawLines {
		lineNo := i + 1
		ln := strings.TrimSpace(stripCStyleLineComment(raw))
		if ln == "" {
			continue
		}
		if errMsg := validateUnclosedQuote(ln); errMsg != "" {
			return nil, lineNo, errMsg
		}
		var cur strings.Builder
		inQuote := false
		bracketDepth := 0
		flush := func() {
			if seg := strings.TrimSpace(cur.String()); seg != "" {
				out = append(out, dotNumberedStmt{lineNo: lineNo, text: seg})
			}
			cur.Reset()
		}
		for j := 0; j < len(ln); j++ {
			ch := ln[j]
			if inQuote {
				cur.WriteByte(ch)
				if ch == '"' && (j == 0 || ln[j-1] != '\\') {
					inQuote = false
				}
				continue
			}
			switch ch {
			case '"':
				inQuote = true
				cur.WriteByte(ch)
			case '[':
				bracketDepth++
				cur.WriteByte(ch)
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
				cur.WriteByte(ch)
			case ';':
				if bracketDepth == 0 {
					flush()
				} else {
					cur.WriteByte(ch)
				}
			case '{':
				if bracketDepth == 0 {
					head := strings.TrimSpace(cur.String())
					lowerHead := strings.ToLower(head)
					if head != "" && (strings.HasPrefix(lowerHead, "digraph") || strings.HasPrefix(lowerHead, "strict digraph") ||
						strings.HasPrefix(lowerHead, "graph") || strings.HasPrefix(lowerHead, "strict graph") ||
						strings.HasPrefix(lowerHead, "subgraph")) {
						cur.WriteByte(' ')
						cur.WriteByte('{')
						flush()
					} else {
						flush()
						out = append(out, dotNumberedStmt{lineNo: lineNo, text: "{"})
					}
				} else {
					cur.WriteByte(ch)
				}
			case '}':
				if bracketDepth == 0 {
					flush()
					out = append(out, dotNumberedStmt{lineNo: lineNo, text: "}"})
				} else {
					cur.WriteByte(ch)
				}
			default:
				cur.WriteByte(ch)
			}
		}
		flush()
	}
	return out, 0, ""
}

func compileGraphviz(src, titleOverride string, pal ThemePalette) (string, drawScene, string, []string, int, string) {
	g := newGraphIR("TD", titleOverride)
	stmts, qLine, qErr := expandGraphvizStatements(src)
	if qErr != "" {
		return "", drawScene{}, "", nil, qLine, qErr
	}

	var braceStack []int
	var zoneStack []string
	sawHeader := false

	for _, st := range stmts {
		lineNo := st.lineNo
		ln := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(st.text), ";"))
		if ln == "" {
			continue
		}
		lower := strings.ToLower(ln)

		if !sawHeader && (strings.HasPrefix(lower, "digraph") || strings.HasPrefix(lower, "strict digraph") || strings.HasPrefix(lower, "graph") || strings.HasPrefix(lower, "strict graph")) {
			sawHeader = true
			if strings.HasSuffix(ln, "{") {
				braceStack = append(braceStack, lineNo)
			}
			continue
		}
		if ln == "{" {
			braceStack = append(braceStack, lineNo)
			continue
		}
		if ln == "}" {
			if len(braceStack) == 0 {
				return "", drawScene{}, "", nil, lineNo, "unmatched '}' in Graphviz DOT"
			}
			braceStack = braceStack[:len(braceStack)-1]
			if len(zoneStack) > 0 && len(braceStack) <= len(zoneStack) {
				zoneStack = zoneStack[:len(zoneStack)-1]
			}
			continue
		}
		if !sawHeader {
			return "", drawScene{}, "", nil, lineNo, fmt.Sprintf("Graphviz DOT must start with 'digraph <Name> {' or 'graph <Name> {' (got %q)", ln)
		}

		if strings.HasPrefix(lower, "rankdir") {
			if strings.Contains(strings.ToUpper(ln), "LR") || strings.Contains(strings.ToUpper(ln), "RL") {
				g.Direction = "LR"
			}
			continue
		}
		if strings.HasPrefix(lower, "label") && strings.Contains(ln, "=") {
			_, val, _ := strings.Cut(ln, "=")
			lbl := cleanQuotes(strings.TrimSpace(val))
			if len(zoneStack) > 0 {
				zid := zoneStack[len(zoneStack)-1]
				for _, z := range g.Zones {
					if z.ID == zid {
						z.Label = lbl
					}
				}
			} else if g.Title == "" {
				g.Title = lbl
			}
			continue
		}
		if hasAnyWordPrefix(lower, "node", "edge", "graph", "rank", "fontname", "fontsize", "bgcolor", "splines", "nodesep", "ranksep") {
			continue
		}
		if strings.HasPrefix(lower, "subgraph ") {
			rest := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(ln[len("subgraph "):]), "{"))
			zid := cleanQuotes(rest)
			if zid == "" {
				zid = fmt.Sprintf("cluster_%d", len(g.Zones)+1)
			}
			parent := ""
			if len(zoneStack) > 0 {
				parent = zoneStack[len(zoneStack)-1]
			}
			g.Zones = append(g.Zones, &zoneIR{ID: zid, Label: strings.TrimPrefix(zid, "cluster_"), ParentID: parent})
			zoneStack = append(zoneStack, zid)
			if strings.HasSuffix(ln, "{") {
				braceStack = append(braceStack, lineNo)
			}
			continue
		}

		attrs, stmtBody := extractDOTBracketAttrs(ln)
		if attrs == nil && strings.Contains(ln, "[") && !strings.Contains(ln, "]") {
			return "", drawScene{}, "", nil, lineNo, fmt.Sprintf("unclosed '[' attribute list in %q", ln)
		}

		activeZone := ""
		if len(zoneStack) > 0 {
			activeZone = zoneStack[len(zoneStack)-1]
		}

		if strings.Contains(stmtBody, "->") || strings.Contains(stmtBody, "--") {
			sep := "->"
			if !strings.Contains(stmtBody, "->") {
				sep = "--"
			}
			rawNodes := strings.Split(stmtBody, sep)
			for k := range rawNodes {
				rawNodes[k] = cleanQuotes(strings.TrimSpace(rawNodes[k]))
				if rawNodes[k] == "" {
					return "", drawScene{}, "", nil, lineNo, fmt.Sprintf("missing endpoint in DOT edge %q", ln)
				}
				g.upsertNode(rawNodes[k], rawNodes[k], shapeRect, activeZone)
			}
			lbl := attrs["label"]
			dashed := strings.Contains(strings.ToLower(attrs["style"]), "dashed") || strings.Contains(strings.ToLower(attrs["style"]), "dotted")
			for k := 0; k+1 < len(rawNodes); k++ {
				g.Edges = append(g.Edges, edgeIR{
					From:       rawNodes[k],
					To:         rawNodes[k+1],
					Label:      lbl,
					Dashed:     dashed,
					Bidirect:   strings.EqualFold(attrs["dir"], "both"),
					SourceLine: lineNo,
				})
			}
			continue
		}

		nodeID := cleanQuotes(strings.TrimSpace(stmtBody))
		if nodeID == "" {
			continue
		}
		lbl := attrs["label"]
		if lbl == "" {
			lbl = nodeID
		}
		g.upsertNode(nodeID, lbl, mapD2Shape(attrs["shape"]), activeZone)
	}

	if len(braceStack) > 0 {
		return "", drawScene{}, "", nil, braceStack[len(braceStack)-1], "unclosed '{' in Graphviz DOT diagram"
	}
	if len(g.Nodes) == 0 {
		return "", drawScene{}, "", nil, 1, "Graphviz DOT diagram defines zero nodes"
	}
	svg, sc := renderGraphDiagram(g, pal)
	return svg, sc, "dag", nil, 0, ""
}

// --- Raw SVG Sanitizer & Validator ---

var (
	svgEventAttrRe   = regexp.MustCompile(`(?i)\s+on[a-z0-9_]+\s*=\s*("[^"]*"|'[^']*'|[^\s/>]+)`)
	svgExtHrefRe     = regexp.MustCompile(`(?i)\s+(?:[a-z0-9_.-]+:)?href\s*=\s*(?:"\s*(?:https?:|file:|ftp:|javascript:|vbscript:|data:\s*(?:text/html|image/svg|application/)|//)[^"]*"|'\s*(?:https?:|file:|ftp:|javascript:|vbscript:|data:\s*(?:text/html|image/svg|application/)|//)[^']*'|\s*(?:https?:|file:|ftp:|javascript:|vbscript:|data:\s*(?:text/html|image/svg|application/)|//)[^\s/>]*)`)
	svgAnyHrefRe     = regexp.MustCompile(`(?i)\s+(?:[a-z0-9_.-]+:)?href\s*=\s*("[^"]*"|'[^']*'|[^\s/>]+)`)
	svgBlockedTagRes = []*regexp.Regexp{
		regexp.MustCompile(`(?is)<\s*foreignObject\b[^>]*>.*?<\s*/\s*foreignObject\s*>`),
		regexp.MustCompile(`(?is)<\s*script\b[^>]*>.*?<\s*/\s*script\s*>`),
		regexp.MustCompile(`(?is)<\s*iframe\b[^>]*>.*?<\s*/\s*iframe\s*>`),
		regexp.MustCompile(`(?is)<\s*object\b[^>]*>.*?<\s*/\s*object\s*>`),
		regexp.MustCompile(`(?is)<\s*embed\b[^>]*>.*?<\s*/\s*embed\s*>`),
	}
	svgScriptSCRe = regexp.MustCompile(`(?is)<\s*(script|foreignObject|iframe|object|embed)\b[^>]*/\s*>`)
)

func sanitizeAndValidateRawSVG(src string) (cleanSVG string, width int, height int, lineNo int, errMsg string) {
	dec := xml.NewDecoder(strings.NewReader(src))
	sawSVG := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			ln, _ := dec.InputPos()
			if ln <= 0 {
				ln = 1
			}
			return "", 0, 0, ln, fmt.Sprintf("invalid SVG XML syntax: %v", err)
		}
		if se, ok := tok.(xml.StartElement); ok && !sawSVG {
			if !strings.EqualFold(se.Name.Local, "svg") {
				return "", 0, 0, 1, fmt.Sprintf("expected root <svg> element, got <%s>", se.Name.Local)
			}
			sawSVG = true
			for _, a := range se.Attr {
				switch strings.ToLower(a.Name.Local) {
				case "width":
					width = parseSVGDimension(a.Value, 800)
				case "height":
					height = parseSVGDimension(a.Value, 500)
				}
			}
		}
	}
	if !sawSVG {
		return "", 0, 0, 1, "SVG input contains no <svg> root element"
	}
	cleaned := src
	for _, re := range svgBlockedTagRes {
		cleaned = re.ReplaceAllString(cleaned, "")
	}
	cleaned = svgScriptSCRe.ReplaceAllString(cleaned, "")
	cleaned = svgEventAttrRe.ReplaceAllString(cleaned, "")
	cleaned = svgExtHrefRe.ReplaceAllString(cleaned, "")
	cleaned = svgAnyHrefRe.ReplaceAllStringFunc(cleaned, func(attr string) string {
		eq := strings.IndexByte(attr, '=')
		if eq < 0 {
			return attr
		}
		rawVal := strings.TrimSpace(attr[eq+1:])
		rawVal = cleanQuotes(rawVal)
		unescaped := html.UnescapeString(rawVal)
		var norm strings.Builder
		for i := 0; i < len(unescaped); i++ {
			if unescaped[i] > 0x20 {
				norm.WriteByte(unescaped[i])
			}
		}
		lowerVal := strings.ToLower(norm.String())
		if lowerVal == "" || strings.HasPrefix(lowerVal, "#") {
			return attr
		}
		if strings.HasPrefix(lowerVal, "data:image/png;") ||
			strings.HasPrefix(lowerVal, "data:image/jpeg;") ||
			strings.HasPrefix(lowerVal, "data:image/gif;") ||
			strings.HasPrefix(lowerVal, "data:image/webp;") {
			return attr
		}
		return ""
	})
	if width <= 0 {
		width = 800
	}
	if height <= 0 {
		height = 500
	}
	return cleaned, width, height, 0, ""
}

func buildFallbackSVGPreviewScene(w, h int, title string, pal ThemePalette) drawScene {
	if title == "" {
		title = "Sanitized Vector SVG"
	}
	sc := drawScene{Width: max(320, w), Height: max(180, h), Title: title, Palette: pal}
	sc.Rects = append(sc.Rects, sceneRect{
		X: 20, Y: 20, W: sc.Width - 40, H: sc.Height - 40,
		Fill: pal.NodeFill, Stroke: pal.NodeBorder,
	})
	sc.Texts = append(sc.Texts, sceneText{
		X: sc.Width / 2, Y: sc.Height / 2, Text: title, Color: pal.TextPrimary, Centered: true, Scale: 2,
	})
	return sc
}

// --- Deterministic Topological Graph Layout & Vector SVG + Scene Renderer ---

type positionedNode struct {
	node       *nodeIR
	rank       int
	row        int
	x, y, w, h int
}

func renderGraphDiagram(g *graphIR, pal ThemePalette) (string, drawScene) {
	// 1. Compute longest-path DAG ranks after breaking cyclic feedback back-edges
	// via deterministic DFS so cyclic graphs (e.g. stateDiagram-v2) never collapse
	// downstream cycle nodes onto Rank 0!
	rawAdj := make(map[string][]string, len(g.Nodes))
	rawInDeg := make(map[string]int, len(g.Nodes))
	for _, n := range g.Nodes {
		rawInDeg[n.ID] = 0
	}
	for _, e := range g.Edges {
		if e.From != e.To {
			rawAdj[e.From] = append(rawAdj[e.From], e.To)
			rawInDeg[e.To]++
		}
	}

	const (
		dfsWhite = 0
		dfsGray  = 1
		dfsBlack = 2
	)
	dfsColor := make(map[string]int, len(g.Nodes))
	adj := make(map[string][]string, len(g.Nodes))
	inDeg := make(map[string]int, len(g.Nodes))
	for _, n := range g.Nodes {
		inDeg[n.ID] = 0
	}
	var buildAcyclic func(u string)
	buildAcyclic = func(u string) {
		dfsColor[u] = dfsGray
		for _, v := range rawAdj[u] {
			if dfsColor[v] == dfsGray {
				// Drop feedback back-edge to active DFS ancestor for rank layout.
				continue
			}
			adj[u] = append(adj[u], v)
			inDeg[v]++
			if dfsColor[v] == dfsWhite {
				buildAcyclic(v)
			}
		}
		dfsColor[u] = dfsBlack
	}
	for _, n := range g.Nodes {
		if rawInDeg[n.ID] == 0 && dfsColor[n.ID] == dfsWhite {
			buildAcyclic(n.ID)
		}
	}
	for _, n := range g.Nodes {
		if dfsColor[n.ID] == dfsWhite {
			buildAcyclic(n.ID)
		}
	}

	ranks := make(map[string]int, len(g.Nodes))
	var queue []string
	for _, n := range g.Nodes {
		if inDeg[n.ID] == 0 {
			queue = append(queue, n.ID)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if ranks[cur]+1 > ranks[nxt] && ranks[cur]+1 < len(g.Nodes) {
				ranks[nxt] = ranks[cur] + 1
			}
			inDeg[nxt]--
			if inDeg[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
	}
	// Group nodes within the same Zone closely when unranked.
	maxRank := 0
	byRank := make(map[int][]*nodeIR)
	for _, n := range g.Nodes {
		r := ranks[n.ID]
		if r > maxRank {
			maxRank = r
		}
		byRank[r] = append(byRank[r], n)
	}
	for r := range byRank {
		sort.SliceStable(byRank[r], func(i, j int) bool {
			if byRank[r][i].ZoneID != byRank[r][j].ZoneID {
				return byRank[r][i].ZoneID < byRank[r][j].ZoneID
			}
			return false
		})
	}

	titleOffset := 24
	if strings.TrimSpace(g.Title) != "" {
		titleOffset = 58
	}
	zoneDepth := computeMaxZoneDepth(g.Zones)
	marginX, marginY := 48+zoneDepth*22, titleOffset+24+zoneDepth*36
	colGap, rowGap := 118, 60

	posByID := make(map[string]*positionedNode, len(g.Nodes))
	isLR := g.Direction == "LR"

	// Measure node sizes based on label length & ERD columns.
	nodeSize := func(n *nodeIR) (int, int) {
		lines := strings.Split(n.Label, "\n")
		maxChars := 8
		for _, l := range lines {
			if len(l) > maxChars {
				maxChars = len(l)
			}
		}
		if n.Shape == shapeTable && len(n.Columns) > 0 {
			for _, c := range n.Columns {
				rowLen := len(c.Key) + len(c.Type) + len(c.Name) + 6
				if rowLen > maxChars {
					maxChars = rowLen
				}
			}
			w := max(190, min(360, maxChars*8+28))
			h := 34 + len(n.Columns)*22 + 10
			return w, h
		}
		w := max(140, min(310, maxChars*8+36))
		h := max(52, len(lines)*20+28)
		if n.Shape == shapeDiamond {
			w += 28
			h += 16
		}
		return w, h
	}

	canvasW, canvasH := 400, 240
	if isLR {
		curX := marginX
		for r := 0; r <= maxRank; r++ {
			colNodes := byRank[r]
			if len(colNodes) == 0 {
				continue
			}
			colMaxW := 140
			curY := marginY + 24
			prevZone := ""
			for idx, n := range colNodes {
				if idx > 0 && n.ZoneID != prevZone {
					curY += 32
				}
				w, h := nodeSize(n)
				if w > colMaxW {
					colMaxW = w
				}
				posByID[n.ID] = &positionedNode{node: n, rank: r, row: idx, x: curX, y: curY, w: w, h: h}
				curY += h + rowGap
				prevZone = n.ZoneID
			}
			if curY+32 > canvasH {
				canvasH = curY + 32
			}
			curX += colMaxW + colGap
		}
		if curX > canvasW {
			canvasW = curX
		}
	} else {
		curY := marginY + 20
		for r := 0; r <= maxRank; r++ {
			rowNodes := byRank[r]
			if len(rowNodes) == 0 {
				continue
			}
			rowMaxH := 52
			curX := marginX
			prevZone := ""
			for idx, n := range rowNodes {
				if idx > 0 && n.ZoneID != prevZone {
					curX += 28
				}
				w, h := nodeSize(n)
				if h > rowMaxH {
					rowMaxH = h
				}
				posByID[n.ID] = &positionedNode{node: n, rank: r, row: idx, x: curX, y: curY, w: w, h: h}
				curX += w + 76
				prevZone = n.ZoneID
			}
			if curX+32 > canvasW {
				canvasW = curX + 32
			}
			curY += rowMaxH + 78
		}
		if curY+32 > canvasH {
			canvasH = curY + 32
		}
	}

	// Compute Zone bounding boxes (innermost to outermost so nested VPC -> Subnet bounds wrap cleanly!).
	type zoneBox struct {
		zone       *zoneIR
		x, y, w, h int
	}
	zoneBoxes := make(map[string]*zoneBox)
	for pass := 0; pass < 4; pass++ {
		for zi := len(g.Zones) - 1; zi >= 0; zi-- {
			z := g.Zones[zi]
			minX, minY := 1<<29, 1<<29
			maxX, maxY := -1, -1
			for _, pn := range posByID {
				if pn.node.ZoneID == z.ID {
					minX = min(minX, pn.x)
					minY = min(minY, pn.y)
					maxX = max(maxX, pn.x+pn.w)
					maxY = max(maxY, pn.y+pn.h)
				}
			}
			for _, cz := range g.Zones {
				if cz.ParentID == z.ID {
					if cb, ok := zoneBoxes[cz.ID]; ok {
						minX = min(minX, cb.x)
						minY = min(minY, cb.y)
						maxX = max(maxX, cb.x+cb.w)
						maxY = max(maxY, cb.y+cb.h)
					}
				}
			}
			if maxX > 0 {
				pad := 20
				topPad := 34
				bx := max(12, minX-pad)
				by := max(titleOffset+4, minY-topPad)
				bw := (maxX - minX) + pad*2
				bh := (maxY - minY) + topPad + pad
				zoneBoxes[z.ID] = &zoneBox{zone: z, x: bx, y: by, w: bw, h: bh}
				canvasW = max(canvasW, bx+bw+24)
				canvasH = max(canvasH, by+bh+24)
			}
		}
	}

	sc := drawScene{Width: canvasW, Height: canvasH, Title: g.Title, Palette: pal}
	var svg bytes.Buffer
	writeSVGHeader(&svg, canvasW, canvasH, pal)

	if strings.TrimSpace(g.Title) != "" {
		fmt.Fprintf(&svg, `  <text x="%d" y="34" text-anchor="middle" font-size="18" font-weight="700" fill="%s">%s</text>`+"\n",
			canvasW/2, hexColor(pal.TextPrimary), html.EscapeString(g.Title))
		sc.Texts = append(sc.Texts, sceneText{
			X: canvasW / 2, Y: 28, Text: g.Title, Color: pal.TextPrimary, Centered: true, Scale: 2,
		})
	}

	// Render zones (outermost first).
	for _, z := range g.Zones {
		zb, ok := zoneBoxes[z.ID]
		if !ok {
			continue
		}
		fmt.Fprintf(&svg, `  <g class="zone" id="zone-%s">`+"\n", html.EscapeString(z.ID))
		fmt.Fprintf(&svg, `    <rect x="%d" y="%d" width="%d" height="%d" rx="10" fill="%s" fill-opacity="0.65" stroke="%s" stroke-width="1.6" stroke-dasharray="6,4"/>`+"\n",
			zb.x, zb.y, zb.w, zb.h, hexColor(pal.ZoneFill), hexColor(pal.ZoneBorder))
		fmt.Fprintf(&svg, `    <text x="%d" y="%d" font-size="12" font-weight="600" fill="%s">%s</text>`+"\n",
			zb.x+12, zb.y+19, hexColor(pal.TextMuted), html.EscapeString(z.Label))
		fmt.Fprintln(&svg, `  </g>`)

		sc.Rects = append(sc.Rects, sceneRect{
			X: zb.x, Y: zb.y, W: zb.w, H: zb.h,
			Fill: pal.ZoneFill, Stroke: pal.ZoneBorder, Dashed: true,
		})
		sc.Texts = append(sc.Texts, sceneText{
			X: zb.x + 10, Y: zb.y + 14, Text: z.Label, Color: pal.TextMuted, Scale: 1,
		})
	}

	// Group parallel multi-edges between identical node pairs so dual-port or
	// multi-protocol links fan out into distinct non-overlapping lanes.
	pairKey := func(a, b string) string {
		if a <= b {
			return a + "\x00" + b
		}
		return b + "\x00" + a
	}
	pairTotals := make(map[string]int, len(g.Edges))
	for _, e := range g.Edges {
		pairTotals[pairKey(e.From, e.To)]++
	}
	pairSeen := make(map[string]int, len(g.Edges))

	// Render edges beneath node cards so arrowheads land cleanly at node borders.
	for _, e := range g.Edges {
		srcPos, ok1 := posByID[e.From]
		dstPos, ok2 := posByID[e.To]
		if !ok1 || !ok2 {
			continue
		}
		pk := pairKey(e.From, e.To)
		laneIdx := pairSeen[pk]
		pairSeen[pk]++
		laneTotal := pairTotals[pk]
		laneOffset := 0
		if laneTotal > 1 {
			laneOffset = (laneIdx*2 - (laneTotal - 1)) * 12
		}

		x1, y1, x2, y2 := connectBoxes(srcPos, dstPos, isLR)
		if laneOffset != 0 {
			if isLR {
				y1 += laneOffset
				y2 += laneOffset
			} else {
				x1 += laneOffset
				x2 += laneOffset
			}
		}
		dashAttr := ""
		if e.Dashed {
			dashAttr = ` stroke-dasharray="6,4"`
		}
		markerStart := ""
		if e.Bidirect {
			markerStart = ` marker-start="url(#arrow-start)"`
		}
		cx1, cy1, cx2, cy2 := x1, y1, x2, y2
		if isLR {
			midX := (x1 + x2) / 2
			cx1, cx2 = midX, midX
		} else {
			midY := (y1 + y2) / 2
			cy1, cy2 = midY, midY
		}
		fmt.Fprintf(&svg, `  <path d="M %d %d C %d %d, %d %d, %d %d" fill="none" stroke="%s" stroke-width="1.8"%s%s marker-end="url(#arrow-end)"/>`+"\n",
			x1, y1, cx1, cy1, cx2, cy2, x2, y2, hexColor(pal.EdgeStroke), dashAttr, markerStart)

		sc.Lines = append(sc.Lines, sceneLine{
			X1: x1, Y1: y1, X2: x2, Y2: y2,
			Stroke: pal.EdgeStroke, Dashed: e.Dashed, ArrowEnd: true, ArrowStart: e.Bidirect,
		})

		edgeText := e.Label
		if e.LeftCard != "" || e.RightCard != "" {
			card := strings.TrimSpace(e.LeftCard + " : " + e.RightCard)
			if edgeText != "" {
				edgeText = edgeText + " (" + card + ")"
			} else {
				edgeText = card
			}
		}
		if edgeText != "" {
			lx, ly := (x1+x2)/2, (y1+y2)/2-8
			pillW := len(edgeText)*7 + 16
			fmt.Fprintf(&svg, `  <rect x="%d" y="%d" width="%d" height="18" rx="4" fill="%s" stroke="%s" stroke-width="0.8"/>`+"\n",
				lx-pillW/2, ly-12, pillW, hexColor(pal.Background), hexColor(pal.ZoneBorder))
			fmt.Fprintf(&svg, `  <text x="%d" y="%d" text-anchor="middle" font-size="11" fill="%s">%s</text>`+"\n",
				lx, ly+1, hexColor(pal.TextPrimary), html.EscapeString(edgeText))
			sc.Texts = append(sc.Texts, sceneText{
				X: lx, Y: ly, Text: edgeText, Color: pal.TextPrimary, Centered: true, Scale: 1,
			})
		}
	}

	// Render nodes.
	for _, n := range g.Nodes {
		pn := posByID[n.ID]
		renderNodeSVGAndScene(&svg, &sc, pn, pal)
	}

	svg.WriteString("</svg>\n")
	return svg.String(), sc
}

func renderNodeSVGAndScene(svg *bytes.Buffer, sc *drawScene, pn *positionedNode, pal ThemePalette) {
	n := pn.node
	x, y, w, h := pn.x, pn.y, pn.w, pn.h

	switch n.Shape {
	case shapeTable:
		fmt.Fprintf(svg, `  <g class="entity" id="node-%s">`+"\n", html.EscapeString(n.ID))
		fmt.Fprintf(svg, `    <rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
			x, y, w, h, hexColor(pal.NodeFill), hexColor(pal.NodeBorder))
		hdrH := min(h, 30)
		fmt.Fprintf(svg, `    <rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="%s"/>`+"\n",
			x, y, w, hdrH, hexColor(pal.HeaderFill))
		fmt.Fprintf(svg, `    <text x="%d" y="%d" text-anchor="middle" font-size="13" font-weight="700" fill="%s">%s</text>`+"\n",
			x+w/2, y+20, hexColor(pal.HeaderText), html.EscapeString(n.Label))
		sc.Rects = append(sc.Rects, sceneRect{
			X: x, Y: y, W: w, H: h, Fill: pal.NodeFill, Stroke: pal.NodeBorder,
			HeaderH: hdrH, HeaderFill: pal.HeaderFill,
		})
		sc.Texts = append(sc.Texts, sceneText{
			X: x + w/2, Y: y + 15, Text: n.Label, Color: pal.HeaderText, Centered: true, Scale: 1,
		})
		for idx, col := range n.Columns {
			cy := y + 48 + idx*22
			tag := col.Key
			if tag != "" {
				tag += " "
			}
			rowStr := fmt.Sprintf("%s%s %s", tag, col.Name, col.Type)
			fmt.Fprintf(svg, `    <text x="%d" y="%d" font-size="11.5" font-family="ui-monospace,monospace" fill="%s">%s</text>`+"\n",
				x+12, cy, hexColor(pal.TextPrimary), html.EscapeString(rowStr))
			sc.Texts = append(sc.Texts, sceneText{
				X: x + 10, Y: cy - 3, Text: rowStr, Color: pal.TextPrimary, Scale: 1,
			})
		}
		fmt.Fprintln(svg, `  </g>`)
		return

	case shapeCylinder:
		ry := 9
		fmt.Fprintf(svg, `  <g class="node-db" id="node-%s">`+"\n", html.EscapeString(n.ID))
		fmt.Fprintf(svg, `    <path d="M %d %d L %d %d A %d %d 0 0 0 %d %d L %d %d A %d %d 0 0 0 %d %d Z" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
			x, y+ry, x, y+h-ry, w/2, ry, x+w, y+h-ry, x+w, y+ry, w/2, ry, x, y+ry, hexColor(pal.NodeAltFill), hexColor(pal.NodeBorder))
		fmt.Fprintf(svg, `    <ellipse cx="%d" cy="%d" rx="%d" ry="%d" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
			x+w/2, y+ry, w/2, ry, hexColor(pal.NodeFill), hexColor(pal.NodeBorder))
		sc.Cylinders = append(sc.Cylinders, sceneCylinder{X: x, Y: y, W: w, H: h, Fill: pal.NodeAltFill, Stroke: pal.NodeBorder})

	case shapeDiamond:
		mx, my := x+w/2, y+h/2
		fmt.Fprintf(svg, `  <g class="node-decision" id="node-%s">`+"\n", html.EscapeString(n.ID))
		fmt.Fprintf(svg, `    <polygon points="%d,%d %d,%d %d,%d %d,%d" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
			mx, y, x+w, my, mx, y+h, x, my, hexColor(pal.NodeAltFill), hexColor(pal.Accent))
		sc.Diamonds = append(sc.Diamonds, sceneDiamond{X: x, Y: y, W: w, H: h, Fill: pal.NodeAltFill, Stroke: pal.Accent})

	case shapeHexagon:
		inset := 16
		my := y + h/2
		fmt.Fprintf(svg, `  <g class="node-gateway" id="node-%s">`+"\n", html.EscapeString(n.ID))
		fmt.Fprintf(svg, `    <polygon points="%d,%d %d,%d %d,%d %d,%d %d,%d %d,%d" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
			x+inset, y, x+w-inset, y, x+w, my, x+w-inset, y+h, x+inset, y+h, x, my, hexColor(pal.NodeFill), hexColor(pal.Accent))
		sc.Rects = append(sc.Rects, sceneRect{X: x, Y: y, W: w, H: h, Fill: pal.NodeFill, Stroke: pal.Accent})

	default:
		rx := 8
		if n.Shape == shapeRounded {
			rx = 22
		}
		fmt.Fprintf(svg, `  <g class="node" id="node-%s">`+"\n", html.EscapeString(n.ID))
		fmt.Fprintf(svg, `    <rect x="%d" y="%d" width="%d" height="%d" rx="%d" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
			x, y, w, h, rx, hexColor(pal.NodeFill), hexColor(pal.NodeBorder))
		sc.Rects = append(sc.Rects, sceneRect{X: x, Y: y, W: w, H: h, Fill: pal.NodeFill, Stroke: pal.NodeBorder})
	}

	lines := strings.Split(n.Label, "\n")
	startY := y + h/2 - (len(lines)-1)*9 + 5
	for i, line := range lines {
		ly := startY + i*18
		fmt.Fprintf(svg, `    <text x="%d" y="%d" text-anchor="middle" font-size="13" font-weight="600" fill="%s">%s</text>`+"\n",
			x+w/2, ly, hexColor(pal.TextPrimary), html.EscapeString(line))
		sc.Texts = append(sc.Texts, sceneText{
			X: x + w/2, Y: ly - 3, Text: line, Color: pal.TextPrimary, Centered: true, Scale: 1,
		})
	}
	fmt.Fprintln(svg, `  </g>`)
}

// --- Sequence Diagram Vector SVG + Scene Renderer ---

func renderSequenceDiagram(seq sequenceIR, pal ThemePalette) (string, drawScene) {
	colSpacing := 190
	marginX := 70
	topY := 40
	if seq.Title != "" {
		topY = 72
	}
	boxW, boxH := 146, 44
	nParts := len(seq.Participants)
	canvasW := max(420, marginX*2+(nParts-1)*colSpacing+boxW)

	partX := make([]int, nParts)
	for i := 0; i < nParts; i++ {
		partX[i] = marginX + boxW/2 + i*colSpacing
	}

	curY := topY + boxH + 34
	type blockOpen struct {
		title string
		y     int
	}
	var openBlocks []blockOpen
	type drawnFrame struct {
		title  string
		y1, y2 int
		elses  []struct {
			y     int
			label string
		}
	}
	var frames []drawnFrame
	var activeFrameIdxs []int

	// First pass calculates vertical positions.
	eventY := make([]int, len(seq.Events))
	for i, ev := range seq.Events {
		eventY[i] = curY
		switch ev.Kind {
		case "msg":
			if ev.From == ev.To {
				curY += 58
			} else {
				curY += 46
			}
		case "note":
			curY += 48
		case "block_start":
			frames = append(frames, drawnFrame{title: ev.BlockTitle, y1: curY - 10})
			activeFrameIdxs = append(activeFrameIdxs, len(frames)-1)
			openBlocks = append(openBlocks, blockOpen{title: ev.BlockTitle, y: curY})
			curY += 30
		case "block_else":
			if len(activeFrameIdxs) > 0 {
				fIdx := activeFrameIdxs[len(activeFrameIdxs)-1]
				frames[fIdx].elses = append(frames[fIdx].elses, struct {
					y     int
					label string
				}{y: curY, label: ev.BlockTitle})
			}
			curY += 28
		case "block_end":
			if len(activeFrameIdxs) > 0 {
				fIdx := activeFrameIdxs[len(activeFrameIdxs)-1]
				frames[fIdx].y2 = curY + 6
				activeFrameIdxs = activeFrameIdxs[:len(activeFrameIdxs)-1]
			}
			curY += 18
		}
	}
	_ = openBlocks
	bottomBoxY := curY + 16
	canvasH := bottomBoxY + boxH + 32

	sc := drawScene{Width: canvasW, Height: canvasH, Title: seq.Title, Palette: pal}
	var svg bytes.Buffer
	writeSVGHeader(&svg, canvasW, canvasH, pal)

	if seq.Title != "" {
		fmt.Fprintf(&svg, `  <text x="%d" y="36" text-anchor="middle" font-size="18" font-weight="700" fill="%s">%s</text>`+"\n",
			canvasW/2, hexColor(pal.TextPrimary), html.EscapeString(seq.Title))
		sc.Texts = append(sc.Texts, sceneText{
			X: canvasW / 2, Y: 30, Text: seq.Title, Color: pal.TextPrimary, Centered: true, Scale: 2,
		})
	}

	// Render alt/loop frames behind lifelines and arrows.
	for _, fr := range frames {
		fx := 24
		fw := canvasW - 48
		fh := max(36, fr.y2-fr.y1)
		fmt.Fprintf(&svg, `  <rect x="%d" y="%d" width="%d" height="%d" rx="6" fill="%s" fill-opacity="0.35" stroke="%s" stroke-width="1.4" stroke-dasharray="5,3"/>`+"\n",
			fx, fr.y1, fw, fh, hexColor(pal.ZoneFill), hexColor(pal.ZoneBorder))
		fmt.Fprintf(&svg, `  <text x="%d" y="%d" font-size="11" font-weight="700" fill="%s">%s</text>`+"\n",
			fx+10, fr.y1+16, hexColor(pal.Accent), html.EscapeString(fr.title))
		sc.Rects = append(sc.Rects, sceneRect{X: fx, Y: fr.y1, W: fw, H: fh, Fill: pal.ZoneFill, Stroke: pal.ZoneBorder, Dashed: true})
		sc.Texts = append(sc.Texts, sceneText{X: fx + 10, Y: fr.y1 + 12, Text: fr.title, Color: pal.Accent, Scale: 1})
		for _, el := range fr.elses {
			fmt.Fprintf(&svg, `  <line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-dasharray="4,4"/>`+"\n",
				fx, el.y, fx+fw, el.y, hexColor(pal.ZoneBorder))
			fmt.Fprintf(&svg, `  <text x="%d" y="%d" font-size="11" font-weight="600" fill="%s">%s</text>`+"\n",
				fx+10, el.y+15, hexColor(pal.TextMuted), html.EscapeString(el.label))
			sc.Lines = append(sc.Lines, sceneLine{X1: fx, Y1: el.y, X2: fx + fw, Y2: el.y, Stroke: pal.ZoneBorder, Dashed: true})
		}
	}

	// Render participant header/footer cards and dashed vertical lifelines.
	for i, p := range seq.Participants {
		cx := partX[i]
		fmt.Fprintf(&svg, `  <line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.4" stroke-dasharray="6,5"/>`+"\n",
			cx, topY+boxH, cx, bottomBoxY, hexColor(pal.ZoneBorder))
		sc.Lines = append(sc.Lines, sceneLine{X1: cx, Y1: topY + boxH, X2: cx, Y2: bottomBoxY, Stroke: pal.ZoneBorder, Dashed: true})

		for _, by := range []int{topY, bottomBoxY} {
			bx := cx - boxW/2
			fmt.Fprintf(&svg, `  <rect x="%d" y="%d" width="%d" height="%d" rx="7" fill="%s" stroke="%s" stroke-width="1.8"/>`+"\n",
				bx, by, boxW, boxH, hexColor(pal.NodeFill), hexColor(pal.NodeBorder))
			fmt.Fprintf(&svg, `  <text x="%d" y="%d" text-anchor="middle" font-size="13" font-weight="600" fill="%s">%s</text>`+"\n",
				cx, by+27, hexColor(pal.TextPrimary), html.EscapeString(p.Label))
			sc.Rects = append(sc.Rects, sceneRect{X: bx, Y: by, W: boxW, H: boxH, Fill: pal.NodeFill, Stroke: pal.NodeBorder})
			sc.Texts = append(sc.Texts, sceneText{X: cx, Y: by + 22, Text: p.Label, Color: pal.TextPrimary, Centered: true, Scale: 1})
		}
	}

	// Render messages & notes.
	stepNum := 0
	for i, ev := range seq.Events {
		y := eventY[i]
		switch ev.Kind {
		case "msg":
			stepNum++
			x1 := partX[seq.PartIndex[ev.From]]
			x2 := partX[seq.PartIndex[ev.To]]
			lbl := ev.Label
			if seq.AutoNumber {
				lbl = fmt.Sprintf("%d. %s", stepNum, lbl)
			}
			dash := ""
			if ev.Dashed {
				dash = ` stroke-dasharray="6,4"`
			}
			if x1 == x2 {
				fmt.Fprintf(&svg, `  <path d="M %d %d L %d %d L %d %d L %d %d" fill="none" stroke="%s" stroke-width="1.8"%s marker-end="url(#arrow-end)"/>`+"\n",
					x1, y, x1+44, y, x1+44, y+24, x1, y+24, hexColor(pal.EdgeStroke), dash)
				fmt.Fprintf(&svg, `  <text x="%d" y="%d" font-size="11.5" fill="%s">%s</text>`+"\n",
					x1+50, y+15, hexColor(pal.TextPrimary), html.EscapeString(lbl))
				sc.Lines = append(sc.Lines,
					sceneLine{X1: x1, Y1: y, X2: x1 + 40, Y2: y, Stroke: pal.EdgeStroke, Dashed: ev.Dashed},
					sceneLine{X1: x1 + 40, Y1: y, X2: x1 + 40, Y2: y + 22, Stroke: pal.EdgeStroke, Dashed: ev.Dashed},
					sceneLine{X1: x1 + 40, Y1: y + 22, X2: x1, Y2: y + 22, Stroke: pal.EdgeStroke, Dashed: ev.Dashed, ArrowEnd: true},
				)
				sc.Texts = append(sc.Texts, sceneText{X: x1 + 46, Y: y + 11, Text: lbl, Color: pal.TextPrimary, Scale: 1})
			} else {
				fmt.Fprintf(&svg, `  <line x1="%d" y1="%d" x2="%d" y2="%d" stroke="%s" stroke-width="1.8"%s marker-end="url(#arrow-end)"/>`+"\n",
					x1, y+8, x2, y+8, hexColor(pal.EdgeStroke), dash)
				mx := (x1 + x2) / 2
				fmt.Fprintf(&svg, `  <text x="%d" y="%d" text-anchor="middle" font-size="11.5" fill="%s">%s</text>`+"\n",
					mx, y+1, hexColor(pal.TextPrimary), html.EscapeString(lbl))
				sc.Lines = append(sc.Lines, sceneLine{X1: x1, Y1: y + 8, X2: x2, Y2: y + 8, Stroke: pal.EdgeStroke, Dashed: ev.Dashed, ArrowEnd: true})
				sc.Texts = append(sc.Texts, sceneText{X: mx, Y: y - 2, Text: lbl, Color: pal.TextPrimary, Centered: true, Scale: 1})
			}

		case "note":
			x1 := partX[seq.PartIndex[ev.From]]
			x2 := partX[seq.PartIndex[ev.To]]
			nx := min(x1, x2) - 70
			nw := absInt(x2-x1) + 140
			fmt.Fprintf(&svg, `  <rect x="%d" y="%d" width="%d" height="30" rx="5" fill="%s" stroke="%s" stroke-width="1.2"/>`+"\n",
				nx, y-6, nw, hexColor(pal.NoteFill), hexColor(pal.NoteBorder))
			fmt.Fprintf(&svg, `  <text x="%d" y="%d" text-anchor="middle" font-size="11.5" fill="%s">%s</text>`+"\n",
				nx+nw/2, y+13, hexColor(pal.TextPrimary), html.EscapeString(ev.Label))
			sc.Rects = append(sc.Rects, sceneRect{X: nx, Y: y - 6, W: nw, H: 30, Fill: pal.NoteFill, Stroke: pal.NoteBorder})
			sc.Texts = append(sc.Texts, sceneText{X: nx + nw/2, Y: y + 10, Text: ev.Label, Color: pal.TextPrimary, Centered: true, Scale: 1})
		}
	}

	svg.WriteString("</svg>\n")
	return svg.String(), sc
}

// --- Shared Helpers ---

func writeSVGHeader(buf *bytes.Buffer, w, h int, pal ThemePalette) {
	fmt.Fprintf(buf, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" font-family="Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif">`+"\n", w, h, w, h)
	fmt.Fprintf(buf, `  <defs>
    <marker id="arrow-end" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="%s"/>
    </marker>
    <marker id="arrow-start" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto">
      <path d="M 10 1.5 L 1 5 L 10 8.5 z" fill="%s"/>
    </marker>
  </defs>
  <rect width="100%%" height="100%%" fill="%s"/>
`, hexColor(pal.EdgeStroke), hexColor(pal.EdgeStroke), hexColor(pal.Background))
}

func hexColor(c color.RGBA) string {
	return fmt.Sprintf("#%02x%02x%02x", c.R, c.G, c.B)
}

func computeMaxZoneDepth(zones []*zoneIR) int {
	if len(zones) == 0 {
		return 0
	}
	parentOf := make(map[string]string, len(zones))
	for _, z := range zones {
		parentOf[z.ID] = z.ParentID
	}
	maxD := 1
	for _, z := range zones {
		d := 1
		cur := z.ParentID
		for cur != "" && d < 8 {
			d++
			cur = parentOf[cur]
		}
		if d > maxD {
			maxD = d
		}
	}
	return maxD
}

func connectBoxes(a, b *positionedNode, isLR bool) (x1, y1, x2, y2 int) {
	if isLR {
		if a.x+a.w <= b.x {
			return a.x + a.w, a.y + a.h/2, b.x, b.y + b.h/2
		}
		if b.x+b.w <= a.x {
			return a.x, a.y + a.h/2, b.x + b.w, b.y + b.h/2
		}
	}
	if a.y+a.h <= b.y {
		return a.x + a.w/2, a.y + a.h, b.x + b.w/2, b.y
	}
	if b.y+b.h <= a.y {
		return a.x + a.w/2, a.y, b.x + b.w/2, b.y + b.h
	}
	return a.x + a.w, a.y + a.h/2, b.x, b.y + b.h/2
}

func newGraphIR(dir, title string) *graphIR {
	return &graphIR{
		Direction: dir,
		Title:     strings.TrimSpace(title),
		NodeMap:   make(map[string]*nodeIR),
	}
}

func (g *graphIR) upsertNode(id, label string, shape nodeShape, zoneID string) *nodeIR {
	id = strings.TrimSpace(id)
	if existing, ok := g.NodeMap[id]; ok {
		if label != "" && (existing.Label == "" || existing.Label == existing.ID || existing.Label == shortLeafLabel(existing.ID)) {
			existing.Label = label
		}
		if shape != shapeRect && existing.Shape == shapeRect {
			existing.Shape = shape
		}
		if zoneID != "" && existing.ZoneID == "" {
			existing.ZoneID = zoneID
		}
		return existing
	}
	if strings.TrimSpace(label) == "" {
		label = shortLeafLabel(id)
	}
	n := &nodeIR{ID: id, Label: label, Shape: shape, ZoneID: zoneID}
	g.NodeMap[id] = n
	g.Nodes = append(g.Nodes, n)
	return n
}

func (g *graphIR) ensureD2Endpoint(qID, fallbackZone string, zoneIDSet map[string]*zoneIR) {
	if _, isZ := zoneIDSet[qID]; isZ {
		return
	}
	z := fallbackZone
	if idx := strings.LastIndexByte(qID, '.'); idx > 0 {
		prefix := qID[:idx]
		if _, ok := zoneIDSet[prefix]; ok {
			z = prefix
		}
	}
	g.upsertNode(qID, shortLeafLabel(qID), shapeRect, z)
}

func promoteEmptyZonesToNodes(g *graphIR, zoneIDSet map[string]*zoneIR) {
	changed := true
	for changed {
		changed = false
		hasChild := make(map[string]bool)
		for _, n := range g.Nodes {
			if n.ZoneID != "" {
				hasChild[n.ZoneID] = true
			}
		}
		for _, z := range g.Zones {
			if z.ParentID != "" {
				hasChild[z.ParentID] = true
			}
		}
		var kept []*zoneIR
		for _, z := range g.Zones {
			if !hasChild[z.ID] {
				delete(zoneIDSet, z.ID)
				g.upsertNode(z.ID, z.Label, shapeRect, z.ParentID)
				changed = true
			} else {
				kept = append(kept, z)
			}
		}
		g.Zones = kept
	}
}

func removeZoneByID(g *graphIR, zid string) {
	out := g.Zones[:0]
	for _, z := range g.Zones {
		if z.ID != zid {
			out = append(out, z)
		}
	}
	g.Zones = out
}

func stripMarkdownDiagramFence(s string) string {
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, "```") {
		return trimmed
	}
	nl := strings.IndexByte(trimmed, '\n')
	if nl < 0 {
		return trimmed
	}
	body := strings.TrimSpace(trimmed[nl+1:])
	body = strings.TrimSuffix(body, "```")
	return strings.TrimSpace(body)
}

func normalizeOutputFormat(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case FormatPNG:
		return FormatPNG
	case FormatBoth, "svg+png", "all":
		return FormatBoth
	default:
		return FormatSVG
	}
}

func normalizeTheme(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dark":
		return "dark"
	case "neutral", "mono":
		return "neutral"
	default:
		return "light"
	}
}

func cleanQuotes(s string) string {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && ((t[0] == '"' && t[len(t)-1] == '"') || (t[0] == '\'' && t[len(t)-1] == '\'')) {
		t = t[1 : len(t)-1]
	}
	return t
}

func cleanNodeLabel(s string) string {
	t := cleanQuotes(strings.TrimSpace(s))
	for _, br := range []string{"<br/>", "<br />", "<br>", "\\n"} {
		t = strings.ReplaceAll(t, br, "\n")
	}
	return t
}

func splitParticipantAlias(rest string) (id string, alias string) {
	lower := strings.ToLower(rest)
	if idx := strings.Index(lower, " as "); idx > 0 {
		return cleanQuotes(strings.TrimSpace(rest[:idx])), cleanQuotes(strings.TrimSpace(rest[idx+4:]))
	}
	id = cleanQuotes(strings.TrimSpace(rest))
	return id, id
}

func parseSubgraphHeader(rest string, seq int) (id string, label string, errMsg string) {
	if err := validateBalancedDelimiters(rest); err != "" {
		return "", "", err
	}
	if bIdx := strings.IndexByte(rest, '['); bIdx >= 0 && strings.HasSuffix(rest, "]") {
		id = strings.TrimSpace(rest[:bIdx])
		label = cleanNodeLabel(rest[bIdx+1 : len(rest)-1])
		if id == "" {
			id = fmt.Sprintf("zone_%d", seq)
		}
		return id, label, ""
	}
	cleaned := cleanQuotes(rest)
	if cleaned == "" {
		return "", "", "subgraph requires a name or label"
	}
	fields := strings.Fields(rest)
	if len(fields) == 1 && !strings.HasPrefix(rest, "\"") {
		return fields[0], fields[0], ""
	}
	return fmt.Sprintf("zone_%d", seq), cleaned, ""
}

func validateBalancedDelimiters(ln string) string {
	if err := validateUnclosedQuote(ln); err != "" {
		return err
	}
	var stack []byte
	inQuote := byte(0)
	for i := 0; i < len(ln); i++ {
		ch := ln[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || ln[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		switch ch {
		case '[', '(', '{':
			stack = append(stack, ch)
		case ']', ')', '}':
			if len(stack) == 0 {
				return fmt.Sprintf("unmatched closing '%c' in %q", ch, ln)
			}
			open := stack[len(stack)-1]
			if (ch == ']' && open != '[') || (ch == ')' && open != '(') || (ch == '}' && open != '{') {
				return fmt.Sprintf("mismatched delimiter '%c' closing '%c' in %q", ch, open, ln)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) > 0 {
		return fmt.Sprintf("unclosed '%c' in %q", stack[len(stack)-1], ln)
	}
	return ""
}

func validateUnclosedQuote(ln string) string {
	inQuote := byte(0)
	for i := 0; i < len(ln); i++ {
		ch := ln[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || ln[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' {
			inQuote = ch
		}
	}
	if inQuote != 0 {
		return fmt.Sprintf("unterminated string quote in %q", ln)
	}
	return ""
}

func stripD2Comment(raw string) string {
	inQuote := byte(0)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || raw[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == '#' {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

func stripCStyleLineComment(raw string) string {
	inQuote := byte(0)
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || raw[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' {
			inQuote = ch
			continue
		}
		if ch == '#' && i == 0 {
			return ""
		}
		if ch == '/' && i+1 < len(raw) && raw[i+1] == '/' {
			return strings.TrimSpace(raw[:i])
		}
	}
	return strings.TrimSpace(raw)
}

func findD2ArrowOutsideQuotes(ln string) (idx int, op string, opLen int) {
	inQuote := byte(0)
	for i := 0; i < len(ln); i++ {
		ch := ln[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || ln[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		for _, cand := range []string{"<->", "->", "<-", "--"} {
			if strings.HasPrefix(ln[i:], cand) {
				// Avoid treating `--` inside an identifier like `api--v2` as an edge unless space-bounded.
				if cand == "--" {
					prevSpace := i > 0 && (ln[i-1] == ' ' || ln[i-1] == '\t')
					nextSpace := i+2 < len(ln) && (ln[i+2] == ' ' || ln[i+2] == '\t')
					if !prevSpace || !nextSpace {
						continue
					}
				}
				return i, cand, len(cand)
			}
		}
	}
	return -1, "", 0
}

func findColonOutsideQuotes(s string) int {
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == inQuote && (i == 0 || s[i-1] != '\\') {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == ':' {
			return i
		}
	}
	return -1
}

func splitD2EdgeChain(stmt string) ([]string, []string, string) {
	var nodes []string
	var ops []string
	cur := stmt
	for {
		idx, op, opLen := findD2ArrowOutsideQuotes(cur)
		if idx < 0 {
			tail := cleanQuotes(strings.TrimSpace(cur))
			if tail == "" {
				return nil, nil, fmt.Sprintf("missing target node after arrow in %q", stmt)
			}
			nodes = append(nodes, tail)
			break
		}
		left := cleanQuotes(strings.TrimSpace(cur[:idx]))
		if left == "" {
			return nil, nil, fmt.Sprintf("missing source node before %q in %q", op, stmt)
		}
		nodes = append(nodes, left)
		ops = append(ops, op)
		cur = cur[idx+opLen:]
	}
	return nodes, ops, ""
}

func splitD2KeyLabel(s string) (key string, label string) {
	idx := findColonOutsideQuotes(s)
	if idx < 0 {
		k := cleanQuotes(strings.TrimSpace(s))
		return k, ""
	}
	return cleanQuotes(strings.TrimSpace(s[:idx])), cleanNodeLabel(strings.TrimSpace(s[idx+1:]))
}

func cleanD2InlineProps(s string) string {
	if idx := strings.IndexByte(s, '{'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func mapD2Shape(raw string) nodeShape {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cylinder", "stored_data", "database", "db":
		return shapeCylinder
	case "diamond", "decision":
		return shapeDiamond
	case "hexagon":
		return shapeHexagon
	case "sql_table", "class", "table":
		return shapeTable
	case "oval", "circle", "person", "cloud", "queue", "rounded":
		return shapeRounded
	default:
		return shapeRect
	}
}

func shortLeafLabel(id string) string {
	if idx := strings.LastIndexByte(id, '.'); idx >= 0 && idx+1 < len(id) {
		return id[idx+1:]
	}
	return id
}

func extractDOTBracketAttrs(ln string) (map[string]string, string) {
	bStart := strings.IndexByte(ln, '[')
	bEnd := strings.LastIndexByte(ln, ']')
	if bStart < 0 || bEnd <= bStart {
		return nil, ln
	}
	attrMap := make(map[string]string)
	for _, m := range dotAttrRe.FindAllStringSubmatch(ln[bStart+1:bEnd], -1) {
		attrMap[strings.ToLower(m[1])] = cleanNodeLabel(m[2])
	}
	return attrMap, strings.TrimSpace(ln[:bStart])
}

func describeERDCardinality(op string) (string, string) {
	sep := "--"
	if strings.Contains(op, "..") {
		sep = ".."
	}
	left, right, _ := strings.Cut(op, sep)
	mapSide := func(s string) string {
		switch {
		case strings.Contains(s, "{") || strings.Contains(s, "}"):
			if strings.Contains(s, "o") {
				return "0..N"
			}
			return "1..N"
		case strings.Contains(s, "o"):
			return "0..1"
		default:
			return "1"
		}
	}
	return mapSide(left), mapSide(right)
}

func normalizeStateID(raw, starDefault string) (string, string) {
	if raw == "[*]" {
		return "__" + starDefault + "__", "(" + starDefault + ")"
	}
	return raw, raw
}

func tokenizeRespectingQuotes(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			cur.WriteByte(ch)
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func hasAnyWordPrefix(lower string, words ...string) bool {
	for _, w := range words {
		if lower == w || strings.HasPrefix(lower, w+" ") || strings.HasPrefix(lower, w+"\t") {
			return true
		}
	}
	return false
}

func splitFirstToken(s string) (string, string) {
	t := strings.TrimSpace(s)
	idx := strings.IndexAny(t, " \t")
	if idx < 0 {
		return t, ""
	}
	return t[:idx], strings.TrimSpace(t[idx+1:])
}

func parseSVGDimension(raw string, fallback int) int {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.ToLower(raw), "px"))
	if n, err := strconv.Atoi(trimmed); err == nil && n > 0 {
		return n
	}
	return fallback
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
