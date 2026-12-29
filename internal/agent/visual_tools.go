package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/galtops/galt/internal/diagrams"
	"github.com/galtops/galt/internal/providers"
)

// FileModifyingToolset is an optional extension implemented by ExternalToolsets
// (such as VisualToolset and SubagentToolset) that create or modify contained
// workspace files so RunLoop tracks every written path in LoopResult.ModifiedFiles.
type FileModifyingToolset interface {
	ExternalToolset
	DrainModifiedFiles() []string
	DescribeCall(name string, rawArgsJSON string) string
}

// CompositeToolset merges multiple ExternalToolsets (e.g. Cartridge MCP tools +
// VisualToolset + SubagentToolset) into one lexicographically sorted toolset.
type CompositeToolset struct {
	sets []ExternalToolset
}

// MergeExternalToolsets combines non-nil ExternalToolsets into a single ExternalToolset.
func MergeExternalToolsets(sets ...ExternalToolset) ExternalToolset {
	var active []ExternalToolset
	for _, s := range sets {
		if s != nil {
			active = append(active, s)
		}
	}
	if len(active) == 0 {
		return nil
	}
	if len(active) == 1 {
		return active[0]
	}
	return &CompositeToolset{sets: active}
}

func (c *CompositeToolset) ToolDefs() []providers.ToolDef {
	seen := make(map[string]bool)
	var out []providers.ToolDef
	for _, s := range c.sets {
		for _, td := range s.ToolDefs() {
			name := strings.TrimSpace(td.Function.Name)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, td)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Function.Name < out[j].Function.Name })
	return out
}

func (c *CompositeToolset) HasTool(name string) bool {
	for _, s := range c.sets {
		if s.HasTool(name) {
			return true
		}
	}
	return false
}

func (c *CompositeToolset) CallTool(ctx context.Context, name string, rawArgsJSON string) (string, error) {
	for _, s := range c.sets {
		if s.HasTool(name) {
			return s.CallTool(ctx, name, rawArgsJSON)
		}
	}
	return "", fmt.Errorf("unknown external tool %q", name)
}

func (c *CompositeToolset) DrainModifiedFiles() []string {
	var out []string
	for _, s := range c.sets {
		if fm, ok := s.(FileModifyingToolset); ok {
			out = append(out, fm.DrainModifiedFiles()...)
		}
	}
	return out
}

func (c *CompositeToolset) DescribeCall(name string, rawArgsJSON string) string {
	for _, s := range c.sets {
		if s.HasTool(name) {
			if fm, ok := s.(FileModifyingToolset); ok {
				return fm.DescribeCall(name, rawArgsJSON)
			}
			return ""
		}
	}
	return ""
}

// VisualToolsetOptions configures the workspace-contained `render_diagram` and
// `generate_image` tools.
type VisualToolsetOptions struct {
	Workspace       *WorkspaceTools
	DiagramRenderer providers.DiagramRenderer // Optional remote InsightForge renderer (falls back to built-in zero-CGO compiler)
	ImageGenerator  providers.ImageGenerator  // Optional InsightForge ComfyUI / OpenAI BYOK image generator
}

// VisualToolset exposes `render_diagram` (always available when Workspace is
// writable) and `generate_image` (when ImageGenerator is configured).
type VisualToolset struct {
	ws       *WorkspaceTools
	diagrams providers.DiagramRenderer
	images   providers.ImageGenerator

	mu       sync.Mutex
	modified []string
}

// NewVisualToolset returns a VisualToolset bound to opts.Workspace, or nil when
// Workspace is nil or read-only.
func NewVisualToolset(opts VisualToolsetOptions) *VisualToolset {
	if opts.Workspace == nil || opts.Workspace.readOnly {
		return nil
	}
	return &VisualToolset{
		ws:       opts.Workspace,
		diagrams: opts.DiagramRenderer,
		images:   opts.ImageGenerator,
	}
}

func (v *VisualToolset) ToolDefs() []providers.ToolDef {
	if v == nil || v.ws == nil || v.ws.readOnly {
		return nil
	}
	defs := []providers.ToolDef{
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "render_diagram",
				Description: "Deterministically validate and compile an engineering diagram (API sequenceDiagram, VPC/Kubernetes/network topology, microservice flowchart, stateDiagram, or database erDiagram) from Mermaid, D2, Graphviz DOT, or SVG into crisp .svg and/or .png files inside work_dir (0 VRAM, legible text). Returns line-accurate syntax errors if invalid so you can fix and re-render.",
				Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"engine":{"description":"Diagram DSL engine: auto (default), mermaid, d2, graphviz, or svg","type":"string"},"output_format":{"description":"Output format: svg (default for .svg path), png (default for .png path), or both","type":"string"},"output_path":{"description":"Relative output path inside work_dir (e.g. docs/diagrams/api-sequence.svg or network-topology.png)","type":"string"},"save_source":{"description":"Also save git-diffable DSL source (.mmd/.d2/.dot) alongside rendered image (default true)","type":"boolean"},"source":{"description":"Complete Mermaid, D2, Graphviz DOT, or SVG diagram source","type":"string"},"theme":{"description":"Color palette: light (default), dark, or neutral","type":"string"},"title":{"description":"Optional diagram title header","type":"string"}},"required":["output_path","source"],"type":"object"}`),
			},
		},
	}
	if v.images != nil {
		defs = append(defs, providers.ToolDef{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "generate_image",
				Description: "Generate a raster illustration, icon, UI visual mockup, or artwork via configured /v1/images/generations provider (local ComfyUI / GaltForge / OpenAI BYOK) and save inside work_dir. Do NOT use generate_image for technical architecture, network, API, or database diagrams — use render_diagram for all technical diagrams.",
				Parameters:  json.RawMessage(`{"additionalProperties":false,"properties":{"output_path":{"description":"Relative output image path inside work_dir (e.g. assets/hero-mockup.png)","type":"string"},"prompt":{"description":"Detailed visual prompt for raster image synthesis","type":"string"},"size":{"description":"Image dimensions (default 1024x1024)","type":"string"}},"required":["output_path","prompt"],"type":"object"}`),
			},
		})
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Function.Name < defs[j].Function.Name })
	return defs
}

func (v *VisualToolset) HasTool(name string) bool {
	if v == nil || v.ws == nil || v.ws.readOnly {
		return false
	}
	switch name {
	case "render_diagram":
		return true
	case "generate_image":
		return v.images != nil
	default:
		return false
	}
}

func (v *VisualToolset) DescribeCall(name string, rawArgsJSON string) string {
	var a struct {
		OutputPath string `json:"output_path"`
		Engine     string `json:"engine"`
	}
	_ = json.Unmarshal([]byte(defaultJSONObject(rawArgsJSON)), &a)
	if a.OutputPath == "" {
		return name
	}
	if name == "render_diagram" && a.Engine != "" {
		return fmt.Sprintf("%s (engine=%s)", a.OutputPath, a.Engine)
	}
	return a.OutputPath
}

func (v *VisualToolset) DrainModifiedFiles() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := append([]string(nil), v.modified...)
	v.modified = nil
	return out
}

func (v *VisualToolset) recordModified(relPaths ...string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, p := range relPaths {
		if norm := normalizeRelSlash(p); norm != "" {
			v.modified = append(v.modified, norm)
		}
	}
}

func (v *VisualToolset) CallTool(ctx context.Context, name string, rawArgsJSON string) (string, error) {
	switch name {
	case "render_diagram":
		return v.execRenderDiagram(ctx, rawArgsJSON)
	case "generate_image":
		return v.execGenerateImage(ctx, rawArgsJSON)
	default:
		return "", fmt.Errorf("unknown visual tool %q", name)
	}
}

func (v *VisualToolset) execRenderDiagram(ctx context.Context, rawArgsJSON string) (string, error) {
	var args struct {
		OutputPath   string    `json:"output_path"`
		Source       string    `json:"source"`
		Engine       string    `json:"engine"`
		OutputFormat string    `json:"output_format"`
		Theme        string    `json:"theme"`
		Title        string    `json:"title"`
		SaveSource   *flexBool `json:"save_source"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgsJSON)), &args); err != nil {
		return "", fmt.Errorf("decode render_diagram args: %w", err)
	}
	outPath := strings.TrimSpace(args.OutputPath)
	if outPath == "" {
		return "", errors.New("render_diagram: output_path is required")
	}

	ext := strings.ToLower(filepath.Ext(outPath))
	outFmt := strings.ToLower(strings.TrimSpace(args.OutputFormat))
	if outFmt == "" {
		if ext == ".png" {
			outFmt = diagrams.FormatPNG
		} else {
			outFmt = diagrams.FormatSVG
		}
	}

	res, err := providers.RenderDiagramResilient(ctx, v.diagrams, providers.DiagramRenderRequest{
		Engine:       args.Engine,
		Source:       args.Source,
		OutputFormat: outFmt,
		Theme:        args.Theme,
		Title:        args.Title,
		Scale:        2.0,
	})
	if err != nil {
		return "", err
	}
	if !res.Valid {
		lineNote := ""
		if res.Line > 0 {
			lineNote = fmt.Sprintf(" at line %d", res.Line)
		}
		return fmt.Sprintf(
			"DIAGRAM SYNTAX ERROR (engine=%s%s): %s\nNo output file was written. Fix the diagram DSL syntax and invoke render_diagram again.",
			res.Engine, lineNote, res.Error,
		), nil
	}

	baseNoExt := strings.TrimSuffix(outPath, filepath.Ext(outPath))
	var pngBytes []byte
	if outFmt == diagrams.FormatPNG || outFmt == diagrams.FormatBoth {
		pngBytes = res.PNGBytes
		if len(pngBytes) == 0 && res.SVG != "" {
			// If remote renderer returned SVG only when PNG was requested, compile PNG locally.
			if localPNG, pErr := diagrams.Render(diagrams.RenderRequest{
				Engine:       res.Engine,
				Source:       args.Source,
				OutputFormat: diagrams.FormatPNG,
				Theme:        args.Theme,
				Title:        args.Title,
				Scale:        2.0,
			}); pErr == nil && localPNG.Valid {
				pngBytes = localPNG.PNGBytes
			}
		}
		if len(pngBytes) == 0 {
			return "", errors.New("render_diagram: backend returned empty PNG payload")
		}
	}

	var written []string

	if outFmt == diagrams.FormatSVG || outFmt == diagrams.FormatBoth {
		if strings.TrimSpace(res.SVG) == "" {
			return "", errors.New("render_diagram: backend returned empty SVG payload")
		}
		svgRel := outPath
		if ext != ".svg" {
			svgRel = baseNoExt + ".svg"
		}
		if _, wErr := v.ws.WriteContainedBytes(svgRel, []byte(res.SVG)); wErr != nil {
			return "", wErr
		}
		written = append(written, normalizeRelSlash(svgRel))
	}

	if outFmt == diagrams.FormatPNG || outFmt == diagrams.FormatBoth {
		pngRel := outPath
		if ext != ".png" {
			pngRel = baseNoExt + ".png"
		}
		if _, wErr := v.ws.WriteContainedBytes(pngRel, pngBytes); wErr != nil {
			return "", wErr
		}
		written = append(written, normalizeRelSlash(pngRel))
	}

	saveSrc := true
	if args.SaveSource != nil {
		saveSrc = bool(*args.SaveSource)
	}
	if saveSrc && res.Engine != diagrams.EngineSVG {
		srcExt := diagrams.SourceExtension(res.Engine)
		srcRel := baseNoExt + srcExt
		if normalizeRelSlash(srcRel) != normalizeRelSlash(outPath) {
			if _, wErr := v.ws.WriteContainedBytes(srcRel, []byte(strings.TrimSpace(args.Source)+"\n")); wErr == nil {
				written = append(written, normalizeRelSlash(srcRel))
			}
		}
	}

	v.recordModified(written...)
	note := ""
	if res.FallbackUsed {
		note = " [rendered via built-in zero-CGO engine while remote backend was unavailable]"
	}
	return fmt.Sprintf(
		"rendered %s diagram (%dx%d, backend=%s)%s -> %s",
		res.Engine, res.Width, res.Height, res.Backend, note, strings.Join(written, ", "),
	), nil
}

func (v *VisualToolset) execGenerateImage(ctx context.Context, rawArgsJSON string) (string, error) {
	if v.images == nil {
		return "", errors.New("generate_image: no ImageGenerator provider is configured")
	}
	var args struct {
		OutputPath string `json:"output_path"`
		Prompt     string `json:"prompt"`
		Size       string `json:"size"`
	}
	if err := json.Unmarshal([]byte(defaultJSONObject(rawArgsJSON)), &args); err != nil {
		return "", fmt.Errorf("decode generate_image args: %w", err)
	}
	outPath := strings.TrimSpace(args.OutputPath)
	if outPath == "" {
		return "", errors.New("generate_image: output_path is required")
	}
	res, err := v.images.GenerateImage(ctx, providers.ImageGenerateRequest{
		Prompt: args.Prompt,
		N:      1,
		Size:   args.Size,
	})
	if err != nil {
		return "", err
	}
	if len(res.Images) == 0 || len(res.Images[0].Bytes) == 0 {
		return "", errors.New("generate_image: backend returned empty image payload")
	}
	if _, err := v.ws.WriteContainedBytes(outPath, res.Images[0].Bytes); err != nil {
		return "", err
	}
	norm := normalizeRelSlash(outPath)
	v.recordModified(norm)
	return fmt.Sprintf("generated image (%d bytes, provider=%s, model=%s) -> %s",
		len(res.Images[0].Bytes), res.Provider, res.Model, norm), nil
}
