package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/diagrams"
	"github.com/galtops/galt/internal/providers"
)

func (a *App) runDiagram(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "render" && args[0] != "compile") {
		return fmt.Errorf("usage: %s diagram render (--file <in> | --source \"<dsl>\") -o <out.svg|.png> [--engine auto|mermaid|d2|graphviz|svg] [--format svg|png|both] [--theme light|dark|neutral]", brand.AppName)
	}
	fs := flag.NewFlagSet(brand.AppName+" diagram render", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var srcFile, inlineSrc, outPath, engine, format, theme, title string
	var scale float64
	var localOnly, saveSource bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&srcFile, "file", "", "Input diagram DSL file (.mmd, .mermaid, .d2, .dot, .svg)")
	fs.StringVar(&inlineSrc, "source", "", "Inline diagram DSL source")
	fs.StringVar(&outPath, "o", "", "Required output file path (.svg or .png)")
	fs.StringVar(&outPath, "out", "", "Required output file path (.svg or .png)")
	fs.StringVar(&engine, "engine", diagrams.EngineAuto, "Diagram engine (auto, mermaid, d2, graphviz, or svg)")
	fs.StringVar(&format, "format", "", "Output format (svg, png, or both; inferred from -o extension when omitted)")
	fs.StringVar(&theme, "theme", diagrams.ThemeLight, "Color palette (light, dark, or neutral)")
	fs.StringVar(&title, "title", "", "Optional diagram header title")
	fs.Float64Var(&scale, "scale", 2.0, "PNG rasterization scale factor (1.0 - 4.0)")
	fs.BoolVar(&localOnly, "local-only", false, "Compile strictly via Galt's built-in zero-CGO engine without probing remote /v1/diagrams/render")
	fs.BoolVar(&saveSource, "save-source", false, "Also write normalized DSL source (.mmd/.d2/.dot) next to output")

	posArgs, err := parseInterspersedFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("usage: %s diagram render (--file <in> | --source \"<dsl>\") -o <out.svg|.png>", brand.AppName)
	}

	var dsl string
	switch {
	case strings.TrimSpace(srcFile) != "":
		raw, rErr := os.ReadFile(strings.TrimSpace(srcFile))
		if rErr != nil {
			return fmt.Errorf("read --file %q: %w", srcFile, rErr)
		}
		dsl = string(raw)
		if engine == "" || strings.EqualFold(engine, diagrams.EngineAuto) {
			switch strings.ToLower(filepath.Ext(srcFile)) {
			case ".mmd", ".mermaid":
				engine = diagrams.EngineMermaid
			case ".d2":
				engine = diagrams.EngineD2
			case ".dot", ".gv":
				engine = diagrams.EngineGraphviz
			case ".svg":
				engine = diagrams.EngineSVG
			}
		}
	case strings.TrimSpace(inlineSrc) != "":
		dsl = inlineSrc
	case len(posArgs) > 0:
		dsl = strings.Join(posArgs, "\n")
	case a.Stdin != nil && !isInteractiveTerminal(a.Stdin):
		raw, rErr := io.ReadAll(io.LimitReader(a.Stdin, 4<<20))
		if rErr != nil {
			return fmt.Errorf("read stdin: %w", rErr)
		}
		dsl = string(raw)
	}
	if strings.TrimSpace(dsl) == "" {
		return errors.New("diagram render: provide --file <path>, --source \"<dsl>\", or pipe DSL via stdin")
	}

	ext := strings.ToLower(filepath.Ext(outPath))
	outFmt := strings.ToLower(strings.TrimSpace(format))
	if outFmt == "" {
		if ext == ".png" {
			outFmt = diagrams.FormatPNG
		} else {
			outFmt = diagrams.FormatSVG
		}
	}

	var remote providers.DiagramRenderer
	if !localOnly {
		if rtEnv, rErr := a.openRuntime(ctx, g); rErr == nil {
			remote = rtEnv.registry.DefaultDiagramRenderer()
			_ = rtEnv.store.Close()
		}
	}

	res, err := providers.RenderDiagramResilient(ctx, remote, providers.DiagramRenderRequest{
		Engine:       engine,
		Source:       dsl,
		OutputFormat: outFmt,
		Theme:        theme,
		Title:        title,
		Scale:        scale,
	})
	if err != nil {
		return err
	}
	if !res.Valid {
		if res.Line > 0 {
			return fmt.Errorf("diagram syntax error (engine=%s line %d): %s", res.Engine, res.Line, res.Error)
		}
		return fmt.Errorf("diagram syntax error (engine=%s): %s", res.Engine, res.Error)
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	baseNoExt := strings.TrimSuffix(outPath, filepath.Ext(outPath))
	var written []string

	if outFmt == diagrams.FormatSVG || outFmt == diagrams.FormatBoth {
		svgDest := outPath
		if ext != ".svg" {
			svgDest = baseNoExt + ".svg"
		}
		if err := os.WriteFile(svgDest, []byte(res.SVG), 0o644); err != nil {
			return fmt.Errorf("write %q: %w", svgDest, err)
		}
		written = append(written, svgDest)
	}
	if outFmt == diagrams.FormatPNG || outFmt == diagrams.FormatBoth {
		pngBytes := res.PNGBytes
		if len(pngBytes) == 0 {
			if localPNG, pErr := diagrams.Render(diagrams.RenderRequest{
				Engine:       res.Engine,
				Source:       dsl,
				OutputFormat: diagrams.FormatPNG,
				Theme:        theme,
				Title:        title,
				Scale:        scale,
			}); pErr == nil && localPNG.Valid {
				pngBytes = localPNG.PNGBytes
			}
		}
		pngDest := outPath
		if ext != ".png" {
			pngDest = baseNoExt + ".png"
		}
		if err := os.WriteFile(pngDest, pngBytes, 0o644); err != nil {
			return fmt.Errorf("write %q: %w", pngDest, err)
		}
		written = append(written, pngDest)
	}
	if saveSource && res.Engine != diagrams.EngineSVG {
		srcDest := baseNoExt + diagrams.SourceExtension(res.Engine)
		if srcDest != outPath {
			if err := os.WriteFile(srcDest, []byte(strings.TrimSpace(dsl)+"\n"), 0o644); err == nil {
				written = append(written, srcDest)
			}
		}
	}

	fallbackTag := ""
	if res.FallbackUsed {
		fallbackTag = " [fallback=" + brand.AppName + "-builtin-nocgo]"
	}
	fmt.Fprintf(a.Stdout, "Rendered %s diagram (%dx%d, backend=%s, %dms)%s -> %s\n",
		res.Engine, res.Width, res.Height, res.Backend, res.RenderMS, fallbackTag, strings.Join(written, ", "),
	)
	return nil
}

func (a *App) runImage(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "generate" {
		return fmt.Errorf("usage: %s image generate --prompt \"<text>\" -o <out.png> [--provider <id>] [--model <tag>] [--size 1024x1024]", brand.AppName)
	}
	fs := flag.NewFlagSet(brand.AppName+" image generate", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var prompt, outPath, providerID, model, size string
	bindGlobalFlags(fs, &g)
	fs.StringVar(&prompt, "prompt", "", "Visual image generation prompt")
	fs.StringVar(&outPath, "o", "", "Required output image file path (.png)")
	fs.StringVar(&outPath, "out", "", "Required output image file path (.png)")
	fs.StringVar(&providerID, "provider", "", "Optional explicit image provider ID (defaults to local /v1/images/generations or OpenAI BYOK)")
	fs.StringVar(&model, "model", "", "Optional image model tag")
	fs.StringVar(&size, "size", "1024x1024", "Image dimensions (e.g. 1024x1024)")

	posArgs, err := parseInterspersedFlags(fs, args[1:])
	if err != nil {
		return err
	}
	if strings.TrimSpace(prompt) == "" && len(posArgs) > 0 {
		prompt = strings.TrimSpace(strings.Join(posArgs, " "))
	}
	if strings.TrimSpace(prompt) == "" || strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("usage: %s image generate --prompt \"<text>\" -o <out.png>", brand.AppName)
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	var gen providers.ImageGenerator
	var resolvedProv string
	if strings.TrimSpace(providerID) != "" {
		var ok bool
		gen, ok = rtEnv.registry.ImageGenerator(strings.TrimSpace(providerID))
		if !ok || gen == nil {
			return fmt.Errorf("image generate: provider %q does not support /v1/images/generations", providerID)
		}
		resolvedProv = strings.TrimSpace(providerID)
	} else {
		var ok bool
		gen, resolvedProv, ok = rtEnv.registry.DefaultImageGenerator(ctx)
		if !ok || gen == nil {
			return fmt.Errorf("image generate: no eligible /v1/images/generations provider configured (enable a local image provider in providers.yaml or set OPENAI_API_KEY via `%s auth set openai <key>`)", brand.AppName)
		}
	}

	res, err := gen.GenerateImage(ctx, providers.ImageGenerateRequest{
		Model:  model,
		Prompt: prompt,
		N:      1,
		Size:   size,
	})
	if err != nil {
		return err
	}
	if len(res.Images) == 0 || len(res.Images[0].Bytes) == 0 {
		return errors.New("image generate: provider returned empty image payload")
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	if err := os.WriteFile(outPath, res.Images[0].Bytes, 0o644); err != nil {
		return fmt.Errorf("write %q: %w", outPath, err)
	}

	fmt.Fprintf(a.Stdout, "Generated image (%d bytes, provider=%s, model=%s, %dms) -> %s\n",
		len(res.Images[0].Bytes), resolvedProv, res.Model, res.LatencyMS, outPath,
	)
	return nil
}
