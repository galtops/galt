package chat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/diagrams"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
	"github.com/galtops/galt/internal/router"
)

const (
	ModeApply  = "apply"
	ModeShadow = "shadow"
)

func normalizeChatExecutionMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ModeApply, "write", "live":
		return ModeApply, nil
	case ModeShadow, "read-only", "readonly":
		return ModeShadow, nil
	default:
		return "", fmt.Errorf("invalid execution mode %q (expected apply or shadow)", raw)
	}
}

func (s *Session) cmdMode(rest string) error {
	arg := strings.ToLower(strings.TrimSpace(rest))
	switch arg {
	case "", "status":
		if s.executionMode == ModeShadow {
			fmt.Fprintln(s.stdout, "Execution mode: shadow (read-only diagnosis + staged diff preview + [APPROVE / REJECT / ESCALATE] gate)")
		} else {
			fmt.Fprintln(s.stdout, "Execution mode: apply (direct contained workspace edits)")
		}
		return nil
	default:
		m, err := normalizeChatExecutionMode(arg)
		if err != nil {
			return fmt.Errorf("usage: /mode [shadow|apply|status]: %w", err)
		}
		s.executionMode = m
		if m == ModeShadow {
			fmt.Fprintln(s.stdout, "Execution mode: shadow (0 files modified on disk until you enter APPROVE)")
		} else {
			fmt.Fprintln(s.stdout, "Execution mode: apply (direct contained workspace edits)")
		}
		return nil
	}
}

func (s *Session) promptShadowApproval(ctx context.Context, overlay *agent.ShadowOverlay) (decision string, feedback string, err error) {
	s.waitingApproval.Store(true)
	defer func() {
		s.waitingApproval.Store(false)
		s.touchActivity()
	}()

	diffPreview, _ := pruner.SanitizeContextText(overlay.RenderDiffPreview(60))
	fmt.Fprintf(
		s.stdout,
		"\n=== Proposed Shadow Fix (%d file(s) staged — 0 files modified on disk) ===\n%s\n",
		len(overlay.Changes()), diffPreview,
	)

	promptLine := "Decision [APPROVE / REJECT / ESCALATE]: "
	var ans string
	if s.asyncInputEnabled && s.stdinFile != nil && !s.sawEOF {
		ch := make(chan string, 1)
		s.queueMu.Lock()
		s.approvalReplyCh = ch
		s.queueMu.Unlock()
		defer func() {
			s.queueMu.Lock()
			if s.approvalReplyCh == ch {
				s.approvalReplyCh = nil
			}
			s.queueMu.Unlock()
		}()

		fmt.Fprint(s.stderr, promptLine)
		select {
		case <-ctx.Done():
			return "REJECT", "", ctx.Err()
		case reply, ok := <-ch:
			if !ok {
				return "REJECT", "", nil
			}
			ans = reply
		}
	} else {
		fmt.Fprint(s.stderr, promptLine)
		if s.reader == nil || s.sawEOF {
			return "REJECT", "", nil
		}
		rawAns, rErr := readBoundedLine(s.reader, 4096)
		if errors.Is(rErr, io.EOF) {
			s.sawEOF = true
			if strings.TrimSpace(rawAns) == "" {
				return "REJECT", "", nil
			}
		} else if rErr != nil {
			return "REJECT", "", rErr
		}
		ans = rawAns
	}

	trimmed := strings.TrimSpace(ans)
	if trimmed == "" {
		return "REJECT", "", nil
	}
	tok, tail := splitCommandName(trimmed)
	switch strings.ToLower(tok) {
	case "approve", "a", "yes", "y", "apply":
		return "APPROVE", "", nil
	case "escalate", "e", "frontier":
		return "ESCALATE", strings.TrimSpace(tail), nil
	default:
		return "REJECT", strings.TrimSpace(tail), nil
	}
}

func (s *Session) cmdDiagram(ctx context.Context, rest string) error {
	outRel, srcArg, err := splitFirstArg(rest)
	if err != nil || outRel == "" || strings.TrimSpace(srcArg) == "" {
		return errors.New("usage: /diagram <out.svg|.png> <inline Mermaid/D2/DOT DSL or @source-file>")
	}
	ws, err := agent.NewWorkspaceTools(s.workDir, false)
	if err != nil {
		return err
	}

	dsl := strings.TrimSpace(srcArg)
	engine := diagrams.EngineAuto
	if strings.HasPrefix(dsl, "@") {
		srcPath := strings.TrimSpace(strings.TrimPrefix(dsl, "@"))
		_, realSrc, rErr := pruner.ResolveContainedPath(s.workDir, srcPath)
		if rErr != nil {
			return fmt.Errorf("/diagram source file %q: %w", srcPath, rErr)
		}
		raw, rErr := os.ReadFile(realSrc)
		if rErr != nil {
			return fmt.Errorf("/diagram read %q: %w", srcPath, rErr)
		}
		dsl = string(raw)
		switch strings.ToLower(filepath.Ext(srcPath)) {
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

	ext := strings.ToLower(filepath.Ext(outRel))
	outFmt := diagrams.FormatSVG
	if ext == ".png" {
		outFmt = diagrams.FormatPNG
	}

	res, err := providers.RenderDiagramResilient(ctx, s.rt.Registry().DefaultDiagramRenderer(), providers.DiagramRenderRequest{
		Engine:       engine,
		Source:       dsl,
		OutputFormat: outFmt,
		Theme:        diagrams.ThemeLight,
		Scale:        2.0,
	})
	if err != nil {
		return err
	}
	if !res.Valid {
		if res.Line > 0 {
			return fmt.Errorf("diagram syntax error (%s line %d): %s", res.Engine, res.Line, res.Error)
		}
		return fmt.Errorf("diagram syntax error (%s): %s", res.Engine, res.Error)
	}

	payload := []byte(res.SVG)
	if outFmt == diagrams.FormatPNG {
		payload = res.PNGBytes
		if len(payload) == 0 {
			if localPNG, pErr := diagrams.Render(diagrams.RenderRequest{
				Engine:       res.Engine,
				Source:       dsl,
				OutputFormat: diagrams.FormatPNG,
				Theme:        diagrams.ThemeLight,
				Scale:        2.0,
			}); pErr == nil && localPNG.Valid {
				payload = localPNG.PNGBytes
			}
		}
	}
	if len(payload) == 0 {
		return fmt.Errorf("/diagram: rendered empty %s payload", outFmt)
	}
	if _, err := ws.WriteContainedBytes(outRel, payload); err != nil {
		return err
	}
	fmt.Fprintf(s.stdout, "Rendered %s diagram (%dx%d, backend=%s) -> %s\n",
		res.Engine, res.Width, res.Height, res.Backend, outRel,
	)
	return nil
}

func (s *Session) cmdImage(ctx context.Context, rest string) error {
	outRel, prompt, err := splitFirstArg(rest)
	if err != nil || outRel == "" || strings.TrimSpace(prompt) == "" {
		return errors.New("usage: /image <out.png> <visual prompt>")
	}
	ws, err := agent.NewWorkspaceTools(s.workDir, false)
	if err != nil {
		return err
	}
	gen, provID, ok := s.rt.Registry().DefaultImageGenerator(ctx)
	if !ok || gen == nil {
		return errors.New("/image: no eligible /v1/images/generations provider configured (enable a local image provider in providers.yaml or set `/key set openai <key>`)")
	}
	res, err := gen.GenerateImage(ctx, providers.ImageGenerateRequest{
		Prompt: strings.TrimSpace(prompt),
		N:      1,
		Size:   "1024x1024",
	})
	if err != nil {
		return err
	}
	if len(res.Images) == 0 || len(res.Images[0].Bytes) == 0 {
		return errors.New("/image: provider returned empty image payload")
	}
	if _, err := ws.WriteContainedBytes(outRel, res.Images[0].Bytes); err != nil {
		return err
	}
	s.addUsage(res.Usage)
	fmt.Fprintf(s.stdout, "Generated image (%d bytes, provider=%s, model=%s) -> %s\n",
		len(res.Images[0].Bytes), provID, res.Model, outRel,
	)
	return nil
}

func formatCachedRecipeLine(cartName, title, prompt, id string) string {
	return "Cached recipe -> " + router.FormatRecipeSlug(cartName, title, prompt, id)
}

func (s *Session) cmdUndo(rest string) error {
	trimmed := strings.TrimSpace(rest)
	if strings.EqualFold(trimmed, "--list") || strings.EqualFold(trimmed, "list") {
		cps, err := agent.ListCheckpoints(s.checkpointDir)
		if err != nil {
			return err
		}
		if len(cps) == 0 {
			fmt.Fprintln(s.stdout, "No saved rollback checkpoints.")
			return nil
		}
		for _, cp := range cps {
			status := "ACTIVE"
			if cp.RevertedAt != nil {
				status = "REVERTED"
			}
			fmt.Fprintf(s.stdout, "  %s  [%s]  tag=%s  dir=%s  (%d file(s))\n",
				cp.ID, status, cp.CapabilityTag, cp.WorkDir, len(cp.Files),
			)
		}
		return nil
	}
	force := false
	targetID := ""
	for _, tok := range strings.Fields(trimmed) {
		if tok == "--force" {
			force = true
		} else if targetID == "" {
			targetID = tok
		}
	}
	cp, restored, err := agent.UndoCheckpoint(s.checkpointDir, s.workDir, targetID, force, time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Fprintf(s.stdout, "Reverted filesystem checkpoint %s (%d workspace file(s) restored; external cluster/DB state is not rolled back): %s\n", cp.ID, len(restored), strings.Join(restored, ", "))
	return nil
}
