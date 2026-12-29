package agent_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/galtops/galt/internal/agent"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

type visualTurnCompleter struct {
	turn   atomic.Int32
	onTurn func(turn int, req providers.TurnRequest) (providers.TurnResponse, error)
}

func (s *visualTurnCompleter) ID() string                    { return "insightforge_local" }
func (s *visualTurnCompleter) Kind() provenance.ProviderKind { return provenance.KindLocal }
func (s *visualTurnCompleter) TOSClass() provenance.TOSClass { return provenance.TOSOpenPermissive }
func (s *visualTurnCompleter) DefaultModel() string          { return "qwen3.8:27b" }

func (s *visualTurnCompleter) CompleteTurn(ctx context.Context, req providers.TurnRequest) (providers.TurnResponse, error) {
	n := int(s.turn.Add(1))
	return s.onTurn(n, req)
}

func makeSamplePNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, color.RGBA{R: 30, G: 144, B: 255, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVisualToolsSelfCorrectionOutageFallbackAndImageRetry(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()

	var diagramHits atomic.Int32
	var imageHits atomic.Int32
	samplePNG := makeSamplePNGBytes(t)

	// Simulate InsightForge undergoing a rolling upgrade:
	//   - POST /v1/diagrams/render returns 503 Service Unavailable (must fall back seamlessly to built-in zero-CGO compiler!)
	//   - POST /v1/images/generations returns 503 on attempt 1 (GPU-1 cold lease) and 200 OK on retry attempt 2!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/diagrams/render":
			diagramHits.Add(1)
			http.Error(w, `{"error":"studio-sandbox container restarting"}`, http.StatusServiceUnavailable)
		case "/v1/images/generations":
			attempt := imageHits.Add(1)
			if attempt == 1 {
				http.Error(w, `{"error":"comfyui warming up gpu-1"}`, http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "flux1-schnell-fp8",
				"data": []map[string]any{
					{"b64_json": base64.StdEncoding.EncodeToString(samplePNG)},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
		ID:           "insightforge_local",
		Enabled:      true,
		BaseURL:      srv.URL + "/v1",
		APIKey:       "fb_test_key",
		DefaultModel: "qwen3.8:27b",
		Headers:      map[string]string{"X-InsightForge-Raw": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}

	var turn2SawSyntaxFeedback bool
	comp := &visualTurnCompleter{
		onTurn: func(turn int, req providers.TurnRequest) (providers.TurnResponse, error) {
			switch turn {
			case 1:
				// Turn 1: agent emits invalid Mermaid DSL on line 3.
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID:   "call_diag_bad",
						Type: "function",
						Function: providers.ToolCallFunction{
							Name:      "render_diagram",
							Arguments: `{"output_path":"docs/api-auth.svg","output_format":"both","source":"sequenceDiagram\n  participant Client\n  ??? BROKEN LINE 3 ???"}`,
						},
					}},
					Usage: providers.TokenUsage{PromptTokens: 200, OutputTokens: 40},
				}, nil
			case 2:
				// Verify Turn 1 returned structured DIAGRAM SYNTAX ERROR at line 3 without crashing.
				lastMsg := req.Messages[len(req.Messages)-1]
				if strings.Contains(lastMsg.Content, "DIAGRAM SYNTAX ERROR") && strings.Contains(lastMsg.Content, "line 3") {
					turn2SawSyntaxFeedback = true
				}
				// Self-correct diagram AND generate an illustration icon in parallel tool calls.
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{
						{
							ID:   "call_diag_good",
							Type: "function",
							Function: providers.ToolCallFunction{
								Name:      "render_diagram",
								Arguments: `{"output_path":"docs/api-auth.svg","output_format":"both","title":"OIDC Login","source":"sequenceDiagram\n  participant Client\n  participant API\n  Client->>API: POST /oauth/token\n  API-->>Client: 200 JWT"}`,
							},
						},
						{
							ID:   "call_img",
							Type: "function",
							Function: providers.ToolCallFunction{
								Name:      "generate_image",
								Arguments: `{"output_path":"assets/architecture-banner.png","prompt":"Minimalist isometric server rack icon"}`,
							},
						},
					},
					Usage: providers.TokenUsage{PromptTokens: 260, OutputTokens: 55},
				}, nil
			default:
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					Text:  "Rendered verified API sequence diagram (.svg, .png, .mmd) and banner illustration.",
					Usage: providers.TokenUsage{PromptTokens: 310, OutputTokens: 25},
				}, nil
			}
		},
	}

	loopRes, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:         comp,
		Model:             "qwen3.8:27b",
		SystemPrompt:      "You are an architecture diagram specialist.",
		InitialUserMsg:    "Create an OIDC API sequence diagram and banner.",
		WorkDir:           workDir,
		DiagramRenderer:   client,
		ImageGenerator:    client,
		EnableVisualTools: true,
	})
	if err != nil {
		t.Fatalf("RunLoop failed: %v", err)
	}
	if !turn2SawSyntaxFeedback {
		t.Fatal("expected Turn 2 to receive line-accurate DIAGRAM SYNTAX ERROR feedback from Turn 1")
	}
	if diagramHits.Load() == 0 {
		t.Fatal("expected remote InsightForge /v1/diagrams/render to be attempted before zero-CGO fallback")
	}
	if imageHits.Load() != 2 {
		t.Fatalf("expected /v1/images/generations 503->200 retry (2 hits), got %d", imageHits.Load())
	}

	for _, rel := range []string{"docs/api-auth.svg", "docs/api-auth.png", "docs/api-auth.mmd", "assets/architecture-banner.png"} {
		full := filepath.Join(workDir, rel)
		info, statErr := os.Stat(full)
		if statErr != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty artifact %s (err=%v)", rel, statErr)
		}
	}
	pngRaw, _ := os.ReadFile(filepath.Join(workDir, "docs/api-auth.png"))
	if _, err := png.Decode(bytes.NewReader(pngRaw)); err != nil {
		t.Fatalf("rendered fallback diagram PNG failed decode: %v", err)
	}
	if len(loopRes.ModifiedFiles) != 4 {
		t.Fatalf("ModifiedFiles = %v, want 4 artifacts", loopRes.ModifiedFiles)
	}
}

func TestParallelSubagentsConcurrencyDisjointLocksAndShadowOverlay(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "a.go"), []byte("package demo\nfunc A() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "b.go"), []byte("package demo\nfunc B() int { return 2 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. VerifyAllowedWriteFiles blocks unauthorized cross-file writes in execute subagents,
	//    and ReadOnlyTools blocks all writes in explore subagents.
	wsReadOnly, err := agent.NewWorkspaceTools(workDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wsReadOnly.Call(ctx, "write_file", `{"path":"a.go","content":"hacked"}`); err == nil {
		t.Fatal("expected read-only explore WorkspaceTools to reject write_file")
	}

	wsLocked, err := agent.NewWorkspaceTools(workDir, false)
	if err != nil {
		t.Fatal(err)
	}
	wsLocked.SetAllowedWriteFiles([]string{"a.go"})
	if _, err := wsLocked.Call(ctx, "write_file", `{"path":"b.go","content":"cross-file race"}`); err == nil {
		t.Fatal("expected AllowedWriteFiles=[a.go] to block write to b.go")
	}

	// 2. Verify SubagentToolset rejects overlapping target_files between sibling execute subagents,
	//    then runs valid disjoint execute subagents IN PARALLEL into a ShadowOverlay (0 disk writes!).
	overlay := agent.NewShadowOverlay()
	var active atomic.Int32
	var peak atomic.Int32
	bothEntered := make(chan struct{})
	var enteredCount atomic.Int32

	runner := func(subCtx context.Context, task agent.SubagentTask) agent.SubagentOutcome {
		cur := active.Add(1)
		for {
			prev := peak.Load()
			if cur <= prev || peak.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer active.Add(-1)

		if enteredCount.Add(1) == 2 {
			close(bothEntered)
		}
		select {
		case <-bothEntered:
		case <-time.After(2 * time.Second):
		}

		ws, wErr := agent.NewWorkspaceTools(workDir, task.Mode == agent.SubagentModeExplore)
		if wErr != nil {
			return agent.SubagentOutcome{ID: task.ID, Err: wErr}
		}
		ws.SetShadowOverlay(overlay)
		ws.SetAllowedWriteFiles(task.TargetFiles)

		target := task.TargetFiles[0]
		newBody := fmt.Sprintf("package demo\n// updated by %s\nfunc %s() int { return 42 }\n", task.ID, strings.ToUpper(strings.TrimSuffix(target, ".go")))
		rawArgs, _ := json.Marshal(map[string]string{"path": target, "content": newBody})
		if _, cErr := ws.Call(subCtx, "write_file", string(rawArgs)); cErr != nil {
			return agent.SubagentOutcome{ID: task.ID, Err: cErr}
		}
		return agent.SubagentOutcome{
			ID:            task.ID,
			Mode:          task.Mode,
			ProviderID:    "insightforge_local",
			Model:         "qwen3.8:27b",
			OutputText:    "Updated " + target,
			ModifiedFiles: []string{target},
			Usage:         providers.TokenUsage{PromptTokens: 120, OutputTokens: 30},
		}
	}

	var sawConflictErr bool
	lead := &visualTurnCompleter{
		onTurn: func(turn int, req providers.TurnRequest) (providers.TurnResponse, error) {
			switch turn {
			case 1:
				// Deliberately attempt overlapping target_files ("a.go" in both s1 & s2).
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID:   "sub_conflict",
						Type: "function",
						Function: providers.ToolCallFunction{
							Name:      "run_subagents",
							Arguments: `{"tasks":[{"id":"s1","mode":"execute","prompt":"Edit a.go","target_files":["a.go"]},{"id":"s2","mode":"execute","prompt":"Also edit a.go","target_files":["a.go"]}]}`,
						},
					}},
					Usage: providers.TokenUsage{PromptTokens: 150, OutputTokens: 40},
				}, nil
			case 2:
				last := req.Messages[len(req.Messages)-1]
				if strings.Contains(last.Content, "file conflict on \"a.go\"") {
					sawConflictErr = true
				}
				// Now dispatch truly file-disjoint parallel execute subagents!
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					ToolCalls: []providers.ToolCall{{
						ID:   "sub_disjoint",
						Type: "function",
						Function: providers.ToolCallFunction{
							Name:      "run_subagents",
							Arguments: `{"tasks":[{"id":"s1","mode":"execute","prompt":"Edit a.go","target_files":["a.go"]},{"id":"s2","mode":"execute","prompt":"Edit b.go","target_files":["b.go"]}]}`,
						},
					}},
					Usage: providers.TokenUsage{PromptTokens: 180, OutputTokens: 45},
				}, nil
			default:
				return providers.TurnResponse{
					Model: "qwen3.8:27b",
					Text:  "Both parallel subagents completed.",
					Usage: providers.TokenUsage{PromptTokens: 220, OutputTokens: 20},
				}, nil
			}
		},
	}

	res, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:      lead,
		Model:          "qwen3.8:27b",
		InitialUserMsg: "Refactor a.go and b.go in parallel",
		WorkDir:        workDir,
		ShadowOverlay:  overlay,
		SubagentRunner: runner,
	})
	if err != nil {
		t.Fatalf("RunLoop with subagents failed: %v", err)
	}
	if !sawConflictErr {
		t.Fatal("expected overlapping execute subagent target_files to be rejected with file conflict error")
	}
	if peak.Load() < 2 {
		t.Fatalf("expected parallel subagent overlap peak >= 2, got %d", peak.Load())
	}
	if res.SubagentsLaunched != 2 {
		t.Fatalf("SubagentsLaunched = %d, want 2", res.SubagentsLaunched)
	}

	// Because ShadowOverlay was active, live disk files MUST still contain their original contents!
	diskA, _ := os.ReadFile(filepath.Join(workDir, "a.go"))
	if strings.Contains(string(diskA), "updated by s1") {
		t.Fatal("ShadowOverlay leak: a.go was mutated on disk before operator approval!")
	}
	diff := overlay.RenderDiffPreview(40)
	if !strings.Contains(diff, "+// updated by s1") || !strings.Contains(diff, "+// updated by s2") {
		t.Fatalf("expected ShadowOverlay diff preview to contain both parallel subagent edits, got:\n%s", diff)
	}
}

type emptyPNGDiagramRenderer struct{}

func (emptyPNGDiagramRenderer) RenderDiagram(_ context.Context, _ providers.DiagramRenderRequest) (providers.DiagramRenderResponse, error) {
	return providers.DiagramRenderResponse{
		Valid:   true,
		Engine:  "mermaid",
		Backend: "mock-empty",
		// Intentionally empty SVG and empty PNGBytes to verify 0-byte PNG guard!
	}, nil
}

func TestVisualSaveSourceFlexBoolEmptyPNGGuardSubagentDirRejectAndSpendSeparation(t *testing.T) {
	ctx := context.Background()
	workDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workDir, "pkg", "handlers"), 0o755); err != nil {
		t.Fatal(err)
	}

	ws, err := agent.NewWorkspaceTools(workDir, false)
	if err != nil {
		t.Fatal(err)
	}

	// 1. save_source as JSON string "false" must unmarshal via flexBool and omit .mmd sidecar.
	visBuiltin := agent.NewVisualToolset(agent.VisualToolsetOptions{Workspace: ws})
	out, err := visBuiltin.CallTool(ctx, "render_diagram", `{"output_path":"docs/topo.svg","save_source":"false","source":"flowchart LR\n  A --> B"}`)
	if err != nil || !strings.Contains(out, "docs/topo.svg") {
		t.Fatalf("render_diagram with save_source=\"false\" failed: out=%q err=%v", out, err)
	}
	if _, err := os.Stat(filepath.Join(workDir, "docs", "topo.mmd")); !os.IsNotExist(err) {
		t.Fatalf("expected save_source=\"false\" to omit topo.mmd, got err=%v", err)
	}

	// 2. Empty PNG payload from remote DiagramRenderer must return an error without writing a 0-byte .png.
	visEmpty := agent.NewVisualToolset(agent.VisualToolsetOptions{
		Workspace:       ws,
		DiagramRenderer: emptyPNGDiagramRenderer{},
	})
	if _, err := visEmpty.CallTool(ctx, "render_diagram", `{"output_path":"docs/empty.png","output_format":"png","source":"flowchart LR\n  A --> B"}`); err == nil {
		t.Fatal("expected render_diagram to error when PNG payload is 0 bytes")
	}
	if _, err := os.Stat(filepath.Join(workDir, "docs", "empty.png")); !os.IsNotExist(err) {
		t.Fatalf("0-byte docs/empty.png should NOT have been written to disk (err=%v)", err)
	}

	// 3. SubagentToolset must reject directory paths in target_files upfront when mode == "execute".
	sub := agent.NewSubagentToolset(workDir, false, nil, func(_ context.Context, task agent.SubagentTask) agent.SubagentOutcome {
		t.Fatalf("runner must not be called when target_files contains directory %v", task.TargetFiles)
		return agent.SubagentOutcome{}
	})
	for _, badArgs := range []string{
		`{"tasks":[{"id":"d1","mode":"execute","prompt":"edit dir","target_files":["pkg/handlers"]}]}`,
		`{"tasks":[{"id":"d2","mode":"execute","prompt":"edit slash dir","target_files":["newdir/"]}]}`,
	} {
		if _, err := sub.CallTool(ctx, "run_subagents", badArgs); err == nil || !strings.Contains(err.Error(), "explicit relative file paths") {
			t.Fatalf("expected directory target_file rejection with explicit file path guidance, got: %v", err)
		}
	}

	// 4. Parent SpendCommitted & EstCostUSD must NOT double-count subagent EstCostUSD or mark uncommitted parent spend as committed.
	lead := &visualTurnCompleter{
		onTurn: func(turn int, _ providers.TurnRequest) (providers.TurnResponse, error) {
			if turn == 1 {
				return providers.TurnResponse{
					Model: "claude-sonnet",
					ToolCalls: []providers.ToolCall{{
						ID:   "sub-cost",
						Type: "function",
						Function: providers.ToolCallFunction{
							Name:      "run_subagents",
							Arguments: `{"tasks":[{"id":"s1","mode":"explore","prompt":"Audit handlers"}]}`,
						},
					}},
					Usage: providers.TokenUsage{PromptTokens: 500, OutputTokens: 50, EstCostUSD: 0.05, SpendCommitted: false},
				}, nil
			}
			return providers.TurnResponse{
				Model: "claude-sonnet",
				Text:  "Done.",
				Usage: providers.TokenUsage{PromptTokens: 600, OutputTokens: 30, EstCostUSD: 0.04, SpendCommitted: false},
			}, nil
		},
	}
	res, err := agent.RunLoop(ctx, agent.LoopRequest{
		Completer:      lead,
		WorkDir:        workDir,
		InitialUserMsg: "Audit with subagent",
		SubagentRunner: func(_ context.Context, task agent.SubagentTask) agent.SubagentOutcome {
			return agent.SubagentOutcome{
				ID:         task.ID,
				Mode:       task.Mode,
				OutputText: "ok",
				Usage:      providers.TokenUsage{PromptTokens: 300, OutputTokens: 40, EstCostUSD: 0.12, SpendCommitted: true},
			}
		},
	})
	if err != nil {
		t.Fatalf("RunLoop failed: %v", err)
	}
	if res.TotalUsage.SpendCommitted {
		t.Fatal("parent TotalUsage.SpendCommitted was falsely marked true from subagent usage!")
	}
	if diff := res.TotalUsage.EstCostUSD - 0.09; diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("parent TotalUsage.EstCostUSD = %.4f, want 0.0900 (without double-counting subagent $0.12)", res.TotalUsage.EstCostUSD)
	}
	if diff := res.SubagentUsage.EstCostUSD - 0.12; diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("res.SubagentUsage.EstCostUSD = %.4f, want 0.1200", res.SubagentUsage.EstCostUSD)
	}
}
