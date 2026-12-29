package eval_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/eval"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/store"
	"github.com/galtops/galt/internal/verify"
)

func TestLoadSuite_AllShippedCartridges(t *testing.T) {
	cartridgesRoot := filepath.Join("..", "..", "cartridges")
	shipped := []struct {
		dir       string
		wantTag   string
		wantCases int
	}{
		{dir: "lang-go", wantTag: "lang:go", wantCases: 2},
		{dir: "lang-python", wantTag: "lang:python", wantCases: 2},
		{dir: "ops-linux", wantTag: "ops:linux", wantCases: 2},
		{dir: "k8s-tanka", wantTag: "k8s:tanka", wantCases: 2},
	}

	runner := verify.NewExecRunner()

	for _, tc := range shipped {
		t.Run(tc.dir, func(t *testing.T) {
			cartPath := filepath.Join(cartridgesRoot, tc.dir)
			cart, err := cartridge.Load(cartPath)
			if err != nil {
				t.Fatalf("cartridge.Load(%s): %v", tc.dir, err)
			}
			if cart.CapabilityTag() != tc.wantTag {
				t.Fatalf("CapabilityTag = %q, want %q", cart.CapabilityTag(), tc.wantTag)
			}

			cases, err := eval.LoadSuite(cart)
			if err != nil {
				t.Fatalf("eval.LoadSuite(%s): %v", tc.dir, err)
			}
			if len(cases) != tc.wantCases {
				t.Fatalf("len(cases) = %d, want %d", len(cases), tc.wantCases)
			}

			for _, c := range cases {
				if c.ID == "" || c.Prompt == "" {
					t.Fatalf("case %+v missing ID or Prompt", c)
				}
				if c.EffectiveMaxTurns() <= 0 {
					t.Fatalf("case %q EffectiveMaxTurns = %d", c.ID, c.EffectiveMaxTurns())
				}
				if len(c.Files) == 0 {
					t.Fatalf("case %q expected non-empty initial fixture files", c.ID)
				}

				// Anti-vacuous-pass check on our own starter suites: materialize each
				// unedited starter fixture and confirm verification FAILS before any
				// specialist edit is applied.
				workDir := t.TempDir()
				for rel, content := range c.Files {
					dst := filepath.Join(workDir, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
						t.Fatalf("mkdir %s: %v", dst, err)
					}
					if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
						t.Fatalf("write %s: %v", dst, err)
					}
				}

				var spec verify.Spec
				if c.Verification != nil && len(c.Verification.Commands) > 0 {
					spec = *c.Verification
				} else {
					for _, vc := range cart.Manifest.Verification.Commands {
						spec.Commands = append(spec.Commands, verify.CommandSpec{
							Name:         vc.Name,
							Cmd:          vc.Cmd,
							Required:     vc.Required,
							FailOnOutput: vc.FailOnOutput,
						})
					}
				}
				spec.PerCommandTimeout = 20 * time.Second

				res, err := runner.Verify(context.Background(), workDir, spec)
				if err != nil {
					t.Fatalf("unedited starter fixture Verify(%s/%s) errored: %v", tc.dir, c.ID, err)
				}
				if res.Status != provenance.VerifyFailed {
					t.Fatalf("unedited starter fixture %s/%s unexpectedly yielded status=%q (must fail before agent fix!)", tc.dir, c.ID, res.Status)
				}
			}
		})
	}
}

func TestParseSuiteYAML_PathEscapeAndValidationGuards(t *testing.T) {
	badFiles := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name: "parent traversal ../evil.go",
			yaml: `version: 1
cases:
  - id: escape-parent
    prompt: "fix it"
    files:
      "../evil.go": "package evil"
`,
			wantErr: eval.ErrPathEscape,
		},
		{
			name: "nested parent traversal sub/../../evil.go",
			yaml: `version: 1
cases:
  - id: escape-nested
    prompt: "fix it"
    files:
      "sub/../../evil.go": "package evil"
`,
			wantErr: eval.ErrPathEscape,
		},
		{
			name: "absolute path /etc/passwd",
			yaml: `version: 1
cases:
  - id: escape-abs
    prompt: "fix it"
    files:
      "/etc/passwd": "root"
`,
			wantErr: eval.ErrPathEscape,
		},
		{
			name:    "NUL byte in path",
			yaml:    "version: 1\ncases:\n  - id: escape-nul\n    prompt: fix\n    files:\n      \"bad\\0file.go\": \"package p\"\n",
			wantErr: eval.ErrPathEscape,
		},
	}

	for _, tc := range badFiles {
		t.Run(tc.name, func(t *testing.T) {
			_, err := eval.ParseSuiteYAML([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}

	t.Run("unknown YAML field rejected", func(t *testing.T) {
		raw := `version: 1
cases:
  - id: c1
    prompt: "do task"
    unknown_field: true
`
		if _, err := eval.ParseSuiteYAML([]byte(raw)); err == nil {
			t.Fatal("expected unknown_field to be rejected by KnownFields(true)")
		}
	})

	t.Run("symlink escape and vacuous verification rejected by LoadSuite", func(t *testing.T) {
		tmp := t.TempDir()
		outsideFile := filepath.Join(tmp, "outside.yaml")
		if err := os.WriteFile(outsideFile, []byte("version: 1\ncases:\n  - id: c1\n    prompt: hi\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cartDir := filepath.Join(tmp, "cart")
		if err := os.MkdirAll(filepath.Join(cartDir, "eval"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Vacuous Cartridge with zero verification commands.
		manifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: vacuous-test
  version: 0.1.0
  capability_tag: test:vacuous
  description: test cartridge
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
`
		if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("Test specialist.\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// 1. Empty eval dir -> ErrEmptySuite.
		cart, err := cartridge.Load(cartDir)
		if err != nil {
			t.Fatalf("cartridge.Load: %v", err)
		}
		if _, err := eval.LoadSuite(cart); !errors.Is(err, eval.ErrEmptySuite) {
			t.Fatalf("empty dir: got %v, want ErrEmptySuite", err)
		}

		// 2. Vacuous case (zero verification commands in both case & manifest) -> ErrVacuousVerification.
		casePath := filepath.Join(cartDir, "eval", "cases.yaml")
		if err := os.WriteFile(casePath, []byte("version: 1\ncases:\n  - id: vac1\n    prompt: test\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := eval.LoadSuite(cart); !errors.Is(err, eval.ErrVacuousVerification) {
			t.Fatalf("vacuous verification: got %v, want ErrVacuousVerification", err)
		}

		// 3. Symlinked YAML file escaping eval/ -> ErrPathEscape.
		_ = os.Remove(casePath)
		if err := os.Symlink(outsideFile, filepath.Join(cartDir, "eval", "escape.yaml")); err != nil {
			t.Fatal(err)
		}
		if _, err := eval.LoadSuite(cart); !errors.Is(err, eval.ErrPathEscape) {
			t.Fatalf("escaping symlink: got %v, want ErrPathEscape", err)
		}
	})
}

// ablationMockCompleter implements providers.TurnCompleter directly in-process,
// inspecting whether Cartridge SystemPrompt + seeded hybrid RecipeHints are
// present on each multi-turn tool-loop request:
//   - Cartridge mode (SystemPrompt + RecipeHints present): solves 2/2 cases
//     directly in 2 compact turns (edit_file -> final response) using 240 total
//     tokens per case (480 suite tokens).
//   - Unadapted Base Socket mode (empty SystemPrompt + zero RecipeHints):
//     meanders through extra exploration turns (list_dir -> read_file ->
//     edit_file -> final response) using 420 total tokens per case (840 suite
//     tokens), passing case-1 (1/2) while omitting sentinel `%w` wrapping on
//     case-2 because it lacks the Cartridge's system.md & recipe guidance!
type ablationMockCompleter struct {
	mu               sync.Mutex
	cartridgePrompts []string
	baselinePrompts  []string
	baselineHadSys   bool
	baselineHadHints bool
}

func (m *ablationMockCompleter) ID() string                    { return "mock_local" }
func (m *ablationMockCompleter) Kind() provenance.ProviderKind { return provenance.KindLocal }
func (m *ablationMockCompleter) TOSClass() provenance.TOSClass { return provenance.TOSOpenPermissive }
func (m *ablationMockCompleter) DefaultModel() string          { return "qwen3.5:9b" }

func (m *ablationMockCompleter) CompleteTurn(_ context.Context, req providers.TurnRequest) (providers.TurnResponse, error) {
	hasSystem := len(req.Messages) > 0 && req.Messages[0].Role == "system" && strings.Contains(req.Messages[0].Content, "focused Go engineering specialist")

	var initialUser string
	for _, msg := range req.Messages {
		if msg.Role == "user" {
			initialUser = msg.Content
			break
		}
	}
	hasHints := strings.Contains(initialUser, "### Cached Recipe Hints") && strings.Contains(initialUser, "fmt.Errorf")
	isCase1 := strings.Contains(initialUser, "ClampInt")

	// Count how many tool results have already been appended in this loop.
	toolResults := 0
	lastToolOutput := ""
	for _, msg := range req.Messages {
		if msg.Role == "tool" {
			toolResults++
			lastToolOutput = msg.Content
		}
	}

	m.mu.Lock()
	if toolResults == 0 {
		if hasSystem {
			m.cartridgePrompts = append(m.cartridgePrompts, initialUser)
		} else {
			m.baselinePrompts = append(m.baselinePrompts, initialUser)
			if len(req.Messages) > 0 && req.Messages[0].Role == "system" {
				m.baselineHadSys = true
			}
			if strings.Contains(initialUser, "### Cached Recipe Hints") {
				m.baselineHadHints = true
			}
		}
	}
	m.mu.Unlock()

	makeEditCall := func(id, path, oldText, newText string) providers.ToolCall {
		args, _ := json.Marshal(map[string]any{
			"path":              path,
			"old_text":          oldText,
			"new_text":          newText,
			"create_if_missing": false,
		})
		return providers.ToolCall{
			ID:   id,
			Type: "function",
			Function: providers.ToolCallFunction{
				Name:      "edit_file",
				Arguments: string(args),
			},
		}
	}

	// Cartridge Specialist Mode: guided by system.md + recipe hints -> 2 turns, 240 tokens/case, 2/2 pass.
	if hasSystem && hasHints {
		if toolResults == 0 {
			// First verify via read_file + edit_file or direct edit_file on known fixture.
			if isCase1 {
				tc := makeEditCall(
					"call_cart_c1",
					"clamp.go",
					"return v",
					"if v < lo {\n\t\treturn lo\n\t}\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v",
				)
				return providers.TurnResponse{
					Model:     req.Model,
					ToolCalls: []providers.ToolCall{tc},
					Usage:     providers.TokenUsage{PromptTokens: 100, OutputTokens: 30},
					LatencyMS: 12,
				}, nil
			}
			tc := makeEditCall(
				"call_cart_c2",
				"wrap.go",
				`return "", fmt.Errorf("read failed: %s", err.Error())`,
				`return "", fmt.Errorf("read greeting: %w", err)`,
			)
			return providers.TurnResponse{
				Model:     req.Model,
				ToolCalls: []providers.ToolCall{tc},
				Usage:     providers.TokenUsage{PromptTokens: 100, OutputTokens: 30},
				LatencyMS: 12,
			}, nil
		}
		return providers.TurnResponse{
			Text:      "Completed idiomatic Go fix.",
			Model:     req.Model,
			Usage:     providers.TokenUsage{PromptTokens: 90, OutputTokens: 20},
			LatencyMS: 8,
		}, nil
	}

	// Unadapted Base Socket Mode: zero system prompt, zero recipe hints -> 4 turns, 420 tokens/case, 1/2 pass.
	switch toolResults {
	case 0:
		return providers.TurnResponse{
			Model: req.Model,
			ToolCalls: []providers.ToolCall{{
				ID:   "call_base_list",
				Type: "function",
				Function: providers.ToolCallFunction{
					Name:      "list_dir",
					Arguments: `{"path":"."}`,
				},
			}},
			Usage:     providers.TokenUsage{PromptTokens: 70, OutputTokens: 35},
			LatencyMS: 15,
		}, nil
	case 1:
		target := "wrap.go"
		if isCase1 {
			target = "clamp.go"
		}
		args, _ := json.Marshal(map[string]any{"path": target})
		return providers.TurnResponse{
			Model: req.Model,
			ToolCalls: []providers.ToolCall{{
				ID:   "call_base_read",
				Type: "function",
				Function: providers.ToolCallFunction{
					Name:      "read_file",
					Arguments: string(args),
				},
			}},
			Usage:     providers.TokenUsage{PromptTokens: 95, OutputTokens: 35},
			LatencyMS: 15,
		}, nil
	case 2:
		// Confirm workspace isolation: Baseline must read the ORIGINAL unedited file,
		// proving Cartridge mode's earlier edit happened in a separate temp dir!
		if isCase1 && strings.Contains(lastToolOutput, "if v < lo") {
			return providers.TurnResponse{
				Text:  "WORKSPACE CONTAMINATION DETECTED",
				Model: req.Model,
				Usage: providers.TokenUsage{PromptTokens: 100, OutputTokens: 20},
			}, nil
		}

		if isCase1 {
			// Baseline solves simple arithmetic clamp on case 1...
			tc := makeEditCall(
				"call_base_edit_c1",
				"clamp.go",
				"return v",
				"if v < lo {\n\t\treturn lo\n\t}\n\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v",
			)
			return providers.TurnResponse{
				Model:     req.Model,
				ToolCalls: []providers.ToolCall{tc},
				Usage:     providers.TokenUsage{PromptTokens: 110, OutputTokens: 40},
				LatencyMS: 18,
			}, nil
		}
		// ...but on case 2, without Cartridge system.md + error-wrapping recipe,
		// Baseline uses %v instead of %w, failing errors.Is(err, os.ErrNotExist)!
		tc := makeEditCall(
			"call_base_edit_c2",
			"wrap.go",
			`return "", fmt.Errorf("read failed: %s", err.Error())`,
			`return "", fmt.Errorf("read greeting: %v", err)`,
		)
		return providers.TurnResponse{
			Model:     req.Model,
			ToolCalls: []providers.ToolCall{tc},
			Usage:     providers.TokenUsage{PromptTokens: 110, OutputTokens: 40},
			LatencyMS: 18,
		}, nil
	default:
		return providers.TurnResponse{
			Text:      "Done.",
			Model:     req.Model,
			Usage:     providers.TokenUsage{PromptTokens: 15, OutputTokens: 20},
			LatencyMS: 10,
		}, nil
	}
}

func TestEvaluator_RunSuite_EndToEndAblationAndManifestStamping(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 20, 0, 0, 0, time.UTC)

	// Copy lang-go into an isolated TempDir and replace its eval/cases.yaml with
	// two fast deterministic Go cases so we can safely test UpdateManifest: true
	// without touching any tracked repository files.
	srcCartDir := filepath.Join("..", "..", "cartridges", "lang-go")
	tempCartDir := filepath.Join(t.TempDir(), "lang-go-copy")
	copyDirRecursive(t, srcCartDir, tempCartDir)

	ablationSuiteYAML := `version: 1
cases:
  - id: clamp-int-bounds
    description: Clamp integer into inclusive bounds.
    max_turns: 6
    prompt: "Fix ClampInt in clamp.go so values below lo return lo and values above hi return hi."
    files:
      go.mod: |
        module example.com/ablationclamp

        go 1.23
      clamp.go: |
        package ablationclamp

        func ClampInt(v, lo, hi int) int {
        	return v
        }
      clamp_test.go: |
        package ablationclamp

        import "testing"

        func TestClampInt(t *testing.T) {
        	if got := ClampInt(-3, 0, 10); got != 0 {
        		t.Fatalf("got %d, want 0", got)
        	}
        	if got := ClampInt(42, 0, 10); got != 10 {
        		t.Fatalf("got %d, want 10", got)
        	}
        	if got := ClampInt(5, 0, 10); got != 5 {
        		t.Fatalf("got %d, want 5", got)
        	}
        }
    verification:
      commands:
        - name: gofmt
          cmd: ["gofmt", "-l", "."]
          required: true
          fail_on_output: true
        - name: go-test
          cmd: ["go", "test", "-count=1", "./..."]
          required: true

  - id: wrap-error-chain
    description: Preserve sentinel error chain with fmt.Errorf and %w.
    max_turns: 6
    prompt: "Update ReadGreeting in wrap.go to wrap errors with context so errors.Is(err, os.ErrNotExist) succeeds."
    files:
      go.mod: |
        module example.com/ablationwrap

        go 1.23
      wrap.go: |
        package ablationwrap

        import (
        	"fmt"
        	"os"
        	"strings"
        )

        func ReadGreeting(path string) (string, error) {
        	b, err := os.ReadFile(path)
        	if err != nil {
        		return "", fmt.Errorf("read failed: %s", err.Error())
        	}
        	return strings.TrimSpace(string(b)), nil
        }
      wrap_test.go: |
        package ablationwrap

        import (
        	"errors"
        	"os"
        	"path/filepath"
        	"testing"
        )

        func TestReadGreeting(t *testing.T) {
        	missing := filepath.Join(t.TempDir(), "nope.txt")
        	if _, err := ReadGreeting(missing); !errors.Is(err, os.ErrNotExist) {
        		t.Fatalf("expected wrapped os.ErrNotExist, got %v", err)
        	}
        }
    verification:
      commands:
        - name: gofmt
          cmd: ["gofmt", "-l", "."]
          required: true
          fail_on_output: true
        - name: go-test
          cmd: ["go", "test", "-count=1", "./..."]
          required: true
`
	if err := os.MkdirAll(filepath.Join(tempCartDir, "eval"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tempCartDir, "eval", "cases.yaml"), []byte(ablationSuiteYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Open SQLite v3 store and wire a mock embedding server + mock TurnCompleter.
	embedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/embeddings" {
			var body struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			type embItem struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			}
			items := make([]embItem, len(body.Input))
			for i := range body.Input {
				items[i] = embItem{Index: i, Embedding: []float32{0.75, 0.25, 0.1, float32(i + 1)}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3-embedding:0.6b",
				"data":  items,
			})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(embedSrv.Close)

	dbPath := filepath.Join(t.TempDir(), "eval_ablation.db")
	st, err := store.Open(ctx, store.Config{
		Path:       dbPath,
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	provCfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal:  "insightforge_local",
			EmbedProvider: "insightforge_local",
			EmbedModel:    "qwen3-embedding:0.6b",
			EmbedDim:      4,
		},
		Providers: []providers.ProviderSpec{
			{
				ID:           "insightforge_local",
				Kind:         provenance.KindLocal,
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      embedSrv.URL + "/v1",
				DefaultModel: "qwen3.8:27b",
				EmbedModel:   "qwen3-embedding:0.6b",
			},
		},
	}
	rec, err := provCfg.Providers[0].ToStoreRecord()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProvider(ctx, rec); err != nil {
		t.Fatal(err)
	}
	reg, err := providers.NewRegistry(provCfg, providers.RegistryOptions{
		StoreRecords: map[string]store.ProviderRecord{rec.ID: rec},
		Now:          now,
	})
	if err != nil {
		t.Fatalf("providers.NewRegistry: %v", err)
	}

	mockComp := &ablationMockCompleter{}
	evaluator, err := eval.New(eval.Config{
		Store:     st,
		Registry:  reg,
		Completer: mockComp,
		NowFunc:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("eval.New: %v", err)
	}

	report, err := evaluator.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:    tempCartDir,
		CompareBaseline: true,
		UpdateManifest:  true,
		VerifyTimeout:   30 * time.Second,
	})
	if err != nil {
		t.Fatalf("evaluator.RunSuite: %v", err)
	}

	// 1. Verify A/B ablation isolation invariants observed by the TurnCompleter.
	if mockComp.baselineHadSys {
		t.Fatal("baseline run unexpectedly included a system prompt message")
	}
	if mockComp.baselineHadHints {
		t.Fatal("baseline run unexpectedly included cached recipe hints")
	}
	if len(mockComp.cartridgePrompts) != 2 || len(mockComp.baselinePrompts) != 2 {
		t.Fatalf("prompt counts = (cart=%d, base=%d), want (2, 2)", len(mockComp.cartridgePrompts), len(mockComp.baselinePrompts))
	}

	// 2. Verify pass rates & token savings math.
	if report.EvalRun.ModelName != "qwen3.5:9b" {
		t.Fatalf("ModelName = %q, want Cartridge PreferredLocalModels[0] %q", report.EvalRun.ModelName, "qwen3.5:9b")
	}
	if report.EvalRun.TotalCases != 2 {
		t.Fatalf("TotalCases = %d, want 2", report.EvalRun.TotalCases)
	}
	if report.EvalRun.CartridgePassed != 2 || report.EvalRun.CartridgePassRate != 1.0 {
		t.Fatalf("Cartridge pass = (%d, %v), want (2, 1.0)", report.EvalRun.CartridgePassed, report.EvalRun.CartridgePassRate)
	}
	if report.EvalRun.BaselinePassed != 1 || report.EvalRun.BaselinePassRate != 0.5 {
		t.Fatalf("Baseline pass = (%d, %v), want (1, 0.5)", report.EvalRun.BaselinePassed, report.EvalRun.BaselinePassRate)
	}
	if report.EvalRun.CartridgeTokens != 480 || report.EvalRun.BaselineTokens != 840 {
		t.Fatalf("Tokens = (cart=%d, base=%d), want (480, 840)", report.EvalRun.CartridgeTokens, report.EvalRun.BaselineTokens)
	}
	wantSavedPct := (float64(840-480) / 840.0) * 100.0
	if math.Abs(report.EvalRun.AvgTokensSavedPct-wantSavedPct) > 1e-6 || report.EvalRun.AvgTokensSavedPct <= 0 {
		t.Fatalf("AvgTokensSavedPct = %v, want %v (> 0)", report.EvalRun.AvgTokensSavedPct, wantSavedPct)
	}
	if len(report.CartridgeCases) != 2 || len(report.BaselineCases) != 2 {
		t.Fatalf("case outcome slices = (%d, %d), want (2, 2)", len(report.CartridgeCases), len(report.BaselineCases))
	}
	if !report.BaselineCases[0].Passed || report.BaselineCases[1].Passed {
		t.Fatalf("unexpected baseline per-case pass states: %+v", report.BaselineCases)
	}

	// 3. Verify SQLite persistence via Store.ListEvalRuns.
	persisted, err := st.ListEvalRuns(ctx, "lang:go", 10)
	if err != nil {
		t.Fatalf("st.ListEvalRuns: %v", err)
	}
	if len(persisted) != 1 {
		t.Fatalf("len(persisted) = %d, want 1", len(persisted))
	}
	row := persisted[0]
	if row.ID != report.EvalRun.ID || !row.CompareBaseline || row.CartridgePassRate != 1.0 || row.BaselinePassRate != 0.5 {
		t.Fatalf("persisted row mismatch: %+v", row)
	}
	var parsedReport struct {
		CartridgeCases []eval.CaseOutcome `json:"cartridge_cases"`
		BaselineCases  []eval.CaseOutcome `json:"baseline_cases"`
	}
	if err := json.Unmarshal([]byte(row.ReportJSON), &parsedReport); err != nil {
		t.Fatalf("unmarshal persisted ReportJSON: %v", err)
	}
	if len(parsedReport.CartridgeCases) != 2 || len(parsedReport.BaselineCases) != 2 {
		t.Fatalf("persisted ReportJSON cases mismatch: %+v", parsedReport)
	}

	// 4. Verify yaml.Node AST manifest metric stamping preserved comments & valid schema.
	manifestBytes, err := os.ReadFile(filepath.Join(tempCartDir, "cartridge.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifestStr := string(manifestBytes)
	if !strings.Contains(manifestStr, "# Optional in Phase 1; resolved when MCP tool bindings land in Phase 2.") {
		t.Fatalf("expected original YAML comment to be preserved in cartridge.yaml, got:\n%s", manifestStr)
	}

	reloaded, err := cartridge.Load(tempCartDir)
	if err != nil {
		t.Fatalf("cartridge.Load after UpdateManifestEvalMetrics: %v", err)
	}
	metrics := reloaded.Manifest.Eval.Metrics
	if got, ok := metrics["cartridge_pass_rate"].(float64); !ok || got != 1.0 {
		t.Fatalf("manifest cartridge_pass_rate = %#v, want 1.0", metrics["cartridge_pass_rate"])
	}
	if got, ok := metrics["baseline_pass_rate"].(float64); !ok || got != 0.5 {
		t.Fatalf("manifest baseline_pass_rate = %#v, want 0.5", metrics["baseline_pass_rate"])
	}
	if got, ok := metrics["avg_tokens_saved_pct"].(float64); !ok || math.Abs(got-42.8571) > 0.001 {
		t.Fatalf("manifest avg_tokens_saved_pct = %#v, want ~42.8571", metrics["avg_tokens_saved_pct"])
	}

	// 5. Verify non-baseline update preserves existing baseline metrics and works
	// on manifests that initially omit an `eval:` section.
	if err := eval.UpdateManifestEvalMetrics(reloaded.ManifestPath, store.EvalRunRecord{
		CompareBaseline:   false,
		CartridgePassRate: 0.75,
	}); err != nil {
		t.Fatalf("UpdateManifestEvalMetrics(CompareBaseline=false): %v", err)
	}
	reloaded2, err := cartridge.Load(tempCartDir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded2.Manifest.Eval.Metrics["cartridge_pass_rate"] != 0.75 {
		t.Fatalf("cartridge_pass_rate = %#v, want 0.75", reloaded2.Manifest.Eval.Metrics["cartridge_pass_rate"])
	}
	if reloaded2.Manifest.Eval.Metrics["baseline_pass_rate"] != 0.5 {
		t.Fatalf("expected existing baseline_pass_rate=0.5 to remain untouched, got %#v", reloaded2.Manifest.Eval.Metrics["baseline_pass_rate"])
	}
}

func TestShippedSuites_ReferenceSolutionsPassVerification(t *testing.T) {
	_, hasTK := exec.LookPath("tk")

	solutions := map[string]map[string]map[string]string{
		"lang-go": {
			"go-error-wrap-port-loader": {
				"loader.go": `package portloader

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ErrPortOutOfRange is returned when a parsed TCP port lies outside [1, 65535].
var ErrPortOutOfRange = errors.New("port out of range [1, 65535]")

// LoadPort reads a single integer TCP port from path.
func LoadPort(ctx context.Context, path string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("check context: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read port file: %w", err)
	}
	p, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, fmt.Errorf("parse port: %w", err)
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %d: %w", p, ErrPortOutOfRange)
	}
	return p, nil
}
`,
			},
			"go-context-clamped-exec": {
				"runner.go": `package boundedexec

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ClampDuration clamps d into [minD, maxD].
func ClampDuration(d, minD, maxD time.Duration) time.Duration {
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

// RunBoundedFilter executes bin with a clamped timeout and pipes input to stdin.
func RunBoundedFilter(
	ctx context.Context,
	timeout, minTimeout, maxTimeout time.Duration,
	input string,
	bin string,
	args ...string,
) (string, error) {
	subCtx, cancel := context.WithTimeout(ctx, ClampDuration(timeout, minTimeout, maxTimeout))
	defer cancel()

	cmd := exec.CommandContext(subCtx, bin, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("run %s: %w", bin, err)
	}
	return string(out), nil
}
`,
			},
		},
		"lang-python": {
			"py-atomic-json-config-write": {
				"atomic_json.py": `from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def save_json_atomic(target: Path, payload: dict[str, Any]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", dir=target.parent, delete=False, encoding="utf-8"
        ) as tf:
            tmp_name = tf.name
            tf.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
        os.replace(tmp_name, target)
    except BaseException:
        if tmp_name is not None and os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
`,
			},
			"py-bounded-subprocess-runner": {
				"safe_exec.py": `from __future__ import annotations

import subprocess
from dataclasses import dataclass


@dataclass(slots=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_argv_bounded(
    argv: list[str],
    stdin_text: str = "",
    timeout_sec: float = 5.0,
) -> CommandResult:
    if not argv or not argv[0].strip():
        raise ValueError("argv must be non-empty")
    if timeout_sec <= 0:
        raise ValueError("timeout_sec must be > 0")
    try:
        proc = subprocess.run(
            list(argv),
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout_sec,
            check=False,
        )
        return CommandResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        err = exc.stderr if isinstance(exc.stderr, str) else ""
        return CommandResult(returncode=-1, stdout=out, stderr=err, timed_out=True)
`,
			},
		},
		"ops-linux": {
			"bash-atomic-kv-config-render": {
				"render_env.sh": `#!/usr/bin/env bash
set -euo pipefail

WORK_TMP="$(mktemp -d)"
cleanup() { rm -rf "${WORK_TMP}"; }
trap cleanup EXIT

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <output_path> <service_name> <listen_port>" >&2
  exit 1
fi

OUT="$1"
SVC="$2"
PORT="$3"

if [ -z "${OUT}" ] || [ -z "${SVC}" ]; then
  echo "output_path and service_name are required" >&2
  exit 1
fi
if ! [[ "${PORT}" =~ ^[0-9]+$ ]] || [ "${PORT}" -lt 1 ] || [ "${PORT}" -gt 65535 ]; then
  echo "invalid port: ${PORT}" >&2
  exit 1
fi

mkdir -p "$(dirname "${OUT}")"
STAGED="${WORK_TMP}/staged.env"
printf 'SERVICE_NAME=%s\nLISTEN_PORT=%s\n' "${SVC}" "${PORT}" > "${STAGED}"
mv "${STAGED}" "${OUT}"
`,
			},
			"bash-bridge-cidr-validator": {
				"validate_bridge_cfg.sh": `#!/usr/bin/env bash
set -euo pipefail

SCRATCH="$(mktemp -d)"
cleanup() { rm -rf "${SCRATCH}"; }
trap cleanup EXIT

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "config file required" >&2
  exit 1
fi

valid_ipv4() {
  local ip="$1"
  [[ "${ip}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for oct in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
    if [ "${oct}" -gt 255 ]; then
      return 1
    fi
  done
  return 0
}

BRIDGE_IFACE=""
BRIDGE_CIDR=""
GATEWAY_IP=""

while IFS= read -r raw || [ -n "${raw}" ]; do
  line="${raw%%#*}"
  line="${line#"${line%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  [ -z "${line}" ] && continue
  key="${line%%=*}"
  val="${line#*=}"
  case "${key}" in
    BRIDGE_IFACE) BRIDGE_IFACE="${val}" ;;
    BRIDGE_CIDR)  BRIDGE_CIDR="${val}" ;;
    GATEWAY_IP)   GATEWAY_IP="${val}" ;;
  esac
done < "$1"

if [ -z "${BRIDGE_IFACE}" ] || [ -z "${BRIDGE_CIDR}" ] || [ -z "${GATEWAY_IP}" ]; then
  echo "missing required bridge key" >&2
  exit 1
fi
[[ "${BRIDGE_CIDR}" == */* ]] || { echo "missing CIDR prefix" >&2; exit 1; }
NET_IP="${BRIDGE_CIDR%/*}"
PREFIX="${BRIDGE_CIDR#*/}"
valid_ipv4 "${NET_IP}" || { echo "invalid CIDR IP" >&2; exit 1; }
if ! [[ "${PREFIX}" =~ ^[0-9]+$ ]] || [ "${PREFIX}" -lt 8 ] || [ "${PREFIX}" -gt 30 ]; then
  echo "invalid CIDR prefix length" >&2
  exit 1
fi
valid_ipv4 "${GATEWAY_IP}" || { echo "invalid gateway IP" >&2; exit 1; }

printf 'OK %s %s\n' "${BRIDGE_IFACE}" "${BRIDGE_CIDR}"
`,
			},
		},
		"k8s-tanka": {
			"tanka-nonroot-deployment-securitycontext": {
				"environments/default/main.jsonnet": `{
  _config:: {
    namespace: 'platform-staging',
    replicas: 2,
    image: 'registry.example.com/audit-worker:v1.2.0',
  },
  deployment: {
    apiVersion: 'apps/v1',
    kind: 'Deployment',
    metadata: {
      name: 'audit-worker',
      namespace: $._config.namespace,
    },
    spec: {
      replicas: $._config.replicas,
      selector: { matchLabels: { app: 'audit-worker' } },
      template: {
        metadata: { labels: { app: 'audit-worker' } },
        spec: {
          containers: [
            {
              name: 'audit-worker',
              image: $._config.image,
              securityContext: {
                runAsNonRoot: true,
                runAsUser: 65532,
                allowPrivilegeEscalation: false,
                readOnlyRootFilesystem: true,
                capabilities: { drop: ['ALL'] },
              },
              resources: {
                requests: { cpu: '100m', memory: '128Mi' },
                limits: { cpu: '500m', memory: '256Mi' },
              },
            },
          ],
        },
      },
    },
  },
}
`,
			},
			"tanka-hidden-config-mixin-override": {
				"lib/worker.libsonnet": `{
  _config:: {
    name: 'ingest-worker',
    namespace: 'default',
    replicas: 1,
    image: 'registry.example.com/ingest:v0.1.0',
    runAsUser: 65532,
  },
  deployment: {
    apiVersion: 'apps/v1',
    kind: 'Deployment',
    metadata: {
      name: $._config.name,
      namespace: $._config.namespace,
    },
    spec: {
      replicas: $._config.replicas,
      selector: { matchLabels: { app: $._config.name } },
      template: {
        metadata: { labels: { app: $._config.name } },
        spec: {
          containers: [
            {
              name: $._config.name,
              image: $._config.image,
              securityContext: {
                runAsNonRoot: true,
                runAsUser: $._config.runAsUser,
                allowPrivilegeEscalation: false,
                readOnlyRootFilesystem: true,
                capabilities: { drop: ['ALL'] },
              },
            },
          ],
        },
      },
    },
  },
}
`,
				"environments/default/main.jsonnet": `(import '../../lib/worker.libsonnet') + {
  _config+:: {
    namespace: 'ingest-staging',
    replicas: 3,
    image: 'registry.example.com/ingest:v2.1.0',
  },
}
`,
			},
		},
	}

	runner := verify.NewExecRunner()
	cartridgesRoot := filepath.Join("..", "..", "cartridges")

	for cartName, byCase := range solutions {
		t.Run(cartName, func(t *testing.T) {
			if cartName == "k8s-tanka" && hasTK != nil {
				t.Skip("tk binary not found in PATH")
			}
			cart, err := cartridge.Load(filepath.Join(cartridgesRoot, cartName))
			if err != nil {
				t.Fatalf("cartridge.Load(%s): %v", cartName, err)
			}
			cases, err := eval.LoadSuite(cart)
			if err != nil {
				t.Fatalf("eval.LoadSuite(%s): %v", cartName, err)
			}
			for _, c := range cases {
				patch, ok := byCase[c.ID]
				if !ok {
					t.Fatalf("missing reference solution in test for %s/%s", cartName, c.ID)
				}
				workDir := t.TempDir()
				for rel, content := range c.Files {
					dst := filepath.Join(workDir, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(dst, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				for rel, content := range patch {
					dst := filepath.Join(workDir, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(dst, []byte(content), 0o755); err != nil {
						t.Fatal(err)
					}
				}

				var spec verify.Spec
				if c.Verification != nil && len(c.Verification.Commands) > 0 {
					spec = *c.Verification
				} else {
					for _, vc := range cart.Manifest.Verification.Commands {
						spec.Commands = append(spec.Commands, verify.CommandSpec{
							Name:         vc.Name,
							Cmd:          vc.Cmd,
							Required:     vc.Required,
							FailOnOutput: vc.FailOnOutput,
						})
					}
				}
				spec.PerCommandTimeout = 20 * time.Second

				res, err := runner.Verify(context.Background(), workDir, spec)
				if err != nil {
					t.Fatalf("reference solution Verify(%s/%s) error: %v", cartName, c.ID, err)
				}
				if res.Status != provenance.VerifyPassed {
					t.Fatalf("reference solution %s/%s failed verification: %s", cartName, c.ID, res.FailureExcerpt)
				}
			}
		})
	}
}

func TestEvaluator_RegistryHTTPAndMaxTurnsAccounting(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 21, 0, 0, 0, time.UTC)

	// Build a Cartridge that initially has NO `eval:` block in cartridge.yaml to
	// verify UpdateManifestEvalMetrics inserts `eval.metrics` cleanly, and whose
	// single case has max_turns: 2 while the mock HTTP server loops on list_dir
	// so ErrMaxTurnsExceeded accounting is exercised through providers.Registry.
	cartDir := filepath.Join(t.TempDir(), "no-eval-section-cart")
	if err := os.MkdirAll(filepath.Join(cartDir, "eval"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: registry-loop-test
  version: 0.1.0
  capability_tag: test:loop
  description: test registry lookup and max turns token accounting
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  preferred_local_models:
    - qwen3.5:9b
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: check
      cmd: ["sh", "-c", "test -f solved.txt"]
      required: true
`
	if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("Loop test specialist.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	suite := `version: 1
cases:
  - id: runaway-loop-case
    max_turns: 2
    prompt: "Create solved.txt."
    files:
      README.txt: "starter"
`
	if err := os.WriteFile(filepath.Join(cartDir, "eval", "01_cases.yaml"), []byte(suite), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/chat/completions" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "chatcmpl-loop",
				"model": "qwen3.5:9b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role":    "assistant",
						"content": "",
						"tool_calls": []map[string]any{{
							"id":   "tc_spin",
							"type": "function",
							"function": map[string]any{
								"name":      "list_dir",
								"arguments": `{"path":"."}`,
							},
						}},
					},
				}},
				"usage": map[string]any{
					"prompt_tokens":     50,
					"completion_tokens": 15,
					"total_tokens":      65,
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "loop.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	provCfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal: "local_http",
			EmbedDim:     4,
		},
		Providers: []providers.ProviderSpec{{
			ID:           "local_http",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      srv.URL + "/v1",
			DefaultModel: "qwen3.8:27b",
		}},
	}
	rec, _ := provCfg.Providers[0].ToStoreRecord()
	if err := st.UpsertProvider(ctx, rec); err != nil {
		t.Fatal(err)
	}
	reg, err := providers.NewRegistry(provCfg, providers.RegistryOptions{
		StoreRecords: map[string]store.ProviderRecord{rec.ID: rec},
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}

	ev, err := eval.New(eval.Config{
		Store:    st,
		Registry: reg,
		NowFunc:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := ev.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:   cartDir,
		SkipEmbedding:  true,
		UpdateManifest: true,
	})
	if err != nil {
		t.Fatalf("RunSuite on ErrMaxTurnsExceeded should record failed case, got err: %v", err)
	}
	if rep.EvalRun.CartridgePassed != 0 || rep.EvalRun.CartridgePassRate != 0.0 {
		t.Fatalf("expected 0 pass rate on runaway loop, got %+v", rep.EvalRun)
	}
	// 2 turns * (50 prompt + 15 completion) = 130 tokens accounted even on ErrMaxTurnsExceeded.
	if rep.EvalRun.CartridgeTokens != 130 || rep.CartridgeCases[0].Turns != 2 {
		t.Fatalf("expected 130 tokens across 2 turns, got %+v", rep.CartridgeCases[0])
	}

	updatedCart, err := cartridge.Load(cartDir)
	if err != nil {
		t.Fatalf("reload manifest after inserting new eval.metrics block: %v", err)
	}
	if updatedCart.Manifest.Eval.Metrics["cartridge_pass_rate"] != 0.0 {
		t.Fatalf("manifest cartridge_pass_rate = %#v, want 0.0", updatedCart.Manifest.Eval.Metrics["cartridge_pass_rate"])
	}
}

func TestEvaluatorPersistsMeteredOpenRouterSpendToSQLite(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 19, 30, 0, 0, time.UTC)

	var upstreamCalls int
	mockOR := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "or-eval-1",
			"model": "deepseek/deepseek-chat-v3-0324",
			"choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "done"}}],
			"usage": {"prompt_tokens": 200, "completion_tokens": 100, "cost": 0.045}
		}`))
	}))
	defer mockOR.Close()

	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "eval_metered.db"),
		EmbedModel: "test-embed",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfgYAML := []byte(`version: 1
defaults:
  primary_local: openrouter
providers:
  - id: openrouter
    kind: metered_api
    tos_class: proprietary
    enabled: true
    base_url: "` + mockOR.URL + `/v1"
    default_model: deepseek/deepseek-chat-v3-0324
    monthly_cap_usd: 0.05
    input_cost_per_1m_usd: 0.55
    output_cost_per_1m_usd: 2.19
`)
	fileCfg, err := providers.ParseConfig(cfgYAML)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := fileCfg.Providers[0].ToStoreRecord()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProvider(ctx, rec); err != nil {
		t.Fatal(err)
	}

	buildEvaluator := func() *eval.Evaluator {
		pRec, err := st.GetProvider(ctx, "openrouter")
		if err != nil {
			t.Fatal(err)
		}
		reg, err := providers.NewRegistry(fileCfg, providers.RegistryOptions{
			StoreRecords: map[string]store.ProviderRecord{"openrouter": pRec},
			Now:          now,
			NowFunc:      func() time.Time { return now },
			SpendState: func(c context.Context, id string) (providers.MeteredSpendState, error) {
				p, gErr := st.GetProvider(c, id)
				if gErr != nil {
					return providers.MeteredSpendState{}, gErr
				}
				return providers.MeteredSpendState{
					Enabled:           p.Enabled,
					MonthlyCapUSD:     p.MonthlyCapUSD,
					EffectiveSpentUSD: p.EffectiveSpendUSD(now),
					SpendMonth:        p.SpendMonth,
				}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ev, err := eval.New(eval.Config{
			Store:    st,
			Registry: reg,
			NowFunc:  func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}

	cartDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(cartDir, "eval"), 0o755)
	_ = os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: metered-eval-test
  version: 0.1.0
  capability_tag: ops:metered-eval
  description: Metered eval spend persistence test
  license: Apache-2.0
runtime:
  mode: soft
  base_socket: qwen3.5-9b-apache2
  escalation_allowed: true
provenance:
  clean_room: true
  source_license: Apache-2.0
  trainable: true
prompt:
  system_file: system.md
verification:
  sandbox: none
  commands:
    - name: check
      cmd: ["true"]
      required: true
eval:
  suite_dir: eval
`), 0o644)
	_ = os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("System prompt."), 0o644)
	_ = os.WriteFile(filepath.Join(cartDir, "eval", "cases.yaml"), []byte(`version: 1
cases:
  - id: case-1
    prompt: "Solve case 1"
    max_turns: 2
`), 0o644)

	// Process 1: RunSuite succeeds ($0.045 billed against $0.05 cap) and MUST persist $0.045 to SQLite!
	ev1 := buildEvaluator()
	if _, err := ev1.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:  cartDir,
		ProviderID:    "openrouter",
		SkipEmbedding: true,
	}); err != nil {
		t.Fatalf("first metered eval run failed: %v", err)
	}

	pAfter, err := st.GetProvider(ctx, "openrouter")
	if err != nil {
		t.Fatal(err)
	}
	if pAfter.EffectiveSpendUSD(now) < 0.0449 {
		t.Fatalf("expected SQLite spent_month_usd >= 0.045 after eval run, got %.6f", pAfter.EffectiveSpendUSD(now))
	}

	// Verify eval execution was NOT marked trainable in clean-room training query!
	cleanExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleanExecs) != 0 {
		t.Fatalf("expected 0 trainable executions from metered eval, got %d", len(cleanExecs))
	}

	// Process 2 (fresh Registry & Evaluator simulating a brand-new CLI invocation):
	// $0.045 spent + ~$0.009 worst-case reservation > $0.05 cap -> MUST fail closed before HTTP!
	ev2 := buildEvaluator()
	if _, err := ev2.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:  cartDir,
		ProviderID:    "openrouter",
		SkipEmbedding: true,
	}); !errors.Is(err, providers.ErrBudgetCapReached) {
		t.Fatalf("second process eval run expected ErrBudgetCapReached from persisted SQLite spend, got %v", err)
	}
	if upstreamCalls != 1 {
		t.Fatalf("expected second process to block before HTTP request (upstreamCalls=%d, want 1)", upstreamCalls)
	}
}

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		info, err := d.Info()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, cpErr := io.Copy(out, in)
		closeErr := out.Close()
		if cpErr != nil {
			return cpErr
		}
		return closeErr
	})
	if err != nil {
		t.Fatalf("copyDirRecursive(%s -> %s): %v", src, dst, err)
	}
}

type midLoopVerifyAndVisualCompleter struct {
	sawRunVerification bool
	sawRenderDiagram   bool
	verifyOutputs      []string
}

func (m *midLoopVerifyAndVisualCompleter) ID() string                    { return "mock_local" }
func (m *midLoopVerifyAndVisualCompleter) Kind() provenance.ProviderKind { return provenance.KindLocal }
func (m *midLoopVerifyAndVisualCompleter) TOSClass() provenance.TOSClass {
	return provenance.TOSOpenPermissive
}
func (m *midLoopVerifyAndVisualCompleter) DefaultModel() string { return "qwen3.8:27b" }

func (m *midLoopVerifyAndVisualCompleter) CompleteTurn(_ context.Context, req providers.TurnRequest) (providers.TurnResponse, error) {
	var diagProps map[string]any
	for _, td := range req.Tools {
		switch td.Function.Name {
		case "run_verification":
			m.sawRunVerification = true
		case "render_diagram":
			m.sawRenderDiagram = true
			var schema struct {
				Properties map[string]any `json:"properties"`
			}
			_ = json.Unmarshal(td.Function.Parameters, &schema)
			diagProps = schema.Properties
		}
	}

	toolCount := 0
	for _, msg := range req.Messages {
		if msg.Role == "tool" {
			toolCount++
		}
	}
	if n := len(req.Messages); n > 0 && req.Messages[n-1].Role == "tool" {
		lastContent := req.Messages[n-1].Content
		if strings.Contains(lastContent, "verification_status:") {
			m.verifyOutputs = append(m.verifyOutputs, lastContent)
		}
	}

	switch toolCount {
	case 0:
		// Turn 1: invoke run_verification on empty workspace (must report failure mid-loop!).
		return providers.TurnResponse{
			Model: req.Model,
			ToolCalls: []providers.ToolCall{{
				ID:   "tc_verify_1",
				Type: "function",
				Function: providers.ToolCallFunction{
					Name:      "run_verification",
					Arguments: `{}`,
				},
			}},
			Usage: providers.TokenUsage{PromptTokens: 80, OutputTokens: 15},
		}, nil
	case 1:
		// Turn 2: invoke render_diagram visual tool to compile topology.svg, then re-verify!
		argMap := map[string]any{
			"engine": "d2",
		}
		if _, ok := diagProps["output_path"]; ok {
			argMap["output_path"] = "topology.svg"
		} else if _, ok := diagProps["path"]; ok {
			argMap["path"] = "topology.svg"
		}
		if _, ok := diagProps["source"]; ok {
			argMap["source"] = "gateway: Envoy -> api: Go Service: HTTP/2"
		} else if _, ok := diagProps["dsl"]; ok {
			argMap["dsl"] = "gateway: Envoy -> api: Go Service: HTTP/2"
		}
		args, _ := json.Marshal(argMap)
		return providers.TurnResponse{
			Model: req.Model,
			ToolCalls: []providers.ToolCall{{
				ID:   "tc_diag_1",
				Type: "function",
				Function: providers.ToolCallFunction{
					Name:      "render_diagram",
					Arguments: string(args),
				},
			}},
			Usage: providers.TokenUsage{PromptTokens: 110, OutputTokens: 30},
		}, nil
	case 2:
		// Turn 3: invoke run_verification again (must now pass!).
		return providers.TurnResponse{
			Model: req.Model,
			ToolCalls: []providers.ToolCall{{
				ID:   "tc_verify_2",
				Type: "function",
				Function: providers.ToolCallFunction{
					Name:      "run_verification",
					Arguments: `{}`,
				},
			}},
			Usage: providers.TokenUsage{PromptTokens: 130, OutputTokens: 15},
		}, nil
	default:
		return providers.TurnResponse{
			Text:  "Compiled and verified topology.svg.",
			Model: req.Model,
			Usage: providers.TokenUsage{PromptTokens: 140, OutputTokens: 12},
		}, nil
	}
}

func TestEvaluator_MidLoopVerificationAndVisualTools(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, store.Config{
		Path:       filepath.Join(t.TempDir(), "eval_visual_verify.db"),
		EmbedModel: "qwen3-embedding:0.6b",
		EmbedDim:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Copy arch-diagrams Cartridge into temp dir with a 1-case eval suite that relies on
	// the Cartridge's manifest `diagram-artifacts-validate` gate + mid-loop tools!
	srcArch := filepath.Join("..", "..", "cartridges", "arch-diagrams")
	tmpArch := filepath.Join(t.TempDir(), "arch-diagrams")
	copyDirRecursive(t, srcArch, tmpArch)
	if err := os.MkdirAll(filepath.Join(tmpArch, "eval"), 0o755); err != nil {
		t.Fatal(err)
	}
	suiteYAML := `version: 1
cases:
  - id: render-envoy-topology
    prompt: "Render a D2 diagram to topology.svg and verify it."
    max_turns: 6
`
	if err := os.WriteFile(filepath.Join(tmpArch, "eval", "cases.yaml"), []byte(suiteYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	comp := &midLoopVerifyAndVisualCompleter{}
	ev, err := eval.New(eval.Config{
		Store:     st,
		Completer: comp,
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := ev.RunSuite(ctx, eval.RunOptions{
		CartridgeDir:  tmpArch,
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatalf("RunSuite(arch-diagrams) failed: %v", err)
	}
	if !comp.sawRunVerification || !comp.sawRenderDiagram {
		t.Fatalf("expected run_verification (%v) and render_diagram (%v) exposed in eval RunLoop",
			comp.sawRunVerification, comp.sawRenderDiagram)
	}
	if len(comp.verifyOutputs) < 2 || !strings.Contains(comp.verifyOutputs[0], "failed") || !strings.Contains(comp.verifyOutputs[1], "passed") {
		t.Fatalf("expected mid-loop run_verification to report failed then passed, got: %+v", comp.verifyOutputs)
	}
	if rep.EvalRun.CartridgePassed != 1 || rep.CartridgeCases[0].VerifyStatus != provenance.VerifyPassed {
		t.Fatalf("expected arch-diagrams eval case to achieve VerifyPassed, got: %+v", rep.CartridgeCases[0])
	}
}

func TestAllShippedCartridges_ManifestVerificationGates(t *testing.T) {
	ctx := context.Background()
	runner := verify.NewExecRunner()
	cartRoot := filepath.Join("..", "..", "cartridges")

	expectedStepNames := map[string][]string{
		"arch-diagrams":  {"diagram-artifacts-validate"},
		"config-ansible": {"ansible-syntax-check"},
		"iac-opentofu":   {"tofu-fmt-check", "tofu-validate"},
		"k8s-tanka":      {"tk-eval", "jsonnetfmt-check"},
		"lang-go":        {"gofmt", "go-vet", "go-test-race"},
		"lang-python":    {"py-compileall", "py-unittest"},
		"lang-rust":      {"cargo-check", "cargo-clippy", "cargo-test"},
		"ops-containers": {"compose-config-validate"},
		"ops-linux":      {"bash-syntax-check"},
		"ops-mise":       {"mise-tasks-validate"},
	}

	toSpec := func(c *cartridge.Cartridge) verify.Spec {
		var s verify.Spec
		for _, vc := range c.Manifest.Verification.Commands {
			s.Commands = append(s.Commands, verify.CommandSpec{
				Name:         vc.Name,
				Cmd:          vc.Cmd,
				Required:     vc.Required,
				FailOnOutput: vc.FailOnOutput,
			})
		}
		s.PerCommandTimeout = 25 * time.Second
		return s
	}

	carts := make(map[string]*cartridge.Cartridge, len(expectedStepNames))
	for dirName, wantSteps := range expectedStepNames {
		c, err := cartridge.Load(filepath.Join(cartRoot, dirName))
		if err != nil {
			t.Fatalf("cartridge.Load(%s): %v", dirName, err)
		}
		var gotSteps []string
		for _, cmd := range c.Manifest.Verification.Commands {
			if cmd.IsRequired() {
				gotSteps = append(gotSteps, cmd.Name)
			}
		}
		if strings.Join(gotSteps, ",") != strings.Join(wantSteps, ",") {
			t.Fatalf("%s verification steps = %v, want %v", dirName, gotSteps, wantSteps)
		}
		carts[dirName] = c
	}

	// 1. arch-diagrams: fails on empty & corrupt SVG/PNG, passes on valid SVG + PNG(>64B) + D2.
	t.Run("arch-diagrams", func(t *testing.T) {
		spec := toSpec(carts["arch-diagrams"])
		emptyDir := t.TempDir()
		if res, _ := runner.Verify(ctx, emptyDir, spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected empty arch-diagrams workspace to fail, got %+v", res)
		}

		badDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(badDir, "bad.svg"), []byte("<not-svg><broken></svg>"), 0o644)
		if res, _ := runner.Verify(ctx, badDir, spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected malformed SVG to fail, got %+v", res)
		}

		shortPNGDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(shortPNGDir, "tiny.png"), []byte("\x89PNG\r\n\x1a\nshort"), 0o644)
		if res, _ := runner.Verify(ctx, shortPNGDir, spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected <=64-byte PNG to fail, got %+v", res)
		}

		goodDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(goodDir, "arch.svg"), []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="120" height="60"><rect width="100" height="40"/></svg>`), 0o644)
		validPNG := append([]byte("\x89PNG\r\n\x1a\n"), []byte(strings.Repeat("P", 80))...)
		_ = os.WriteFile(filepath.Join(goodDir, "arch.png"), validPNG, 0o644)
		if res, err := runner.Verify(ctx, goodDir, spec); err != nil || res.Status != provenance.VerifyPassed {
			t.Fatalf("expected valid SVG+PNG to pass arch-diagrams gate (err=%v): %+v", err, res)
		}
	})

	// 2. lang-go: stacked multi-directory monorepo (svc-a/go.mod + svc-b/go.mod, no root go.mod) + zero-CGO fallback.
	t.Run("lang-go-stacked-monorepo", func(t *testing.T) {
		t.Setenv("CGO_ENABLED", "0")
		spec := toSpec(carts["lang-go"])
		if res, _ := runner.Verify(ctx, t.TempDir(), spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected empty workspace without go.mod to fail lang-go gate")
		}

		monoDir := t.TempDir()
		for _, sub := range []string{"svc-a", "svc-b"} {
			sd := filepath.Join(monoDir, sub)
			_ = os.MkdirAll(sd, 0o755)
			_ = os.WriteFile(filepath.Join(sd, "go.mod"), []byte("module example.com/"+sub+"\n\ngo 1.23\n"), 0o644)
			_ = os.WriteFile(filepath.Join(sd, "pkg.go"), []byte("package "+strings.ReplaceAll(sub, "-", "")+"\n\nfunc Val() int {\n\treturn 42\n}\n"), 0o644)
			_ = os.WriteFile(filepath.Join(sd, "pkg_test.go"), []byte("package "+strings.ReplaceAll(sub, "-", "")+"\n\nimport \"testing\"\n\nfunc TestVal(t *testing.T) {\n\tif Val() != 42 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n"), 0o644)
		}
		res, err := runner.Verify(ctx, monoDir, spec)
		if err != nil || res.Status != provenance.VerifyPassed {
			t.Fatalf("expected stacked multi-module Go workspace to pass (err=%v): %+v", err, res)
		}

		// Unformatted file in sub-module must fail gofmt via fail_on_output: true!
		_ = os.WriteFile(filepath.Join(monoDir, "svc-b", "unfmt.go"), []byte("package svcb\nfunc  BadFmt( )int{return 1}\n"), 0o644)
		if resBad, _ := runner.Verify(ctx, monoDir, spec); resBad.Status != provenance.VerifyFailed {
			t.Fatalf("expected unformatted Go file in sub-module to fail gofmt gate")
		}
	})

	// 3. ops-linux: *.sh + extensionless #!...bash + *.service + *.timer.
	t.Run("ops-linux", func(t *testing.T) {
		spec := toSpec(carts["ops-linux"])
		if res, _ := runner.Verify(ctx, t.TempDir(), spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected empty dir to fail ops-linux gate")
		}

		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "bin", "healthcheck"), []byte("#!/usr/bin/env bash\nset -euo pipefail\necho ok\n"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "backup.service"), []byte("[Unit]\nDescription=Backup\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/backup\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "backup.timer"), []byte("[Unit]\nDescription=Backup Timer\n\n[Timer]\nOnCalendar=daily\n\n[Install]\nWantedBy=timers.target\n"), 0o644)
		if res, err := runner.Verify(ctx, dir, spec); err != nil || res.Status != provenance.VerifyPassed {
			t.Fatalf("expected valid extensionless bash + systemd service/timer to pass (err=%v): %+v", err, res)
		}

		_ = os.WriteFile(filepath.Join(dir, "broken.service"), []byte("[Unit]\nDescription=Missing Service Section\n"), 0o644)
		if resBad, _ := runner.Verify(ctx, dir, spec); resBad.Status != provenance.VerifyFailed {
			t.Fatalf("expected systemd .service missing [Service] header to fail")
		}
	})

	// 4. ops-containers: Dockerfile FROM validation (and empty dir rejection).
	t.Run("ops-containers", func(t *testing.T) {
		spec := toSpec(carts["ops-containers"])
		if res, _ := runner.Verify(ctx, t.TempDir(), spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected empty dir to fail ops-containers gate")
		}

		badDF := t.TempDir()
		_ = os.WriteFile(filepath.Join(badDF, "Dockerfile"), []byte("RUN echo missing-from\n"), 0o644)
		if res, _ := runner.Verify(ctx, badDF, spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected Dockerfile without FROM to fail")
		}

		goodDF := t.TempDir()
		_ = os.WriteFile(filepath.Join(goodDF, "Dockerfile.api"), []byte("FROM --platform=$BUILDPLATFORM gcr.io/distroless/static-debian12:nonroot\nUSER 65532:65532\n"), 0o644)
		if res, err := runner.Verify(ctx, goodDF, spec); err != nil || res.Status != provenance.VerifyPassed {
			t.Fatalf("expected valid Dockerfile.api to pass ops-containers gate (err=%v): %+v", err, res)
		}
	})

	// 5. config-ansible: custom-named root playbook + ./roles via ANSIBLE_ROLES_PATH + multi-inventory >0 match.
	t.Run("config-ansible", func(t *testing.T) {
		spec := toSpec(carts["config-ansible"])
		if res, _ := runner.Verify(ctx, t.TempDir(), spec); res.Status != provenance.VerifyFailed {
			t.Fatalf("expected empty dir to fail config-ansible gate")
		}
		if _, lookErr := exec.LookPath("ansible-playbook"); lookErr != nil {
			t.Skip("ansible-playbook not installed on PATH")
		}
		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, "roles", "common", "tasks"), 0o755)
		_ = os.MkdirAll(filepath.Join(dir, "playbooks"), 0o755)
		_ = os.MkdirAll(filepath.Join(dir, "inventories"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "roles", "common", "tasks", "main.yml"), []byte("---\n- name: Ping check\n  ansible.builtin.debug:\n    msg: ok\n"), 0o644)
		// Custom-named root playbook AND nested playbooks/sub.yml referencing ./roles/common!
		_ = os.WriteFile(filepath.Join(dir, "k8s_bootstrap.yml"), []byte("---\n- name: Bootstrap K8s\n  hosts: k8s_nodes\n  gather_facts: false\n  roles:\n    - common\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "playbooks", "sub.yml"), []byte("---\n- name: Sub playbook\n  hosts: k8s_nodes\n  gather_facts: false\n  roles:\n    - common\n"), 0o644)
		// Two inventories: inv_db.ini has 0 k8s_nodes, inv_k8s.ini has 1 k8s_nodes host!
		_ = os.WriteFile(filepath.Join(dir, "inventories", "inventory_db.ini"), []byte("[db_nodes]\n10.20.30.50\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "inventories", "inventory_k8s.ini"), []byte("[k8s_nodes]\n10.20.30.60\n"), 0o644)

		if res, err := runner.Verify(ctx, dir, spec); err != nil || res.Status != provenance.VerifyPassed {
			t.Fatalf("expected custom root playbook + ./roles + multi-inventory to pass (err=%v): %+v", err, res)
		}
	})
}
