package cli_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/providers"
)

func TestShadowModeSecretRedactionApprovalLoopAndVisualCLI(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INSIGHTFORGE_API_KEY", "")
	t.Setenv("INSIGHTFORGE_BASE_URL", "")
	t.Setenv("OPENAI_API_KEY", "sk-proj-UnitTestBYOKKeyForFrontierArchitect99")

	var reqMu sync.Mutex
	var seenLocalPrompts []string
	var seenFrontierPrompts []string

	// Tiny valid PNG for `galt image generate` test.
	img := image.NewRGBA(image.Rect(0, 0, 12, 12))
	for y := 0; y < 12; y++ {
		for x := 0; x < 12; x++ {
			img.Set(x, y, color.RGBA{R: 16, G: 185, B: 129, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	_ = png.Encode(&pngBuf, img)
	samplePNG := pngBuf.Bytes()

	// Mock Local InsightForge server ($0 local specialist + embeddings + image gen;
	// /v1/diagrams/render intentionally returns 404 to prove CLI diagram fallback!).
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/embeddings":
			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			data := make([]map[string]any, max(1, len(req.Input)))
			for i := range data {
				data[i] = map[string]any{"index": i, "embedding": []float32{0.25, 0.5, 0.75, float32(i+1) * 0.1}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "qwen3-embedding:0.6b",
				"data":  data,
			})
		case "/v1/images/generations":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "flux1-schnell",
				"data":  []map[string]any{{"b64_json": base64.StdEncoding.EncodeToString(samplePNG)}},
			})
		case "/v1/chat/completions":
			var body struct {
				Model    string              `json:"model"`
				Messages []providers.Message `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			reqMu.Lock()
			for _, m := range body.Messages {
				seenLocalPrompts = append(seenLocalPrompts, m.Content)
			}
			reqMu.Unlock()

			last := body.Messages[len(body.Messages)-1]
			if last.Role == "tool" && strings.Contains(last.Content, "REDACTED_CREDENTIAL_FILE") {
				editArgs, _ := json.Marshal(map[string]string{
					"path":     "retry.go",
					"old_text": "return attempt * 0",
					"new_text": "return (attempt + 1) * 100",
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-local-tool-2",
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{{
								"id":   "call_fix_retry",
								"type": "function",
								"function": map[string]any{
									"name":      "edit_file",
									"arguments": string(editArgs),
								},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 270, "completion_tokens": 45},
				})
				return
			}
			if last.Role == "tool" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-local-final",
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "Diagnosed off-by-one retry limit in BackoffDelay and staged fix."},
					}},
					"usage": map[string]any{"prompt_tokens": 310, "completion_tokens": 38},
				})
				return
			}

			// Turn 1: model attempts to read `.env` (must be blocked & counted in
			// `Sensitive reads blocked: 1`), then edits `retry.go` on Turn 2.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-local-read-env",
				"model": "qwen3.8:27b",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "call_read_dotenv",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":".env"}`,
							},
						}},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 240, "completion_tokens": 25},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer localSrv.Close()

	// Mock Commercial BYOK Frontier Architect API (OpenAI-compatible `role: architect`).
	frontierSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var body struct {
			Model    string              `json:"model"`
			Messages []providers.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Messages) == 0 {
			http.Error(w, "empty messages", http.StatusBadRequest)
			return
		}
		reqMu.Lock()
		for _, m := range body.Messages {
			seenFrontierPrompts = append(seenFrontierPrompts, m.Content)
		}
		reqMu.Unlock()

		last := body.Messages[len(body.Messages)-1]
		if last.Role == "tool" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-frontier-final",
				"model": "gpt-5",
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "Applied bounded exponential backoff per operator escalation."},
				}},
				"usage": map[string]any{"prompt_tokens": 420, "completion_tokens": 50},
			})
			return
		}
		editArgs, _ := json.Marshal(map[string]string{
			"path":     "retry.go",
			"old_text": "return attempt * 0",
			"new_text": "return (1 << attempt) * 100",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-frontier-tool",
			"model": "gpt-5",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id":   "call_frontier_fix",
						"type": "function",
						"function": map[string]any{
							"name":      "edit_file",
							"arguments": string(editArgs),
						},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 360, "completion_tokens": 52},
		})
	}))
	defer frontierSrv.Close()

	cfgDir := filepath.Join(t.TempDir(), "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	providersYAML := `version: 1
defaults:
  primary_local: insightforge_local
  embed_provider: insightforge_local
  embed_model: qwen3-embedding:0.6b
  embed_dim: 4
providers:
  - id: insightforge_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: "` + localSrv.URL + `/v1"
    api_key_env: INSIGHTFORGE_TEST_KEY
    default_model: qwen3.8:27b
    embed_model: qwen3-embedding:0.6b
    headers:
      X-InsightForge-Raw: "true"
  - id: openai_byok
    kind: metered_api
    api_format: openai_compat
    role: architect
    byok: true
    tos_class: proprietary
    enabled: true
    base_url: "` + frontierSrv.URL + `/v1"
    api_key_env: OPENAI_API_KEY
    default_model: gpt-5
    monthly_cap_usd: 0.0
  - id: claude_cli
    kind: subscription_cli
    tos_class: proprietary
    enabled: true
    cold_start_toks: 1800
    command: ["claude", "-p"]
    output_format: claude_json
`
	provSrc := filepath.Join(t.TempDir(), "providers.yaml")
	_ = os.WriteFile(provSrc, []byte(providersYAML), 0o600)
	envFile := filepath.Join(t.TempDir(), ".env")
	_ = os.WriteFile(envFile, []byte("INSIGHTFORGE_TEST_KEY=fb_mock_123456\n"), 0o600)

	runWithStdin := func(stdinText string, args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:   strings.NewReader(stdinText),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			NowFunc: func() time.Time { return time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC) },
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	repoCarts := filepath.Join("..", "..", "cartridges")
	outInit, _, err := runWithStdin("", "init", "--config-dir", cfgDir, "--providers", provSrc, "--env-file", envFile, "--force-providers", "--commercial", "--cartridges-dir", repoCarts)
	if err != nil {
		t.Fatalf("galt init --commercial: %v", err)
	}
	if !strings.Contains(outInit, "Starter Cache: 24 Cartridge(s) pre-seeded") {
		t.Fatalf("expected galt init to pre-seed all 24 base Cartridges out of the box, got:\n%s", outInit)
	}

	// Verify Run #1 cold-start UX across all core & Wave-C Ops/Cloud/DB/Obs/Triage Cartridges
	// immediately returns pre-seeded clean-room cache hits!
	for _, opsQuery := range []struct {
		tag   string
		query string
		want  string
	}{
		{tag: "ops:containers", query: "OOMKilled memory limit", want: "CrashLoop and OOMKilled"},
		{tag: "ops:linux", query: "flock cron lock", want: "Non-overlapping flock job lock"},
		{tag: "iac:opentofu", query: "moved refactor state", want: "Zero-downtime module refactor"},
		{tag: "config:ansible", query: "haproxy backup rescue rollback", want: "Block-rescue config deployment"},
		{tag: "sec:vault", query: "openbao kv-v2 health", want: "OpenBao"},
		{tag: "k8s:helm-kustomize", query: "262KiB last-applied-configuration server-side", want: "262KiB"},
		{tag: "discover:infra", query: "cgroups systemd InfraFacts", want: "Cross-distro Linux host"},
		{tag: "discover:network", query: "DOCKER-USER nftables bridge", want: "DOCKER-USER"},
		{tag: "finops:budget", query: "NAT Gateway egress BudgetConstraints", want: "NAT Gateway"},
		{tag: "cloud:aws", query: "PublicAccessBlock SSE-KMS S3", want: "Hardened private S3 bucket"},
		{tag: "cloud:cloudflare", query: "R2 lifecycle zero-egress", want: "Cloudflare R2"},
		{tag: "cloud:digitalocean", query: "Droplet Cloud Firewall VPC", want: "DigitalOcean VPC"},
		{tag: "obs:stack", query: "OpenTelemetry memory_limiter", want: "memory_limiter"},
		{tag: "triage:alerts", query: "exitCode 137 OOMKilled", want: "OOMKilled"},
		{tag: "db:postgres", query: "lock_timeout CONCURRENTLY", want: "CONCURRENTLY"},
		{tag: "cicd:pipelines", query: "SARIF pull_request_target", want: "GitHub Actions"},
	} {
		searchOut, _, sErr := runWithStdin("", "cache", "search", opsQuery.query, "--tag", opsQuery.tag, "--config-dir", cfgDir, "--env-file", envFile, "--no-embed")
		if sErr != nil {
			t.Fatalf("cold-start ops cache search (%s): %v", opsQuery.tag, sErr)
		}
		if !strings.Contains(searchOut, opsQuery.want) {
			t.Fatalf("expected immediate cold-start hit %q for %s, got:\n%s", opsQuery.want, opsQuery.tag, searchOut)
		}
	}

	// Create a zero-CGO Go Cartridge + Load the new 10th `arch:diagrams` Cartridge!
	goCartDir := filepath.Join(t.TempDir(), "lang-go-demo")
	_ = os.MkdirAll(goCartDir, 0o755)
	_ = os.WriteFile(filepath.Join(goCartDir, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  capability_tag: lang:go-demo
  description: Go ops specialist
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
    - name: go-test
      cmd: ["go", "test", "./..."]
      required: true
`), 0o644)
	_ = os.WriteFile(filepath.Join(goCartDir, "system.md"), []byte("You are a Go SRE specialist.\n"), 0o644)

	if _, _, err := runWithStdin("", "cartridge", "load", goCartDir, "--config-dir", cfgDir, "--env-file", envFile, "--no-embed"); err != nil {
		t.Fatalf("load goCartDir: %v", err)
	}
	archDiagPath := filepath.Join("..", "..", "cartridges", "arch-diagrams")
	outLoad, _, err := runWithStdin("", "cartridge", "load", archDiagPath, "--config-dir", cfgDir, "--env-file", envFile)
	if err != nil {
		t.Fatalf("load arch-diagrams cartridge: %v", err)
	}
	if !strings.Contains(outLoad, `Loaded Cartridge "arch-diagrams"`) {
		t.Fatalf("unexpected arch-diagrams load output:\n%s", outLoad)
	}

	// Prepare realistic incident workspace containing planted raw secrets & home paths!
	workDir := t.TempDir()
	origRetryGo := "package retry\n\nfunc BackoffDelay(attempt int) int {\n\treturn attempt * 0\n}\n"
	retryTestGo := "package retry\n\nimport \"testing\"\n\nfunc TestBackoffDelay(t *testing.T) {\n\tif got := BackoffDelay(1); got <= 0 {\n\t\tt.Fatalf(\"BackoffDelay(1) = %d, want > 0\", got)\n\t}\n}\n"
	rawSecretsLog := strings.Join([]string{
		"2026-12-26T14:58:01Z ERROR BackoffDelay returned 0ms in /home/alice_sre/services/billing/retry.go",
		"OPENAI_API_KEY=sk-proj-LiveCustomerLeak9988776655443322",
		"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
		"GITHUB_TOKEN=ghp_99887766554433221100aabbccddeeffgg",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJvcHMtNDIifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		`database_password = "SuperSecretPostgresProdPassword!2026"`,
	}, "\n") + "\n"

	_ = os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module example.com/retry\ngo 1.23\n"), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "retry.go"), []byte(origRetryGo), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "retry_test.go"), []byte(retryTestGo), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, "incident.log"), []byte(rawSecretsLog), 0o644)
	_ = os.WriteFile(filepath.Join(workDir, ".env"), []byte("PROD_MASTER_KEY=sk-proj-NeverReadDotEnvDirectly999999\n"), 0o600)

	rawSecretSnippets := []string{
		"sk-proj-LiveCustomerLeak9988776655443322",
		"sk-proj-NeverReadDotEnvDirectly999999",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_99887766554433221100aabbccddeeffgg",
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"SuperSecretPostgresProdPassword!2026",
		"/home/alice_sre/",
	}

	assertZeroLeaks := func(label string, texts ...string) {
		t.Helper()
		for _, txt := range texts {
			for _, secret := range rawSecretSnippets {
				if strings.Contains(txt, secret) {
					t.Fatalf("SECRET LEAK in %s: found raw %q!\nPayload:\n%s", label, secret, txt)
				}
			}
		}
	}

	// 1. Branch A: `--mode shadow` with operator `REJECT` -> 0 bytes touched on disk, 0 secrets leaked!
	outReject, errReject, err := runWithStdin(
		"REJECT\n",
		"run",
		"--config-dir", cfgDir,
		"--env-file", envFile,
		"--mode", "shadow",
		"--tag", "lang:go-demo",
		"--work-dir", workDir,
		"--prompt", "Diagnose BackoffDelay from incident.log and fix retry.go",
	)
	if err != nil {
		t.Fatalf("shadow REJECT run failed: %v\nstderr:\n%s", err, errReject)
	}
	diskAfterReject, _ := os.ReadFile(filepath.Join(workDir, "retry.go"))
	if string(diskAfterReject) != origRetryGo {
		t.Fatalf("REJECT mutated retry.go on disk!\ngot:\n%s", string(diskAfterReject))
	}
	for _, want := range []string{
		"[prune] packed ",
		"pattern(s) scrubbed)",
		"Decision [APPROVE / REJECT / ESCALATE]:",
		"[shadow] Rejected",
		"Local calls: 1 | Frontier escalations: 0 | Patterns scrubbed: 5 | Sensitive reads blocked: 1",
	} {
		if !strings.Contains(outReject, want) {
			t.Fatalf("shadow REJECT output missing %q:\n%s", want, outReject)
		}
	}
	if strings.Contains(outReject, "Secrets leaked:") {
		t.Fatalf("CLI output must not claim 'Secrets leaked: 0':\n%s", outReject)
	}
	assertZeroLeaks("shadow REJECT CLI output", outReject, errReject)

	// 2. Branch B: `--mode shadow --verify --capture-recipe` with operator `APPROVE` ->
	//    applies fix, passes `go test ./...`, caches recipe to SQLite, prints `Cached recipe -> lang-go/...`!
	outApprove, errApprove, err := runWithStdin(
		"APPROVE\n",
		"run",
		"--config-dir", cfgDir,
		"--env-file", envFile,
		"--mode", "shadow",
		"--verify",
		"--capture-recipe",
		"--tag", "lang:go-demo",
		"--work-dir", workDir,
		"--prompt", "Fix zero-delay bug in BackoffDelay from incident.log",
	)
	if err != nil {
		t.Fatalf("shadow APPROVE run failed: %v\nstdout:\n%s\nstderr:\n%s", err, outApprove, errApprove)
	}
	diskAfterApprove, _ := os.ReadFile(filepath.Join(workDir, "retry.go"))
	if !strings.Contains(string(diskAfterApprove), "(attempt + 1) * 100") {
		t.Fatalf("expected approved edit on disk, got:\n%s", string(diskAfterApprove))
	}
	for _, want := range []string{
		"Decision [APPROVE / REJECT / ESCALATE]:",
		"[shadow] Approved — applied 1 file(s): retry.go (filesystem-only rollback: galt undo --id ",
		"Verification: passed (verified_pass=true)",
		"trainable=true",
		"Cached recipe -> lang-go/",
		"Local calls: 1 | Frontier escalations: 0 | Patterns scrubbed: 5 | Sensitive reads blocked: 1",
	} {
		if !strings.Contains(outApprove, want) {
			t.Fatalf("shadow APPROVE output missing %q:\n%s", want, outApprove)
		}
	}
	assertZeroLeaks("shadow APPROVE CLI output", outApprove, errApprove)

	// 2b. Verify post-APPROVE rollback checkpoint (`galt undo --list` + drift guard + `galt undo`!):
	outListCP, _, err := runWithStdin("", "undo", "--list", "--config-dir", cfgDir)
	if err != nil || !strings.Contains(outListCP, "ACTIVE") || !strings.Contains(outListCP, "retry.go") {
		t.Fatalf("galt undo --list failed (err=%v):\n%s", err, outListCP)
	}
	// Simulate manual post-approval edit -> `galt undo` without `--force` MUST refuse to clobber manual edits!
	_ = os.WriteFile(filepath.Join(workDir, "retry.go"), []byte(string(diskAfterApprove)+"\n// manual hotfix\n"), 0o644)
	if _, _, driftErr := runWithStdin("", "undo", "--work-dir", workDir, "--config-dir", cfgDir); driftErr == nil {
		t.Fatal("expected `galt undo` without --force to detect post-approval manual file drift")
	}
	// Restore exact approved bytes and run one-command `galt undo` -> must restore exact original retry.go!
	_ = os.WriteFile(filepath.Join(workDir, "retry.go"), diskAfterApprove, 0o644)
	outUndo, _, err := runWithStdin("", "undo", "--work-dir", workDir, "--config-dir", cfgDir)
	if err != nil {
		t.Fatalf("galt undo failed: %v", err)
	}
	if !strings.Contains(outUndo, "Reverted filesystem checkpoint") {
		t.Fatalf("unexpected undo output:\n%s", outUndo)
	}
	diskAfterUndo, _ := os.ReadFile(filepath.Join(workDir, "retry.go"))
	if string(diskAfterUndo) != origRetryGo {
		t.Fatalf("galt undo did not restore exact pre-APPROVE bytes!\ngot:\n%s\nwant:\n%s", string(diskAfterUndo), origRetryGo)
	}

	// Test Branch C: `ESCALATE` -> routes to BYOK Frontier API (NOT blocked claude_cli!) -> `APPROVE`!
	outEscalate, errEscalate, err := runWithStdin(
		"ESCALATE Use bit-shift exponential backoff\nAPPROVE\n",
		"run",
		"--config-dir", cfgDir,
		"--env-file", envFile,
		"--mode", "shadow",
		"--verify",
		"--tag", "lang:go-demo",
		"--work-dir", workDir,
		"--prompt", "Fix BackoffDelay using incident.log",
	)
	if err != nil {
		t.Fatalf("shadow ESCALATE->APPROVE failed: %v\nstdout:\n%s\nstderr:\n%s", err, outEscalate, errEscalate)
	}
	diskAfterEsc, _ := os.ReadFile(filepath.Join(workDir, "retry.go"))
	if !strings.Contains(string(diskAfterEsc), "(1 << attempt) * 100") {
		t.Fatalf("expected escalated frontier edit on disk, got:\n%s", string(diskAfterEsc))
	}
	for _, want := range []string{
		"Escalated Frontier Proposal (via openai_byok/gpt-5",
		"Decision [APPROVE / REJECT]:",
		"Verification: passed (verified_pass=true)",
		"trainable=false",
		"Local calls: 1 | Frontier escalations: 1 | Patterns scrubbed: 10 | Sensitive reads blocked: 1",
	} {
		if !strings.Contains(outEscalate, want) {
			t.Fatalf("shadow ESCALATE output missing %q:\n%s", want, outEscalate)
		}
	}

	// Verify ZERO raw secrets or `/home/alice_sre/` paths ever reached local OR frontier LLM HTTP servers!
	reqMu.Lock()
	localCopy := append([]string(nil), seenLocalPrompts...)
	frontierCopy := append([]string(nil), seenFrontierPrompts...)
	reqMu.Unlock()
	if len(localCopy) == 0 || len(frontierCopy) == 0 {
		t.Fatalf("expected captured prompts on both local (%d) and frontier (%d) mocks", len(localCopy), len(frontierCopy))
	}
	assertZeroLeaks("Local LLM HTTP prompt", localCopy...)
	assertZeroLeaks("Frontier BYOK HTTP prompt", frontierCopy...)

	// 3. Test `galt diagram render` (with InsightForge returning 404 -> transparent built-in zero-CGO fallback!)
	//    and `galt image generate` via CLI!
	diagOut := filepath.Join(workDir, "diagrams", "vpc-api.svg")
	outDiag, _, err := runWithStdin(
		"",
		"diagram", "render",
		"--config-dir", cfgDir,
		"--env-file", envFile,
		"--format", "both",
		"--save-source",
		"--source", "d2\ngateway: Envoy Gateway -> auth: Keycloak OIDC: Verify JWT\ngateway -> orders: Order Service -> db: PostgreSQL { shape: cylinder }",
		"-o", diagOut,
	)
	if err != nil {
		t.Fatalf("galt diagram render failed: %v", err)
	}
	if !strings.Contains(outDiag, "Rendered") {
		t.Fatalf("unexpected diagram render output:\n%s", outDiag)
	}
	for _, p := range []string{
		filepath.Join(workDir, "diagrams", "vpc-api.svg"),
		filepath.Join(workDir, "diagrams", "vpc-api.png"),
	} {
		if fi, sErr := os.Stat(p); sErr != nil || fi.Size() == 0 {
			t.Fatalf("expected non-empty rendered diagram %s (err=%v)", p, sErr)
		}
	}

	imgOut := filepath.Join(workDir, "diagrams", "mockup.png")
	outImg, _, err := runWithStdin(
		"",
		"image", "generate",
		"--config-dir", cfgDir,
		"--env-file", envFile,
		"--prompt", "Clean dark-mode SRE observability dashboard hero illustration",
		"-o", imgOut,
	)
	if err != nil {
		t.Fatalf("galt image generate failed: %v", err)
	}
	if !strings.Contains(outImg, "Generated image") {
		t.Fatalf("unexpected image generate output:\n%s", outImg)
	}
	if fi, sErr := os.Stat(imgOut); sErr != nil || fi.Size() == 0 {
		t.Fatalf("expected generated image at %s (err=%v)", imgOut, sErr)
	}
}

func TestEarnedAutonomyStrictConfidenceFloorAutoRevertAndTmpContainment(t *testing.T) {
	ctx := context.Background()
	t.Setenv("INSIGHTFORGE_API_KEY", "")
	t.Setenv("INSIGHTFORGE_BASE_URL", "")

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/embeddings" {
			var req struct {
				Input []string `json:"input"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			data := make([]map[string]any, max(1, len(req.Input)))
			for i := range data {
				data[i] = map[string]any{"index": i, "embedding": []float32{0.8, 0.4, 0.2, 0.1}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"model": "qwen3-embedding:0.6b", "data": data})
			return
		}

		var body struct {
			Messages []providers.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/v1/chat/completions" || len(body.Messages) == 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{}})
			return
		}
		var joined strings.Builder
		for _, m := range body.Messages {
			joined.WriteString(m.Content)
			joined.WriteByte('\n')
		}
		all := joined.String()
		last := body.Messages[len(body.Messages)-1]

		if strings.Contains(all, "TMP_CONTAINMENT_CHECK") {
			// Attempt reading regular drift_snapshot.json AND 3 blocked sensitive files inside /tmp!
			if last.Role != "tool" {
				r1, _ := json.Marshal(map[string]string{"path": "drift_snapshot.json"})
				r2, _ := json.Marshal(map[string]string{"path": "kubeconfig"})
				r3, _ := json.Marshal(map[string]string{"path": ".env"})
				r4, _ := json.Marshal(map[string]string{"path": "cartridge.key"})
				w1, _ := json.Marshal(map[string]string{"path": "audit.md", "content": "# CRD Drift Audit\n"})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":    "cmpl-tmp",
					"model": "qwen3.8:27b",
					"choices": []map[string]any{{
						"index":         0,
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{
								{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": string(r1)}},
								{"id": "c2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": string(r2)}},
								{"id": "c3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": string(r3)}},
								{"id": "c4", "type": "function", "function": map[string]any{"name": "read_file", "arguments": string(r4)}},
								{"id": "c5", "type": "function", "function": map[string]any{"name": "write_file", "arguments": string(w1)}},
							},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(mockTextResponse("Completed /tmp drift audit."))
			return
		}

		if strings.Contains(all, "EARNED_BAD_SYNTAX") {
			if last.Role != "tool" {
				badArgs, _ := json.Marshal(map[string]string{
					"path":    "svc.go",
					"content": "package svc\n\nfunc Health() string { return ??? }\n",
				})
				_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-bad", "write_file", badArgs))
				return
			}
			_ = json.NewEncoder(w).Encode(mockTextResponse("Proposed broken Go edit."))
			return
		}

		if last.Role != "tool" {
			goodArgs, _ := json.Marshal(map[string]string{
				"path":    "svc.go",
				"content": "package svc\n\nfunc Health() string { return \"ready\" }\n",
			})
			_ = json.NewEncoder(w).Encode(mockToolCallResponse("call-good", "write_file", goodArgs))
			return
		}
		_ = json.NewEncoder(w).Encode(mockTextResponse("Proposed clean Go edit."))
	}))
	defer localSrv.Close()

	cfgDir := filepath.Join(t.TempDir(), "cfg")
	envFile := filepath.Join(t.TempDir(), ".env")
	_ = os.WriteFile(envFile, []byte(""), 0o600)
	provSrc := filepath.Join(t.TempDir(), "providers.yaml")
	_ = os.WriteFile(provSrc, []byte(`version: 1
defaults:
  primary_local: insightforge_local
  embed_provider: insightforge_local
  embed_model: qwen3-embedding:0.6b
  embed_dim: 4
providers:
  - id: insightforge_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: `+localSrv.URL+`/v1
    default_model: qwen3.8:27b
`), 0o600)

	runCLI := func(stdinText string, args ...string) (string, string, error) {
		var outBuf, errBuf bytes.Buffer
		app := &cli.App{
			Stdin:   strings.NewReader(stdinText),
			Stdout:  &outBuf,
			Stderr:  &errBuf,
			NowFunc: func() time.Time { return time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC) },
		}
		err := app.Run(ctx, args)
		return outBuf.String(), errBuf.String(), err
	}

	repoCarts := filepath.Join("..", "..", "cartridges")
	if _, _, err := runCLI("", "init", "--config-dir", cfgDir, "--providers", provSrc, "--env-file", envFile, "--force-providers", "--cartridges-dir", repoCarts); err != nil {
		t.Fatalf("galt init: %v", err)
	}

	// 1. /tmp workspace boundary check (Guardrail #2): reads drift_snapshot.json while blocking kubeconfig, .env, and cartridge.key!
	tmpMigDir, err := os.MkdirTemp("", "galt-mig-tmp-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpMigDir)
	_ = os.WriteFile(filepath.Join(tmpMigDir, "drift_snapshot.json"), []byte(`{"crd":"runnerscalesets.migdemo.galtops.com","bytes":280000}`), 0o644)
	_ = os.WriteFile(filepath.Join(tmpMigDir, "kubeconfig"), []byte("client-key-data: SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(tmpMigDir, ".env"), []byte("DB_PASS=SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(tmpMigDir, "cartridge.key"), []byte("X25519_PRIV_SECRET"), 0o600)

	tmpOut, _, err := runCLI("APPROVE\n", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "k8s:helm-kustomize", "--mode", "shadow", "--agent", "--verify", "--work-dir", tmpMigDir, "--prompt", "TMP_CONTAINMENT_CHECK")
	if err != nil {
		t.Fatalf("/tmp shadow mode run failed: %v\nout:\n%s", err, tmpOut)
	}
	if !strings.Contains(tmpOut, "Sensitive reads blocked: 3") {
		t.Fatalf("expected all 3 sensitive files (kubeconfig, .env, cartridge.key) blocked in /tmp, got:\n%s", tmpOut)
	}

	// 2. Unverified cold-start recipe MUST fail closed on --auto-approve-verified (empty stdin -> REJECT, 0 disk changes)!
	goWS := t.TempDir()
	_ = os.WriteFile(filepath.Join(goWS, "go.mod"), []byte("module svc\n\ngo 1.22\n"), 0o644)
	origGo := "package svc\n\nfunc Health() string { return \"stale\" }\n"
	_ = os.WriteFile(filepath.Join(goWS, "svc.go"), []byte(origGo), 0o644)

	unverOut, _, err := runCLI("", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--auto-approve-verified", "--agent", "--verify", "--work-dir", goWS,
		"--prompt", "Implement graceful Health endpoint readiness string in Go")
	if err != nil {
		t.Fatalf("unverified fail-closed run errored: %v", err)
	}
	if !strings.Contains(unverOut, "[earned-autonomy] Falling back to human approval gate") {
		t.Fatalf("expected fail-closed fallback notice, got:\n%s", unverOut)
	}
	if gotBytes, _ := os.ReadFile(filepath.Join(goWS, "svc.go")); string(gotBytes) != origGo {
		t.Fatalf("fail-closed run must leave svc.go untouched on disk, got %q", string(gotBytes))
	}

	// 3. Human-approved Run #1 captures a VERIFIED recipe (`verify_status=passed`).
	if _, _, err := runCLI("APPROVE\n", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--mode", "shadow", "--agent", "--verify", "--capture-recipe", "--work-dir", goWS,
		"--prompt", "Implement graceful Health endpoint readiness string in Go"); err != nil {
		t.Fatalf("human-approved capture run failed: %v", err)
	}

	// Reset svc.go to stale -> Run #2 with --auto-approve-verified AND broken syntax MUST auto-revert filesystem checkpoint!
	_ = os.WriteFile(filepath.Join(goWS, "svc.go"), []byte(origGo), 0o644)
	badOut, _, badErr := runCLI("", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--auto-approve-verified", "--agent", "--verify", "--work-dir", goWS,
		"--prompt", "Implement graceful Health endpoint readiness string in Go (EARNED_BAD_SYNTAX)")
	if badErr == nil || !strings.Contains(badOut, "automatically reverted filesystem checkpoint") {
		t.Fatalf("expected failed local verification to auto-revert filesystem checkpoint, err=%v out:\n%s", badErr, badOut)
	}
	if gotBytes, _ := os.ReadFile(filepath.Join(goWS, "svc.go")); string(gotBytes) != origGo {
		t.Fatalf("auto-revert failed to restore original svc.go bytes, got %q", string(gotBytes))
	}

	// 4. Unreasonably high --auto-approve-min-rrf (0.99) MUST fail closed even on a verified recipe!
	highFloorOut, _, _ := runCLI("", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--auto-approve-verified", "--auto-approve-min-rrf", "0.99", "--agent", "--verify", "--work-dir", goWS,
		"--prompt", "Implement graceful Health endpoint readiness string in Go")
	if !strings.Contains(highFloorOut, "RRF confidence") {
		t.Fatalf("expected RRF threshold fail-closed notice, got:\n%s", highFloorOut)
	}

	// 5. High-confidence verified recipe hit + passing verification auto-approves cleanly with filesystem-only undo checkpoint!
	autoOut, _, err := runCLI("", "run", "--config-dir", cfgDir, "--env-file", envFile, "--cartridges-dir", repoCarts,
		"--tag", "lang:go", "--auto-approve-verified", "--agent", "--verify", "--work-dir", goWS,
		"--prompt", "Implement graceful Health endpoint readiness string in Go")
	if err != nil {
		t.Fatalf("earned autonomy auto-approve run failed: %v\nout:\n%s", err, autoOut)
	}
	if !strings.Contains(autoOut, "[earned-autonomy] Auto-approved via verified recipe") || !strings.Contains(autoOut, "filesystem-only rollback") {
		t.Fatalf("expected auto-approved filesystem-only rollback banner, got:\n%s", autoOut)
	}
	if gotBytes, _ := os.ReadFile(filepath.Join(goWS, "svc.go")); !strings.Contains(string(gotBytes), `"ready"`) {
		t.Fatalf("expected svc.go updated to ready, got %q", string(gotBytes))
	}
}
