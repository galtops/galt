package chat_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/chat"
	"github.com/galtops/galt/internal/providers"
)

func TestChatShadowModeDiagramCommandAndAutoTagInference(t *testing.T) {
	ctx := context.Background()

	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		var body struct {
			Model    string              `json:"model"`
			Messages []providers.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		last := body.Messages[len(body.Messages)-1]

		w.Header().Set("Content-Type", "application/json")
		if last.Role == "tool" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-chat-shadow-done",
				"model": body.Model,
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "Staged handler timeout fix."},
				}},
				"usage": map[string]any{"prompt_tokens": 180, "completion_tokens": 22},
			})
			return
		}
		args, _ := json.Marshal(map[string]string{
			"path":    "svc.go",
			"content": "package svc\n\nconst TimeoutSeconds = 30\n",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-chat-shadow-write",
			"model": body.Model,
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id":   "tc_write_svc",
						"type": "function",
						"function": map[string]any{
							"name":      "write_file",
							"arguments": string(args),
						},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 140, "completion_tokens": 28},
		})
	}

	cartRoot := filepath.Join("..", "..", "cartridges")
	fx := setupChatFixture(t, localHandler, nil, nil, []string{cartRoot})

	// 1. Verify InferTagFromPrompt auto-detects `arch:diagrams` for Mermaid/D2/API/Network diagram prompts.
	if gotTag := chat.InferTagFromPrompt("Build a Mermaid sequenceDiagram for our OAuth2 API gateway", []string{cartRoot}); gotTag != "arch:diagrams" {
		t.Fatalf("InferTagFromPrompt = %q, want arch:diagrams", gotTag)
	}

	workDir := t.TempDir()
	origSvc := "package svc\n\nconst TimeoutSeconds = 0\n"
	if err := os.WriteFile(filepath.Join(workDir, "svc.go"), []byte(origSvc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "net.d2"), []byte("lb: HAProxy -> cp1: kube-apiserver-1: TCP 6443\nlb -> cp2: kube-apiserver-2: TCP 6443\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Drive REPL:
	//    - `/mode shadow`
	//    - Turn 1: edits svc.go -> operator enters `REJECT` -> disk svc.go MUST remain unchanged!
	//    - Turn 2: edits svc.go -> operator enters `APPROVE` -> disk svc.go MUST update to TimeoutSeconds = 30!
	//    - `/diagram docs/net.svg @net.d2` -> compiles D2 topology SVG!
	//    - `/diagram docs/api.png sequenceDiagram\n  Client->>API: GET /healthz\n  API-->>Client: 200 OK` -> Wait: single-line `/diagram`: `@file` or inline `;`-separated / D2!
	script := strings.Join([]string{
		"/mode shadow",
		"Fix zero timeout in svc.go",
		"REJECT",
		"Fix zero timeout in svc.go now",
		"APPROVE",
		"/undo --list",
		"/diagram docs/net.svg @net.d2",
		"/diagram docs/net.png @net.d2",
		"exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(script),
		Stdout:        &stdout,
		Stderr:        &stderr,
		WorkDir:       workDir,
		CheckpointDir: filepath.Join(t.TempDir(), "checkpoints"),
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify `/mode ` autocomplete returns shadow/apply/status.
	items := sess.CompleteInput(ctx, "/mode ")
	if len(items) < 2 || items[0].Display != "shadow" {
		t.Fatalf("expected /mode autocomplete choices starting with shadow, got %+v", items)
	}

	if _, err := sess.Run(ctx); err != nil {
		t.Fatalf("Session.Run failed: %v\nstderr:\n%s", err, stderr.String())
	}

	outStr := stdout.String()
	for _, want := range []string{
		"Execution mode: shadow",
		"Proposed Shadow Fix",
		"[shadow] Rejected — 0 workspace files modified.",
		"[shadow] Approved — applied 1 file(s): svc.go",
		"Rendered d2 diagram",
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("REPL stdout missing %q:\n%s", want, outStr)
		}
	}

	finalSvc, _ := os.ReadFile(filepath.Join(workDir, "svc.go"))
	if !strings.Contains(string(finalSvc), "TimeoutSeconds = 30") {
		t.Fatalf("expected approved shadow edit on disk, got:\n%s", string(finalSvc))
	}
	for _, p := range []string{filepath.Join(workDir, "docs/net.svg"), filepath.Join(workDir, "docs/net.png")} {
		if fi, sErr := os.Stat(p); sErr != nil || fi.Size() == 0 {
			t.Fatalf("expected rendered REPL diagram %s (err=%v)", p, sErr)
		}
	}
}

func TestChatShadowEscalateZeroByteDiagramAutoTagAndAutocomplete(t *testing.T) {
	ctx := context.Background()
	cartRoot := filepath.Join("..", "..", "cartridges")

	// 1. Expanded DetectWorkspaceTag: domain markers MUST beat generic repo-root mise.toml!
	for _, tc := range []struct {
		name  string
		files []string
		dirs  []string
		want  string
	}{
		{name: "containers_over_mise", files: []string{"mise.toml", "Dockerfile"}, want: "ops:containers"},
		{name: "compose_over_mise", files: []string{"mise.toml", "compose.prod.yaml"}, want: "ops:containers"},
		{name: "ansible_dir_over_mise", files: []string{"mise.toml"}, dirs: []string{"playbooks"}, want: "config:ansible"},
		{name: "ansible_inv_over_mise", files: []string{"mise.toml", "inventory.ini"}, want: "config:ansible"},
		{name: "opentofu_hcl_over_mise", files: []string{"mise.toml", "terragrunt.hcl"}, want: "iac:opentofu"},
		{name: "opentofu_tfvars_over_mise", files: []string{"mise.toml", "prod.tfvars"}, want: "iac:opentofu"},
		{name: "tanka_env_over_mise", files: []string{"mise.toml"}, dirs: []string{"environments"}, want: "k8s:tanka"},
		{name: "tanka_libsonnet_over_mise", files: []string{"mise.toml", "app.libsonnet"}, want: "k8s:tanka"},
		{name: "helm_chart_over_mise", files: []string{"mise.toml", "Chart.yaml"}, want: "k8s:helm-kustomize"},
		{name: "kustomize_over_mise", files: []string{"mise.toml", "kustomization.yaml"}, want: "k8s:helm-kustomize"},
		{name: "openbao_hcl_over_mise", files: []string{"mise.toml", "openbao.hcl"}, want: "sec:vault"},
		{name: "vault_hcl_over_mise", files: []string{"mise.toml", "vault.hcl"}, want: "sec:vault"},
		{name: "linux_systemd_over_mise", files: []string{"mise.toml", "galt.service"}, want: "ops:linux"},
		{name: "linux_sh_over_mise", files: []string{"mise.toml", "bootstrap.sh"}, want: "ops:linux"},
	} {
		dir := t.TempDir()
		for _, d := range tc.dirs {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range tc.files {
			if err := os.WriteFile(filepath.Join(dir, f), []byte("# marker\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := chat.DetectWorkspaceTag(dir, []string{cartRoot}); got != tc.want {
			t.Fatalf("DetectWorkspaceTag(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	// 2. Expanded InferTagFromPrompt keywords.
	for _, tc := range []struct {
		prompt string
		want   string
	}{
		{prompt: "Deploy CloudNativePG and a PodDisruptionBudget on Kubernetes", want: "k8s:tanka"},
		{prompt: "Create a sequence diagram and topology diagram for our gateway", want: "arch:diagrams"},
		{prompt: "Draw an er diagram and state diagram flowchart", want: "arch:diagrams"},
		{prompt: "Run tofu plan and tofu apply for VPC subnets", want: "iac:opentofu"},
		{prompt: "Audit Helm upgrade skipped crds/ and 262KiB Server-Side Apply drift", want: "k8s:helm-kustomize"},
		{prompt: "Configure OpenBao KV-v2 secrets engine and /v1/sys/health readiness probe", want: "sec:vault"},
	} {
		if got := chat.InferTagFromPrompt(tc.prompt, []string{cartRoot}); got != tc.want {
			t.Fatalf("InferTagFromPrompt(%q) = %q, want %q", tc.prompt, got, tc.want)
		}
	}

	// 3. Shadow Mode REJECT history, Shadow ESCALATE -> escOverlay (REJECT & APPROVE),
	//    0-edit shadow FinalizeDeferredAttempt, and /diagram zero-byte PNG fallback!
	localHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/embeddings" {
			writeEmbedResponse(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/diagrams/render" {
			// Remote DiagramRenderer returns Valid: true with SVG only and EMPTY png_b64!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":   true,
				"engine":  "d2",
				"svg":     `<svg xmlns="http://www.w3.org/2000/svg" width="200" height="80"><rect width="180" height="60"/></svg>`,
				"width":   200,
				"height":  80,
				"backend": "insightforge-svg-only",
			})
			return
		}

		var body struct {
			Model    string              `json:"model"`
			Messages []providers.Message `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		last := body.Messages[len(body.Messages)-1]

		if strings.Contains(last.Content, "ZERO_EDIT_SHADOW_TURN") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-zero-edit",
				"model": body.Model,
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "Inspected workspace with zero file edits."},
				}},
				"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 12},
			})
			return
		}
		if last.Role == "tool" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    "cmpl-local-done",
				"model": body.Model,
				"choices": []map[string]any{{
					"index":         0,
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": "Local draft staged."},
				}},
				"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 15},
			})
			return
		}
		args, _ := json.Marshal(map[string]string{
			"path":    "svc.go",
			"content": "package svc\n\nconst TimeoutSeconds = 10\n",
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-local-write",
			"model": body.Model,
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id":   "tc_loc_svc",
						"type": "function",
						"function": map[string]any{
							"name":      "write_file",
							"arguments": string(args),
						},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 20},
		})
	}

	// Custom test Cartridge with simple passing verification command ("true") so we can
	// deterministically verify FinalizeDeferredAttempt runs on 0-edit and escalated shadow turns.
	customCartRoot := t.TempDir()
	goShadowCart := filepath.Join(customCartRoot, "lang-go")
	_ = os.MkdirAll(goShadowCart, 0o755)
	_ = os.WriteFile(filepath.Join(goShadowCart, "cartridge.yaml"), []byte(`apiVersion: galtops.com/v1alpha1
kind: Cartridge
metadata:
  name: lang-go
  version: 0.1.0
  capability_tag: lang:go
  description: Shadow escalate test Cartridge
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
    - name: pass-check
      cmd: ["true"]
      required: true
`), 0o644)
	_ = os.WriteFile(filepath.Join(goShadowCart, "system.md"), []byte("Go specialist.\n"), 0o644)

	fx := setupChatFixture(t, localHandler, nil, nil, []string{customCartRoot})
	// Replace mock cursor_agent script so frontier TaskDelegator modifies svc.go inside its staging dir!
	cliBin := filepath.Join(t.TempDir(), "mock_frontier_edit.sh")
	cliScript := "#!/bin/sh\ncat > /dev/null\n" +
		"printf 'package svc\\n\\nconst TimeoutSeconds = 99\\n' > svc.go\n" +
		`printf '{"result":"Frontier staged TimeoutSeconds = 99.","usage":{"input_tokens":200,"output_tokens":30}}'` + "\n"
	if err := os.WriteFile(cliBin, []byte(cliScript), 0o755); err != nil {
		t.Fatal(err)
	}
	// Re-wire setupChatFixture's cursor_agent script path in place by overwriting the original script!
	if spec, ok := fx.rt.Registry().Spec("cursor_agent"); ok && len(spec.Command) > 0 {
		if err := os.WriteFile(spec.Command[0], []byte(cliScript), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	workDir := t.TempDir()
	origSvc := "package svc\n\nconst TimeoutSeconds = 0\n"
	if err := os.WriteFile(filepath.Join(workDir, "svc.go"), []byte(origSvc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "net.d2"), []byte("a: Client -> b: Gateway: HTTPS\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cpDir := filepath.Join(t.TempDir(), "checkpoints")

	// Phase A: Shadow REJECT + Shadow ESCALATE -> REJECT (must leave svc.go untouched on disk!)
	scriptPhaseA := strings.Join([]string{
		"/help",
		"/mode shadow",
		"/verify on",
		"Propose timeout change 1",
		"REJECT",
		"Propose timeout change 2",
		"ESCALATE Use frontier value",
		"REJECT",
		"ZERO_EDIT_SHADOW_TURN",
		"/exit",
	}, "\n") + "\n"

	var outA, errA bytes.Buffer
	sessA, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(scriptPhaseA),
		Stdout:        &outA,
		Stderr:        &errA,
		WorkDir:       workDir,
		CheckpointDir: cpDir,
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	statsA, err := sessA.Run(ctx)
	if err != nil {
		t.Fatalf("sessA.Run failed: %v\nstderr:\n%s", err, errA.String())
	}
	if !strings.Contains(outA.String(), "/shell [off|readonly|sandbox|prompt|auto|reset|status]") {
		t.Fatalf("expected /help to include readonly and auto in /shell usage:\n%s", outA.String())
	}
	diskAfterA, _ := os.ReadFile(filepath.Join(workDir, "svc.go"))
	if string(diskAfterA) != origSvc {
		t.Fatalf("expected 0 disk writes after Shadow REJECT and Escalated Shadow REJECT, got:\n%s", string(diskAfterA))
	}
	// 0-edit shadow turn with /verify on MUST have executed FinalizeDeferredAttempt!
	if statsA.VerificationsPassed < 1 {
		t.Fatalf("expected 0-edit shadow turn with /verify on to run FinalizeDeferredAttempt (VerificationsPassed=%d)", statsA.VerificationsPassed)
	}
	// Rejected shadow turns must annotate history with rejection note rather than claiming edits landed.
	histA := sessA.History()
	sawRejectMarker := false
	for _, m := range histA {
		if m.Role == "assistant" && strings.Contains(m.Content, "[Operator rejected staged shadow proposal; 0 workspace files modified]") {
			sawRejectMarker = true
		}
	}
	if !sawRejectMarker {
		t.Fatalf("expected rejected shadow turn marker in session history, got: %+v", histA)
	}

	// Phase B: Shadow ESCALATE -> APPROVE + /diagram PNG built-in rasterizer fallback + Autocomplete checks!
	scriptPhaseB := strings.Join([]string{
		"/mode shadow",
		"/verify on",
		"Propose timeout change 3",
		"ESCALATE Apply frontier 99",
		"APPROVE",
		"/diagram docs/fallback.png @net.d2",
		"/exit",
	}, "\n") + "\n"

	var outB, errB bytes.Buffer
	sessB, err := chat.New(chat.Config{
		Router:        fx.rt,
		Stdin:         strings.NewReader(scriptPhaseB),
		Stdout:        &outB,
		Stderr:        &errB,
		WorkDir:       workDir,
		CheckpointDir: cpDir,
		InitialTag:    "lang:go",
		SkipEmbedding: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessB.Run(ctx); err != nil {
		t.Fatalf("sessB.Run failed: %v\nstdout:\n%s\nstderr:\n%s", err, outB.String(), errB.String())
	}

	diskAfterB, _ := os.ReadFile(filepath.Join(workDir, "svc.go"))
	if !strings.Contains(string(diskAfterB), "TimeoutSeconds = 99") {
		t.Fatalf("expected approved escalated shadow edit on disk, got:\n%s", string(diskAfterB))
	}

	// Verify /diagram docs/fallback.png rasterized non-empty valid PNG bytes even when remote returned empty PNGBytes!
	pngBytes, err := os.ReadFile(filepath.Join(workDir, "docs", "fallback.png"))
	if err != nil || len(pngBytes) <= 64 || string(pngBytes[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("expected valid non-empty fallback PNG (err=%v, len=%d)", err, len(pngBytes))
	}

	// Verify Autocomplete improvements:
	// - `/provider ` includes vendor aliases (chatgpt, claude, gemini, cursor, grok)
	provItems := sessB.CompleteInput(ctx, "/provider ")
	wantAliases := map[string]bool{"chatgpt": false, "claude": false, "gemini": false, "cursor": false, "grok": false}
	for _, it := range provItems {
		if _, ok := wantAliases[it.Display]; ok {
			wantAliases[it.Display] = true
		}
	}
	for alias, seen := range wantAliases {
		if !seen {
			t.Fatalf("/provider autocomplete missing vendor alias %q: %+v", alias, provItems)
		}
	}

	// - `/compact ` includes `detect`
	compactItems := sessB.CompleteInput(ctx, "/compact det")
	if len(compactItems) == 0 || compactItems[0].Display != "detect" {
		t.Fatalf("expected /compact autocomplete to include 'detect', got %+v", compactItems)
	}

	// - `/undo ` populates saved checkpoint ID from agent.ListCheckpoints(cpDir)!
	undoItems := sessB.CompleteInput(ctx, "/undo ")
	if len(undoItems) < 3 {
		t.Fatalf("expected /undo autocomplete to include --list, --force, and recent checkpoint ID, got %+v", undoItems)
	}

	// - `/review auto ` offers second-stage review targets (`tier-up`, `local`, `metered`, `architect`)!
	revAutoItems := sessB.CompleteInput(ctx, "/review auto ")
	if len(revAutoItems) < 4 || revAutoItems[0].InsertText != "/review auto tier-up" {
		t.Fatalf("expected /review auto <target> completions, got %+v", revAutoItems)
	}

	// - `/key set chatgpt ` returns nil once trailing space after vendor is typed (ready for secret input)
	if keyReady := sessB.CompleteInput(ctx, "/key set chatgpt "); len(keyReady) != 0 {
		t.Fatalf("expected dropdown to close after '/key set chatgpt ', got %+v", keyReady)
	}
}
