package cli_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/galtops/galt/internal/cli"
	"github.com/galtops/galt/internal/forge"
	"github.com/galtops/galt/internal/mcp"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/pruner"
)

func clearCompanionEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"GALTFORGE_API_KEY",
		"GALTFORGE_BASE_URL",
		"GALTFORGE_URL",
		"GALTFORGE_MCP_URL",
		"GALTFORGE_DEFAULT_MODEL",
		"GALTFORGE_MODEL_CODER",
		"GALTFORGE_MODEL_DAILY",
		"GALTFORGE_EMBED_MODEL",
		"GALTFORGE_EMBED_DIM",
		"GALTFORGE_IMAGES_API_KEY",
		"GALTFORGE_CA_CERT_FILE",
		"GALTFORGE_CA_CERT_B64",
		"GALTFORGE_CA_CERT_SHA256",
		"INSIGHTFORGE_API_KEY",
		"INSIGHTFORGE_BASE_URL",
		"INSIGHTFORGE_URL",
		"INSIGHTFORGE_MCP_URL",
		"INSIGHTFORGE_DEFAULT_MODEL",
		"INSIGHTFORGE_EMBED_MODEL",
		"INSIGHTFORGE_EMBED_DIM",
		"INSIGHTFORGE_IMAGES_API_KEY",
		"INSIGHTFORGE_CA_CERT_FILE",
		"INSIGHTFORGE_CA_CERT_B64",
		"INSIGHTFORGE_CA_CERT_SHA256",
		"GALT_CA_CERT_FILE",
		"GALT_CA_CERT_B64",
		"GALT_CA_CERT_SHA256",
		"GALT_MCP_TOOLS_URL",
		"GALT_MCP_TOOLS_BASE_URL",
		"GALT_MCP_TOOLS_API_KEY",
	} {
		t.Setenv(k, "")
	}
}

func TestVendorNeutralOpenStandardsAndConfigDrivenGaltForgeCompanion(t *testing.T) {
	clearCompanionEnv(t)

	// -------------------------------------------------------------------------
	// 1. Pure open-standards init (zero GALTFORGE_* / INSIGHTFORGE_* env vars)
	//    and key-only init (API key set WITHOUT base URL must NEVER invent a
	//    hardcoded companion domain).
	// -------------------------------------------------------------------------
	t.Run("default_and_key_only_init_never_hardcode_companion_host", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			envRaw string
		}{
			{name: "empty_env", envRaw: ""},
			{name: "galtforge_key_without_url", envRaw: "GALTFORGE_API_KEY=gf_live_onlykey1234567890\n"},
			{name: "insightforge_key_without_url", envRaw: "INSIGHTFORGE_API_KEY=fb_live_onlykey1234567890\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfgDir := filepath.Join(t.TempDir(), "cfg")
				envFile := filepath.Join(t.TempDir(), ".env")
				if err := os.WriteFile(envFile, []byte(tc.envRaw), 0o600); err != nil {
					t.Fatalf("write env: %v", err)
				}
				var out, errBuf bytes.Buffer
				app := &cli.App{Stdout: &out, Stderr: &errBuf}
				if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgDir, "--env-file", envFile}); err != nil {
					t.Fatalf("galt init (%s) failed: %v (stderr=%s)", tc.name, err, errBuf.String())
				}
				if !strings.Contains(out.String(), "primary_local=ollama_local") {
					t.Fatalf("expected primary_local=ollama_local for %s, got:\n%s", tc.name, out.String())
				}
				provRaw, err := os.ReadFile(filepath.Join(cfgDir, "providers.yaml"))
				if err != nil {
					t.Fatalf("read providers.yaml: %v", err)
				}
				provText := string(provRaw)
				if strings.Contains(provText, "galtforge") || strings.Contains(provText, "insightforge") {
					t.Fatalf("providers.yaml leaked unconfigured companion host:\n%s", provText)
				}
				parsedCfg, err := providers.ParseConfig(provRaw)
				if err != nil {
					t.Fatalf("ParseConfig: %v", err)
				}
				if parsedCfg.Defaults.PrimaryLocal != "ollama_local" {
					t.Fatalf("Defaults.PrimaryLocal = %q, want ollama_local", parsedCfg.Defaults.PrimaryLocal)
				}
			})
		}
	})

	// -------------------------------------------------------------------------
	// 2. Standard OSS /v1 backend (Ollama / vLLM / llama.cpp) works end-to-end
	//    via vendor-neutral `--provider local` / `--provider local_only` with
	//    ZERO X-GaltForge-* or X-InsightForge-* headers emitted.
	// -------------------------------------------------------------------------
	t.Run("standard_oss_v1_backend_emits_zero_companion_headers", func(t *testing.T) {
		var mu sync.Mutex
		var leakedHeaders []string

		ossSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			for k := range r.Header {
				kl := strings.ToLower(k)
				if strings.HasPrefix(kl, "x-galtforge-") || strings.HasPrefix(kl, "x-insightforge-") {
					leakedHeaders = append(leakedHeaders, k)
				}
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/embeddings":
				_, _ = w.Write([]byte(`{"object":"list","model":"nomic-embed-text","data":[{"object":"embedding","index":0,"embedding":[0.25,0.5,0.75,1.0]}],"usage":{"prompt_tokens":6,"total_tokens":6}}`))
			case "/v1/chat/completions":
				_, _ = w.Write([]byte(`{"id":"chatcmpl-oss","object":"chat.completion","model":"qwen3.5:9b","choices":[{"index":0,"message":{"role":"assistant","content":"OSS /v1 response OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":32,"completion_tokens":8,"total_tokens":40}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer ossSrv.Close()

		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, "cfg")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatalf("mkdir cfg: %v", err)
		}
		provYAML := "version: 1\n" +
			"defaults:\n" +
			"  primary_local: vllm_local\n" +
			"  embed_provider: vllm_local\n" +
			"  embed_model: nomic-embed-text\n" +
			"  embed_dim: 4\n" +
			"providers:\n" +
			"  - id: vllm_local\n" +
			"    kind: local\n" +
			"    backend: vllm\n" +
			"    tos_class: open_permissive\n" +
			"    enabled: true\n" +
			"    base_url: " + ossSrv.URL + "/v1\n" +
			"    default_model: qwen3.5:9b\n" +
			"    embed_model: nomic-embed-text\n"
		if err := os.WriteFile(filepath.Join(cfgDir, "providers.yaml"), []byte(provYAML), 0o600); err != nil {
			t.Fatalf("write providers.yaml: %v", err)
		}

		cartDir := filepath.Join(tmp, "cartridges", "ops-oss")
		if err := os.MkdirAll(cartDir, 0o755); err != nil {
			t.Fatalf("mkdir cart: %v", err)
		}
		manifest := "apiVersion: galtops.com/v1alpha1\n" +
			"kind: Cartridge\n" +
			"metadata:\n" +
			"  name: ops-oss\n" +
			"  version: 0.1.0\n" +
			"  capability_tag: ops:oss\n" +
			"  description: Pure OSS /v1 test cartridge\n" +
			"  license: Apache-2.0\n" +
			"runtime:\n" +
			"  mode: soft\n" +
			"  base_socket: qwen3.5-9b-apache2\n" +
			"  min_context_tokens: 4096\n" +
			"  escalation_allowed: false\n" +
			"provenance:\n" +
			"  clean_room: true\n" +
			"  source_license: Apache-2.0\n" +
			"  trainable: true\n" +
			"prompt:\n" +
			"  system_file: system.md\n" +
			"verification:\n" +
			"  sandbox: none\n" +
			"  commands:\n" +
			"    - name: ok\n" +
			"      cmd: [\"true\"]\n" +
			"      required: true\n"
		if err := os.WriteFile(filepath.Join(cartDir, "cartridge.yaml"), []byte(manifest), 0o644); err != nil {
			t.Fatalf("write cartridge.yaml: %v", err)
		}
		if err := os.WriteFile(filepath.Join(cartDir, "system.md"), []byte("You are a vendor-neutral OSS specialist.\n"), 0o644); err != nil {
			t.Fatalf("write system.md: %v", err)
		}

		var out, errBuf bytes.Buffer
		app := &cli.App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgDir}); err != nil {
			t.Fatalf("init: %v", err)
		}
		for _, alias := range []string{"local", "local_only"} {
			out.Reset()
			errBuf.Reset()
			if err := app.Run(context.Background(), []string{
				"run",
				"--config-dir", cfgDir,
				"--cartridges-dir", filepath.Join(tmp, "cartridges"),
				"--tag", "ops:oss",
				"--provider", alias,
				"--work-dir", tmp,
				"--verify",
				"--prompt", "Verify standard /v1 inference works cleanly",
			}); err != nil {
				t.Fatalf("galt run --provider %s failed: %v (stderr=%s)", alias, err, errBuf.String())
			}
			if !strings.Contains(out.String(), "Executed Via: vllm_local") || !strings.Contains(out.String(), "trainable=true") {
				t.Fatalf("unexpected output for --provider %s:\n%s", alias, out.String())
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if len(leakedHeaders) > 0 {
			t.Fatalf("standard OSS /v1 endpoint received non-standard companion headers: %v", leakedHeaders)
		}
	})

	// -------------------------------------------------------------------------
	// 3. Config-driven GaltForge companion mode (`GALTFORGE_BASE_URL` +
	//    `GALTFORGE_API_KEY`): auto-configured from .env, sends X-GaltForge-*
	//    headers, parses x_galtforge telemetry + /v1/tokenizer context source,
	//    derives companion_tools /mcp URL, and scrubs gf_live_* / gf_test_* keys.
	// -------------------------------------------------------------------------
	t.Run("config_driven_galtforge_companion_end_to_end", func(t *testing.T) {
		var mu sync.Mutex
		var gotAuth, gotRawHdr, gotLeaseHdr string

		gfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotAuth = r.Header.Get("Authorization")
			if v := r.Header.Get("X-GaltForge-Raw"); v != "" {
				gotRawHdr = v
			}
			if v := r.Header.Get("X-GaltForge-Auto-Lease"); v != "" {
				gotLeaseHdr = v
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/tokenizer":
				_, _ = w.Write([]byte(`{"model":"qwen3.8:27b","resolved_model":"qwen3.8:27b-instruct","active_num_ctx":32768,"single_gpu_num_ctx":32768,"dual_gpu_num_ctx":98304,"native_context_length":131072}`))
			case "/v1/embeddings":
				_, _ = w.Write([]byte(`{"object":"list","model":"qwen3-embedding:0.6b","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2,0.3,0.4]}],"usage":{"prompt_tokens":5,"total_tokens":5}}`))
			case "/v1/chat/completions":
				resp := map[string]any{
					"id":     "chatcmpl-gf",
					"object": "chat.completion",
					"model":  "qwen3.8:27b",
					"choices": []map[string]any{
						{
							"index":         0,
							"finish_reason": "stop",
							"message": map[string]any{
								"role":    "assistant",
								"content": "GaltForge companion turn complete",
							},
						},
					},
					"usage": map[string]any{
						"prompt_tokens":     28,
						"completion_tokens": 9,
						"total_tokens":      37,
					},
					"x_galtforge": map[string]any{
						"resolved_model": "qwen3.8:27b-q5_k_m",
						"raw_mode":       true,
						"auto_leased":    true,
					},
				}
				_ = json.NewEncoder(w).Encode(resp)
			default:
				http.NotFound(w, r)
			}
		}))
		defer gfSrv.Close()

		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, "cfg")
		envFile := filepath.Join(tmp, ".env")
		envContent := strings.Join([]string{
			"GALTFORGE_BASE_URL=" + gfSrv.URL + "/v1",
			"GALTFORGE_API_KEY=gf_live_companionsecret123456",
			"GALTFORGE_EMBED_DIM=4",
		}, "\n") + "\n"
		if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
			t.Fatalf("write .env: %v", err)
		}

		var out, errBuf bytes.Buffer
		app := &cli.App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgDir, "--env-file", envFile}); err != nil {
			t.Fatalf("galt init (galtforge companion) failed: %v (stderr=%s)", err, errBuf.String())
		}
		if !strings.Contains(out.String(), "primary_local=galtforge_local") {
			t.Fatalf("expected primary_local=galtforge_local, got:\n%s", out.String())
		}

		// Verify generated providers.yaml uses backend: galtforge and exact configured base_url.
		provRaw, err := os.ReadFile(filepath.Join(cfgDir, "providers.yaml"))
		if err != nil {
			t.Fatalf("read providers.yaml: %v", err)
		}
		parsedCfg, err := providers.ParseConfig(provRaw)
		if err != nil {
			t.Fatalf("ParseConfig: %v", err)
		}
		dotEnv, _ := providers.LoadDotEnv(envFile)
		reg, err := providers.NewRegistry(parsedCfg, providers.RegistryOptions{DotEnv: dotEnv})
		if err != nil {
			t.Fatalf("NewRegistry: %v", err)
		}
		gfSpec, ok := reg.Spec("galtforge_local")
		if !ok || gfSpec.BaseURL != gfSrv.URL+"/v1" || gfSpec.EffectiveBackend() != providers.BackendGaltForge {
			t.Fatalf("unexpected galtforge_local spec: ok=%v spec=%+v backend=%q", ok, gfSpec, gfSpec.EffectiveBackend())
		}
		caps := gfSpec.ResolvedCapabilities()
		if !caps.TokenizeOracle || !caps.RemoteDiagrams || !caps.RuntimeCapacity || !caps.DualGPULease || !caps.VisionDigest {
			t.Fatalf("expected full companion capability profile on galtforge backend, got %+v", caps)
		}

		// Verify /v1/tokenizer context detection reports galtforge:/v1/tokenizer.
		cd, ok := reg.ContextDetector("galtforge_local")
		if !ok {
			t.Fatal("expected ContextDetector for galtforge_local")
		}
		ctxInfo, err := cd.DetectModelContext(context.Background(), "qwen3.8:27b")
		if err != nil {
			t.Fatalf("DetectModelContext: %v", err)
		}
		if ctxInfo.Source != "galtforge:/v1/tokenizer" || ctxInfo.EffectiveContextTokens != 32768 {
			t.Fatalf("unexpected DetectModelContext info: %+v", ctxInfo)
		}

		// Verify X-GaltForge-Raw, X-GaltForge-Auto-Lease, and x_galtforge telemetry parsing.
		tc, ok := reg.Completer("galtforge_local")
		if !ok {
			t.Fatal("expected TurnCompleter for galtforge_local")
		}
		turnResp, err := tc.CompleteTurn(context.Background(), providers.TurnRequest{
			Model:     "qwen3.6:35b",
			Messages:  []providers.Message{{Role: "user", Content: "ping"}},
			RawPrefix: true,
			AutoLease: true,
		})
		if err != nil {
			t.Fatalf("CompleteTurn: %v", err)
		}
		if turnResp.Model != "qwen3.8:27b-q5_k_m" || turnResp.InsightForge == nil || !turnResp.InsightForge.AutoLeased || !turnResp.InsightForge.RawMode {
			t.Fatalf("expected x_galtforge telemetry to populate resolved model & lease state, got %+v (meta=%+v)", turnResp, turnResp.InsightForge)
		}
		mu.Lock()
		authCopy, rawCopy, leaseCopy := gotAuth, gotRawHdr, gotLeaseHdr
		mu.Unlock()
		if authCopy != "Bearer gf_live_companionsecret123456" || rawCopy != "true" || leaseCopy != "true" {
			t.Fatalf("unexpected headers sent to GaltForge companion: auth=%q raw=%q lease=%q", authCopy, rawCopy, leaseCopy)
		}

		// Verify Base Cartridge tools.mcp.json resolves companion_tools /mcp from GALTFORGE_BASE_URL
		// as well as generic vendor-neutral GALT_MCP_TOOLS_BASE_URL.
		repoMCPPath := filepath.Join("..", "..", "cartridges", "lang-go", "tools.mcp.json")
		mcpCfg, err := mcp.LoadToolsetConfig(repoMCPPath)
		if err != nil {
			t.Fatalf("LoadConfigFile(%s): %v", repoMCPPath, err)
		}
		if len(mcpCfg.Servers) != 1 || mcpCfg.Servers[0].ID != "companion_tools" {
			t.Fatalf("expected vendor-neutral server id companion_tools, got %+v", mcpCfg.Servers)
		}
		epGF, err := mcpCfg.Servers[0].ResolveEndpoint(dotEnv)
		if err != nil || epGF != gfSrv.URL+"/mcp" {
			t.Fatalf("ResolveEndpoint(GALTFORGE_BASE_URL) = %q, err=%v; want %q", epGF, err, gfSrv.URL+"/mcp")
		}
		if tok := mcpCfg.Servers[0].ResolveBearerToken(dotEnv); tok != "gf_live_companionsecret123456" {
			t.Fatalf("ResolveBearerToken(GALTFORGE_API_KEY) = %q", tok)
		}
		genericEnv := map[string]string{
			"GALT_MCP_TOOLS_BASE_URL": "http://127.0.0.1:18080/v1",
			"GALT_MCP_TOOLS_API_KEY":  "generic-mcp-token",
		}
		epGeneric, err := mcpCfg.Servers[0].ResolveEndpoint(genericEnv)
		if err != nil || epGeneric != "http://127.0.0.1:18080/mcp" {
			t.Fatalf("ResolveEndpoint(GALT_MCP_TOOLS_BASE_URL) = %q, err=%v", epGeneric, err)
		}

		// Verify both context pruner and training dataset scrubber redact gf_live_* / gf_test_* keys.
		sampleSecret := "Authorization: Bearer gf_live_companionsecret123456 and gf_test_stagingsecret987654"
		redactedCtx, nCtx := pruner.SanitizeContextText(sampleSecret)
		if nCtx < 2 || strings.Contains(redactedCtx, "gf_live_") || strings.Contains(redactedCtx, "gf_test_") {
			t.Fatalf("pruner.SanitizeContextText failed to scrub gf_* tokens: count=%d text=%q", nCtx, redactedCtx)
		}
		scrubbedTrain, nTrain := forge.ScrubSecrets(sampleSecret)
		if nTrain < 2 || strings.Contains(scrubbedTrain, "gf_live_") || strings.Contains(scrubbedTrain, "gf_test_") {
			t.Fatalf("forge.ScrubSecrets failed to scrub gf_* tokens: count=%d text=%q", nTrain, scrubbedTrain)
		}
	})

	t.Run("provider_rename_retires_removed_sqlite_provider_row", func(t *testing.T) {
		tmp := t.TempDir()
		cfgDir := filepath.Join(tmp, "cfg")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatalf("mkdir cfg: %v", err)
		}
		v1YAML := "version: 1\ndefaults:\n  primary_local: legacy_local\n  embed_provider: legacy_local\n  embed_model: nomic-embed-text\n  embed_dim: 4\nproviders:\n  - id: legacy_local\n    kind: local\n    tos_class: open_permissive\n    enabled: true\n    base_url: http://127.0.0.1:11434/v1\n    default_model: qwen3.5:9b\n"
		if err := os.WriteFile(filepath.Join(cfgDir, "providers.yaml"), []byte(v1YAML), 0o600); err != nil {
			t.Fatalf("write v1 providers.yaml: %v", err)
		}
		var out, errBuf bytes.Buffer
		app := &cli.App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgDir, "--no-seed"}); err != nil {
			t.Fatalf("init v1: %v", err)
		}
		v2YAML := strings.ReplaceAll(v1YAML, "legacy_local", "galtforge_local")
		if err := os.WriteFile(filepath.Join(cfgDir, "providers.yaml"), []byte(v2YAML), 0o600); err != nil {
			t.Fatalf("write v2 providers.yaml: %v", err)
		}
		if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgDir, "--no-seed"}); err != nil {
			t.Fatalf("init v2: %v", err)
		}
		out.Reset()
		if err := app.Run(context.Background(), []string{"providers", "list", "--config-dir", cfgDir}); err != nil {
			t.Fatalf("providers list: %v", err)
		}
		if strings.Contains(out.String(), "legacy_local") || !strings.Contains(out.String(), "galtforge_local") {
			t.Fatalf("expected retired legacy_local hidden and galtforge_local active, got:\n%s", out.String())
		}
	})

	// -------------------------------------------------------------------------
	// 5. Private-VPC GaltForge TLS Root CA Handshake (`pair-client.sh --include-ca-cert`):
	//    Verifies strict X.509 validation (zero InsecureSkipVerify) across
	//    /v1/chat/completions, /v1/embeddings, /v1/tokenizer, /v1/tokenize
	//    (`galt tokenize --verify-oracle`), and Streamable HTTP `/mcp` using
	//    `GALTFORGE_CA_CERT_FILE`, remote `GALTFORGE_CA_CERT_B64` fallback, and
	//    fail-closed `GALTFORGE_CA_CERT_SHA256` ASN.1 DER pinning.
	// -------------------------------------------------------------------------
	t.Run("private_vpc_companion_tls_ca_file_b64_and_sha256_pin", func(t *testing.T) {
		const bearerSecret = "gf_live_vpctlssecret987654321"

		mcpBackend := mcp.NewServer(mcp.ServerHandlers{
			ProvidersStatus: func(_ context.Context) (string, error) {
				return "galtforge_local: ACTIVE (verified-tls)", nil
			},
		})
		mcpHandler := mcpBackend.HTTPHandler()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+bearerSecret {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/mcp") {
				mcpHandler.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/tokenizer":
				_, _ = w.Write([]byte(`{"model":"qwen3.8:27b","resolved_model":"qwen3.8:27b","tokenizer_model":"gpt2","tokenizer_pre":"qwen2","vocab_size":4,"tokens":["<pad>","<bos>","<eos>","a"],"bos_token_id":1,"eos_token_id":2,"pad_token_id":0,"active_num_ctx":32768,"single_gpu_num_ctx":32768,"dual_gpu_num_ctx":98304,"native_context_length":131072}`))
			case "/v1/tokenize":
				_, _ = w.Write([]byte(`{"model":"qwen3.8:27b","count":1,"tokens":[3],"num_ctx":32768,"tokenizer_pre":"qwen2","tokenizer_type":"gpt2"}`))
			case "/v1/embeddings":
				_, _ = w.Write([]byte(`{"object":"list","model":"qwen3-embedding:0.6b","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2,0.3,0.4]}],"usage":{"prompt_tokens":4,"total_tokens":4}}`))
			case "/v1/chat/completions":
				_, _ = w.Write([]byte(`{"id":"chatcmpl-vpc","object":"chat.completion","model":"qwen3.8:27b","choices":[{"index":0,"message":{"role":"assistant","content":"Verified private-VPC TLS response"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17},"x_galtforge":{"resolved_model":"qwen3.8:27b","raw_mode":true}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer tlsSrv.Close()

		certDER := tlsSrv.Certificate().Raw
		derSum := sha256.Sum256(certDER)
		caSHA256 := hex.EncodeToString(derSum[:])
		caPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
		caPEMB64 := base64.StdEncoding.EncodeToString(caPEMBytes)

		tmp := t.TempDir()
		caFile := filepath.Join(tmp, "galtforge-ca.crt")
		if err := os.WriteFile(caFile, caPEMBytes, 0o644); err != nil {
			t.Fatalf("write galtforge-ca.crt: %v", err)
		}

		// 5a. Without CA trust configured, strict TLS verification MUST reject the private-VPC cert.
		untrustedEnvFile := filepath.Join(tmp, "untrusted.env")
		untrustedEnv := strings.Join([]string{
			"GALTFORGE_URL=" + tlsSrv.URL,
			"GALTFORGE_BASE_URL=" + tlsSrv.URL + "/v1",
			"GALTFORGE_API_KEY=" + bearerSecret,
			"GALTFORGE_EMBED_DIM=4",
		}, "\n") + "\n"
		if err := os.WriteFile(untrustedEnvFile, []byte(untrustedEnv), 0o600); err != nil {
			t.Fatalf("write untrusted.env: %v", err)
		}
		cfgUntrusted := filepath.Join(tmp, "cfg-untrusted")
		var out, errBuf bytes.Buffer
		app := &cli.App{Stdout: &out, Stderr: &errBuf}
		if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgUntrusted, "--env-file", untrustedEnvFile, "--no-seed"}); err != nil {
			t.Fatalf("init untrusted: %v", err)
		}
		if err := app.Run(context.Background(), []string{"tokenize", "--config-dir", cfgUntrusted, "--env-file", untrustedEnvFile, "--model", "qwen3.8:27b", "--verify-oracle", "a"}); err == nil || (!strings.Contains(strings.ToLower(err.Error()), "x509") && !strings.Contains(strings.ToLower(err.Error()), "certificate")) {
			t.Fatalf("expected untrusted self-signed TLS server to fail x509 certificate verification when no CA cert is configured, got: %v", err)
		}

		// 5b. With `pair-client.sh --include-ca-cert` output (including remote laptop fallback
		//     where GALTFORGE_CA_CERT_FILE points to an appliance-local path not on this host,
		//     falling back to GALTFORGE_CA_CERT_B64 + GALTFORGE_CA_CERT_SHA256 pin):
		pairedEnvFile := filepath.Join(tmp, "paired.env")
		pairedEnv := strings.Join([]string{
			"GALTFORGE_URL=" + tlsSrv.URL,
			"GALTFORGE_BASE_URL=" + tlsSrv.URL + "/v1",
			"GALTFORGE_MCP_URL=" + tlsSrv.URL + "/mcp",
			"GALTFORGE_API_KEY=" + bearerSecret,
			"GALTFORGE_MODEL_CODER=qwen3.8:27b",
			"GALTFORGE_EMBED_DIM=4",
			"GALTFORGE_CA_CERT_FILE=" + filepath.Join(tmp, "remote-ami-only-path", "galtforge-ca.crt"),
			"GALTFORGE_CA_CERT_SHA256=" + caSHA256,
			"GALTFORGE_CA_CERT_B64=" + caPEMB64,
		}, "\n") + "\n"
		if err := os.WriteFile(pairedEnvFile, []byte(pairedEnv), 0o600); err != nil {
			t.Fatalf("write paired.env: %v", err)
		}

		cfgPaired := filepath.Join(tmp, "cfg-paired")
		out.Reset()
		errBuf.Reset()
		if err := app.Run(context.Background(), []string{"init", "--config-dir", cfgPaired, "--env-file", pairedEnvFile, "--no-seed"}); err != nil {
			t.Fatalf("init paired: %v (stderr=%s)", err, errBuf.String())
		}

		// Verify OracleClient (/v1/tokenizer + /v1/tokenize) succeeds over verified TLS.
		out.Reset()
		errBuf.Reset()
		if err := app.Run(context.Background(), []string{"tokenize", "--config-dir", cfgPaired, "--env-file", pairedEnvFile, "--model", "qwen3.8:27b", "--verify-oracle", "a"}); err != nil {
			t.Fatalf("tokenize --verify-oracle over custom CA TLS failed: %v (stderr=%s)", err, errBuf.String())
		}
		if !strings.Contains(out.String(), "Oracle Tokens:  1 (delta=+0)") {
			t.Fatalf("unexpected tokenize --verify-oracle output:\n%s", out.String())
		}

		// Verify Registry TurnCompleter (/v1/chat/completions + /v1/tokenizer context probe)
		// and Streamable HTTP MCP (/mcp) both succeed over verified TLS (both via B64 fallback and local file).
		for _, envVariant := range []struct {
			name   string
			caPath string
		}{
			{name: "b64_fallback", caPath: filepath.Join(tmp, "remote-ami-only-path", "galtforge-ca.crt")},
			{name: "local_ca_file", caPath: caFile},
		} {
			t.Run(envVariant.name, func(t *testing.T) {
				dotEnv, err := providers.LoadDotEnv(pairedEnvFile)
				if err != nil {
					t.Fatalf("LoadDotEnv: %v", err)
				}
				dotEnv["GALTFORGE_CA_CERT_FILE"] = envVariant.caPath

				provCfg, err := providers.LoadConfigFile(filepath.Join(cfgPaired, "providers.yaml"))
				if err != nil {
					t.Fatalf("LoadConfigFile: %v", err)
				}
				reg, err := providers.NewRegistry(provCfg, providers.RegistryOptions{DotEnv: dotEnv})
				if err != nil {
					t.Fatalf("NewRegistry: %v", err)
				}
				tc, ok := reg.Completer("galtforge_local")
				if !ok {
					t.Fatal("missing galtforge_local completer")
				}
				resp, err := tc.CompleteTurn(context.Background(), providers.TurnRequest{
					Messages: []providers.Message{{Role: "user", Content: "hello"}},
				})
				if err != nil {
					t.Fatalf("CompleteTurn over custom CA TLS failed: %v", err)
				}
				if !strings.Contains(resp.Text, "Verified private-VPC TLS response") {
					t.Fatalf("unexpected CompleteTurn content: %q", resp.Text)
				}

				ts, err := mcp.ConnectToolset(context.Background(), &mcp.ToolsetConfig{
					Version: 1,
					Servers: []mcp.ServerSpec{
						{
							ID:             "companion_tools",
							Transport:      mcp.TransportStreamableHTTP,
							BearerTokenEnv: "GALTFORGE_API_KEY",
							AllowedTools:   []string{mcp.ToolProvidersStatus},
						},
					},
				}, mcp.ToolsetOptions{DotEnv: dotEnv})
				if err != nil {
					t.Fatalf("mcp.ConnectToolset over custom CA TLS failed: %v", err)
				}
				defer ts.Close()

				mcpOut, err := ts.CallTool(context.Background(), mcp.ToolProvidersStatus, `{}`)
				if err != nil {
					t.Fatalf("mcp.CallTool over custom CA TLS failed: %v", err)
				}
				if !strings.Contains(mcpOut, "verified-tls") {
					t.Fatalf("unexpected MCP tool output: %q", mcpOut)
				}
			})
		}

		// 5c. Mismatched GALTFORGE_CA_CERT_SHA256 pin MUST fail closed immediately.
		badPinEnv := map[string]string{
			"GALTFORGE_BASE_URL":       tlsSrv.URL + "/v1",
			"GALTFORGE_API_KEY":        bearerSecret,
			"GALTFORGE_CA_CERT_FILE":   caFile,
			"GALTFORGE_CA_CERT_SHA256": strings.Repeat("0", 64),
		}
		provCfg, err := providers.LoadConfigFile(filepath.Join(cfgPaired, "providers.yaml"))
		if err != nil {
			t.Fatalf("LoadConfigFile: %v", err)
		}
		if _, err := providers.NewRegistry(provCfg, providers.RegistryOptions{DotEnv: badPinEnv}); err == nil || !strings.Contains(err.Error(), "sha256 pin mismatch") {
			t.Fatalf("expected sha256 pin mismatch failure, got: %v", err)
		}

		// 5d. Explicit ca_cert_file in providers.yaml pointing to a missing file MUST fail closed
		//     even when GALTFORGE_CA_CERT_B64 is present in env.
		explicitCfg := *provCfg
		explicitProviders := append([]providers.ProviderSpec(nil), provCfg.Providers...)
		explicitProviders[0].CACertFile = filepath.Join(tmp, "missing-explicit-ca.crt")
		explicitCfg.Providers = explicitProviders
		dotEnvWithB64, _ := providers.LoadDotEnv(pairedEnvFile)
		if _, err := providers.NewRegistry(&explicitCfg, providers.RegistryOptions{DotEnv: dotEnvWithB64}); err == nil {
			t.Fatal("expected explicit missing ca_cert_file in providers.yaml to fail closed")
		}
	})
}
