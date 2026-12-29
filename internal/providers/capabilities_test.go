package providers_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

func TestVendorAgnosticOSSBackendCapabilitiesAndNoHeaderLeak(t *testing.T) {
	ctx := context.Background()

	var sawInsightForgeHeader bool
	ossSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if len(k) >= 15 && (k[:15] == "X-Insightforge-" || k[:15] == "X-InsightForge-") {
				sawInsightForgeHeader = true
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "cmpl-oss-1",
			"model": "qwen3.5:9b",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": "ok"},
			}},
			"usage": map[string]any{"prompt_tokens": 12, "completion_tokens": 2},
		})
	}))
	defer ossSrv.Close()

	boolTrue := true
	cfg := &providers.FileConfig{
		Version: 1,
		Defaults: providers.DefaultsConfig{
			PrimaryLocal:  "ollama_local",
			EmbedProvider: "ollama_local",
			EmbedModel:    "nomic-embed-text",
			EmbedDim:      768,
		},
		Providers: []providers.ProviderSpec{
			{
				ID:           "ollama_local",
				Kind:         provenance.KindLocal,
				Backend:      "ollama",
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      ossSrv.URL + "/v1",
				DefaultModel: "qwen3.5:9b",
				EmbedModel:   "nomic-embed-text",
			},
			{
				ID:           "vllm_local",
				Kind:         provenance.KindLocal,
				Backend:      "vllm",
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      ossSrv.URL + "/v1",
				DefaultModel: "Qwen/Qwen2.5-Coder-14B",
			},
			{
				ID:           "llama_cpp_local",
				Kind:         provenance.KindLocal,
				Backend:      "llama_cpp",
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      ossSrv.URL + "/v1",
				DefaultModel: "qwen3.5-9b",
			},
			{
				ID:           "custom_gateway",
				Kind:         provenance.KindLocal,
				Backend:      "litellm",
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      true,
				BaseURL:      ossSrv.URL + "/v1",
				DefaultModel: "qwen3.5:9b",
				Capabilities: &providers.ProviderCapabilities{
					Images: &boolTrue,
				},
			},
			{
				ID:           "insightforge_local",
				Kind:         provenance.KindLocal,
				Backend:      "insightforge",
				TOSClass:     provenance.TOSOpenPermissive,
				Enabled:      false,
				BaseURL:      "https://galtforge.example.com/v1",
				DefaultModel: "qwen3.8:27b",
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	reg, err := providers.NewRegistry(cfg, providers.RegistryOptions{})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// 1. Ollama / vLLM / llama.cpp must NOT advertise non-standard remote diagram,
	//    vision_digest, or runtime_capacity endpoints (using built-in Galt fallbacks cleanly).
	for _, id := range []string{"ollama_local", "vllm_local", "llama_cpp_local"} {
		if _, ok := reg.DiagramRenderer(id); ok {
			t.Fatalf("%s must not expose remote DiagramRenderer without capability", id)
		}
		if _, ok := reg.RuntimeCapacityProber(id); ok {
			t.Fatalf("%s must not expose RuntimeCapacityProber without capability", id)
		}
		if _, ok := reg.VisionDigester(id); ok {
			t.Fatalf("%s must not expose VisionDigester without capability", id)
		}
	}

	// 2. llama.cpp enables LoRA hot-swap capability; custom_gateway with `capabilities.images: true`
	//    becomes the DefaultImageGenerator even without vendor-specific naming!
	llamaSpec, _ := reg.Spec("llama_cpp_local")
	if !llamaSpec.ResolvedCapabilities().LoRAAdapters {
		t.Fatal("expected llama_cpp backend to enable LoRAAdapters capability")
	}
	_, imgProvID, hasImg := reg.DefaultImageGenerator(ctx)
	if !hasImg || imgProvID != "custom_gateway" {
		t.Fatalf("DefaultImageGenerator = (%q, %v), want (\"custom_gateway\", true)", imgProvID, hasImg)
	}

	// 3. InsightForge profile enables the full guaranteed feature matrix.
	ifSpec, _ := reg.Spec("insightforge_local")
	ifCaps := ifSpec.ResolvedCapabilities()
	if !ifCaps.ChatCompletions || !ifCaps.Embeddings || !ifCaps.Images || !ifCaps.TokenizeOracle || !ifCaps.VisionDigest || !ifCaps.RemoteDiagrams || !ifCaps.RuntimeCapacity || !ifCaps.DualGPULease {
		t.Fatalf("expected insightforge backend to enable 100%% of capabilities, got %+v", ifCaps)
	}

	// 4. Sending RawPrefix: true to Ollama/vLLM must NOT leak X-InsightForge-* headers!
	comp, _ := reg.Completer("ollama_local")
	if _, err := comp.CompleteTurn(ctx, providers.TurnRequest{
		Messages:  []providers.Message{{Role: "user", Content: "ping"}},
		RawPrefix: true,
		AutoLease: true,
	}); err != nil {
		t.Fatalf("Ollama CompleteTurn: %v", err)
	}
	if sawInsightForgeHeader {
		t.Fatal("vendor header leak: Ollama request received X-InsightForge-* header!")
	}
}
