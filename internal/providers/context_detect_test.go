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

func TestDetectModelContextAcrossBackends(t *testing.T) {
	ctx := context.Background()

	t.Run("insightforge_single_and_dual_gpu", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/tokenizer" {
				http.NotFound(w, r)
				return
			}
			m := r.URL.Query().Get("model")
			w.Header().Set("Content-Type", "application/json")
			switch m {
			case "qwen3.6:35b":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model":                 "qwen3.6:35b",
					"resolved_model":        "qwen3.6:35b",
					"active_num_ctx":        24576,
					"single_gpu_num_ctx":    24576,
					"dual_gpu_num_ctx":      98304,
					"dual_gpu_only":         true,
					"native_context_length": 262144,
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"model":                 m,
					"resolved_model":        m,
					"active_num_ctx":        24576,
					"single_gpu_num_ctx":    24576,
					"dual_gpu_num_ctx":      65536,
					"dual_gpu_only":         false,
					"native_context_length": 262144,
				})
			}
		}))
		defer srv.Close()

		cli, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:           "insightforge_local",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      srv.URL + "/v1",
			DefaultModel: "qwen3.8:27b",
		})
		if err != nil {
			t.Fatal(err)
		}

		info1, err := cli.DetectModelContext(ctx, "qwen3.8:27b")
		if err != nil {
			t.Fatal(err)
		}
		if info1.EffectiveContextTokens != 24576 || info1.DualGPUActive || info1.Source != "insightforge:/v1/tokenizer" {
			t.Fatalf("unexpected single-GPU info: %+v", info1)
		}

		info2, err := cli.DetectModelContext(ctx, "qwen3.6:35b")
		if err != nil {
			t.Fatal(err)
		}
		if info2.EffectiveContextTokens != 98304 || !info2.DualGPUActive || info2.NativeContextTokens != 262144 {
			t.Fatalf("expected dual_gpu_only model to report 98304 effective ctx, got %+v", info2)
		}
	})

	t.Run("vllm_and_openrouter_v1_models", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/models" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"id": "Qwen/Qwen3-72B-Instruct", "max_model_len": 131072},
					{"id": "deepseek/deepseek-chat", "context_length": 163840, "top_provider": map[string]any{"context_length": 163840}},
				},
			})
		}))
		defer srv.Close()

		vllm, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:           "vllm_cluster",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      srv.URL + "/v1",
			DefaultModel: "Qwen/Qwen3-72B-Instruct",
		})
		if err != nil {
			t.Fatal(err)
		}
		info, err := vllm.DetectModelContext(ctx, "Qwen/Qwen3-72B-Instruct")
		if err != nil {
			t.Fatal(err)
		}
		if info.EffectiveContextTokens != 131072 || info.Source != "openai:/v1/models" {
			t.Fatalf("expected vLLM max_model_len=131072, got %+v", info)
		}

		metered, err := providers.NewMeteredOpenAIClient(providers.MeteredOpenAIConfig{
			ID:            "openrouter",
			Enabled:       true,
			BaseURL:       srv.URL + "/v1",
			APIKey:        "test-key",
			DefaultModel:  "deepseek/deepseek-chat",
			MonthlyCapUSD: 10,
		})
		if err != nil {
			t.Fatal(err)
		}
		mInfo, err := metered.DetectModelContext(ctx, "deepseek/deepseek-chat")
		if err != nil {
			t.Fatal(err)
		}
		if mInfo.EffectiveContextTokens != 163840 {
			t.Fatalf("expected OpenRouter context_length=163840, got %+v", mInfo)
		}
	})

	t.Run("llama_server_props", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/props" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"default_generation_settings": map[string]any{"n_ctx": 49152},
			})
		}))
		defer srv.Close()

		cli, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:           "llama_cpp",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      srv.URL + "/v1",
			DefaultModel: "custom.gguf",
		})
		if err != nil {
			t.Fatal(err)
		}
		info, err := cli.DetectModelContext(ctx, "custom.gguf")
		if err != nil {
			t.Fatal(err)
		}
		if info.EffectiveContextTokens != 49152 || info.Source != "llama-server:/props" {
			t.Fatalf("expected llama-server /props n_ctx=49152, got %+v", info)
		}
	})

	t.Run("ollama_api_show", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/show" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"parameters": "temperature 0.2\nnum_ctx 32768\n",
				"model_info": map[string]any{"qwen3.context_length": 131072},
			})
		}))
		defer srv.Close()

		cli, err := providers.NewOpenAICompatClient(providers.OpenAICompatConfig{
			ID:           "ollama_local",
			Kind:         provenance.KindLocal,
			TOSClass:     provenance.TOSOpenPermissive,
			Enabled:      true,
			BaseURL:      srv.URL + "/v1",
			DefaultModel: "qwen3:32b",
		})
		if err != nil {
			t.Fatal(err)
		}
		info, err := cli.DetectModelContext(ctx, "qwen3:32b")
		if err != nil {
			t.Fatal(err)
		}
		if info.EffectiveContextTokens != 32768 || info.NativeContextTokens != 131072 || info.Source != "ollama:/api/show(num_ctx)" {
			t.Fatalf("expected Ollama num_ctx=32768 / native=131072, got %+v", info)
		}
	})
}
