package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/galtops/galt/internal/providers"
)

func TestCanonicalizeJSONSchema_KeyOrderAndNumericPrecision(t *testing.T) {
	t.Parallel()

	schemaA := []byte(`{
		"type": "object",
		"required": ["query", "limit"],
		"additionalProperties": false,
		"properties": {
			"query": {
				"type": "string",
				"minLength": 1,
				"description": "Search query"
			},
			"limit": {
				"maximum": 100,
				"minimum": 1,
				"default": 0,
				"type": "integer"
			},
			"cursor_id": {
				"minimum": 9007199254740993,
				"type": "integer"
			}
		}
	}`)

	// Identical semantics with completely shuffled map keys at every nesting level.
	schemaB := []byte(`{
		"properties": {
			"limit": {
				"type": "integer",
				"default": 0,
				"minimum": 1,
				"maximum": 100
			},
			"cursor_id": {
				"type": "integer",
				"minimum": 9007199254740993
			},
			"query": {
				"description": "Search query",
				"minLength": 1,
				"type": "string"
			}
		},
		"additionalProperties": false,
		"required": ["query", "limit"],
		"type": "object"
	}`)

	canonA, err := CanonicalizeJSONSchema(schemaA)
	if err != nil {
		t.Fatalf("CanonicalizeJSONSchema(A) unexpected error: %v", err)
	}
	canonB, err := CanonicalizeJSONSchema(schemaB)
	if err != nil {
		t.Fatalf("CanonicalizeJSONSchema(B) unexpected error: %v", err)
	}

	if !bytes.Equal(canonA, canonB) {
		t.Fatalf("canonical bytes mismatch:\nA: %s\nB: %s", canonA, canonB)
	}

	s := string(canonA)
	// Verify integer bounds did not turn into 0.0 / 1.0 floats and >2^53 int stayed exact.
	if !strings.Contains(s, `"default":0`) {
		t.Errorf("expected exact integer default:0, got %s", s)
	}
	if !strings.Contains(s, `"minimum":1`) {
		t.Errorf("expected exact integer minimum:1, got %s", s)
	}
	if strings.Contains(s, `1.0`) || strings.Contains(s, `0.0`) {
		t.Errorf("unexpected float formatting in canonical schema: %s", s)
	}
	if !strings.Contains(s, `"minimum":9007199254740993`) {
		t.Errorf("expected >53-bit integer precision preserved, got %s", s)
	}
	// Verify array order inside "required" is preserved (arrays are ordered in JSON Schema).
	if !strings.Contains(s, `"required":["query","limit"]`) {
		t.Errorf("expected required array element order preserved, got %s", s)
	}
}

func TestCanonicalizeJSONSchema_EmptyNullAndInvalid(t *testing.T) {
	t.Parallel()

	explicitDefault, err := CanonicalizeJSONSchema([]byte(`{"type":"object","properties":{}}`))
	if err != nil {
		t.Fatalf("CanonicalizeJSONSchema explicit default failed: %v", err)
	}

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{name: "nil", raw: nil},
		{name: "empty", raw: []byte{}},
		{name: "whitespace", raw: []byte("  \n\t ")},
		{name: "null", raw: []byte("null")},
	} {
		got, err := CanonicalizeJSONSchema(tc.raw)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if !bytes.Equal(got, explicitDefault) {
			t.Errorf("%s: got %s, want %s", tc.name, got, explicitDefault)
		}
	}

	for _, bad := range [][]byte{
		[]byte(`{"type":`),
		[]byte(`{"type":"object"} {"extra":true}`),
	} {
		if _, err := CanonicalizeJSONSchema(bad); err == nil {
			t.Errorf("expected error for malformed schema %q", string(bad))
		}
	}
}

func TestCanonicalizeTools_PrefixDeterminism(t *testing.T) {
	t.Parallel()

	toolsOrder1 := []providers.ToolDef{
		{
			Type: "",
			Function: providers.ToolFunctionDef{
				Name:        "zeta_validate",
				Description: "Validate code",
				Parameters:  json.RawMessage(`{"type":"object","properties":{"strict":{"type":"boolean"},"timeout":{"type":"integer","minimum":1}}}`),
			},
		},
		{
			Type: "custom",
			Function: providers.ToolFunctionDef{
				Name:        "alpha_search",
				Description: "Search workspace",
				Parameters:  nil,
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "mid_cidr",
				Description: "CIDR calculator",
				Parameters:  json.RawMessage(`{"properties":{"cidr":{"type":"string"}},"required":["cidr"],"type":"object"}`),
			},
		},
	}

	toolsOrder2 := []providers.ToolDef{
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "mid_cidr",
				Description: "CIDR calculator",
				Parameters:  json.RawMessage(`{"type":"object","required":["cidr"],"properties":{"cidr":{"type":"string"}}}`),
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "alpha_search",
				Description: "Search workspace",
				Parameters:  json.RawMessage(`{"type":"object","properties":{}}`),
			},
		},
		{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        "zeta_validate",
				Description: "Validate code",
				Parameters:  json.RawMessage(`{"properties":{"timeout":{"minimum":1,"type":"integer"},"strict":{"type":"boolean"}},"type":"object"}`),
			},
		},
	}

	canon1, err := CanonicalizeTools(toolsOrder1)
	if err != nil {
		t.Fatalf("CanonicalizeTools(1) error: %v", err)
	}
	canon2, err := CanonicalizeTools(toolsOrder2)
	if err != nil {
		t.Fatalf("CanonicalizeTools(2) error: %v", err)
	}

	// Ensure caller slice was not mutated in place.
	if toolsOrder1[0].Function.Name != "zeta_validate" {
		t.Fatalf("CanonicalizeTools mutated caller slice order")
	}

	gotNames := []string{canon1[0].Function.Name, canon1[1].Function.Name, canon1[2].Function.Name}
	wantNames := []string{"alpha_search", "mid_cidr", "zeta_validate"}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("tool order = %v, want %v", gotNames, wantNames)
	}
	for i, td := range canon1 {
		if td.Type != "function" {
			t.Errorf("canon1[%d].Type = %q, want \"function\"", i, td.Type)
		}
	}

	wire1, err := json.Marshal(canon1)
	if err != nil {
		t.Fatalf("marshal canon1: %v", err)
	}
	wire2, err := json.Marshal(canon2)
	if err != nil {
		t.Fatalf("marshal canon2: %v", err)
	}
	if !bytes.Equal(wire1, wire2) {
		t.Fatalf("marshaled tool prefix bytes differ:\n1: %s\n2: %s", wire1, wire2)
	}

	if _, err := CanonicalizeTools([]providers.ToolDef{{Function: providers.ToolFunctionDef{Name: "   "}}}); err == nil {
		t.Fatal("expected error for blank tool function name")
	}
}

func TestParseToolsetConfig_ValidationAndEnvIsolation(t *testing.T) {
	// Subtests modifying environment cannot use t.Parallel at top-level.
	t.Run("valid defaults and insightforge URL derivation", func(t *testing.T) {
		t.Setenv("INSIGHTFORGE_URL", "")
		t.Setenv("INSIGHTFORGE_MCP_URL", "")

		raw := []byte(`{
			"servers": [
				{
					"id": "insightforge",
					"transport": "streamable_http",
					"bearer_token_env": "INSIGHTFORGE_API_KEY",
					"allowed_tools": ["code_validate", "net_cidr"]
				},
				{
					"id": "local_linter",
					"transport": "stdio",
					"command": ["my-mcp-linter", "--stdio"],
					"env_passthrough": ["LINTER_CONFIG_DIR"],
					"allowed_tools": ["lint_file"]
				}
			]
		}`)

		cfg, err := ParseToolsetConfig(raw)
		if err != nil {
			t.Fatalf("ParseToolsetConfig failed: %v", err)
		}
		if cfg.Version != DefaultConfigVersion {
			t.Errorf("Version = %d, want %d", cfg.Version, DefaultConfigVersion)
		}
		if len(cfg.Servers) != 2 {
			t.Fatalf("len(Servers) = %d, want 2", len(cfg.Servers))
		}
		for _, srv := range cfg.Servers {
			if srv.TimeoutSeconds != DefaultTimeoutSeconds {
				t.Errorf("server %q TimeoutSeconds = %d, want %d", srv.ID, srv.TimeoutSeconds, DefaultTimeoutSeconds)
			}
			if srv.MaxOutputBytes != DefaultMaxOutputBytes {
				t.Errorf("server %q MaxOutputBytes = %d, want %d", srv.ID, srv.MaxOutputBytes, DefaultMaxOutputBytes)
			}
		}

		dotEnv := map[string]string{
			"INSIGHTFORGE_URL":     "https://galtforge.example.com/",
			"INSIGHTFORGE_API_KEY": "fb_live_secret",
		}
		endpoint, err := cfg.Servers[0].ResolveEndpoint(dotEnv)
		if err != nil {
			t.Fatalf("ResolveEndpoint failed: %v", err)
		}
		if endpoint != "https://galtforge.example.com/mcp" {
			t.Errorf("endpoint = %q, want %q", endpoint, "https://galtforge.example.com/mcp")
		}
		if tok := cfg.Servers[0].ResolveBearerToken(dotEnv); tok != "fb_live_secret" {
			t.Errorf("ResolveBearerToken = %q, want %q", tok, "fb_live_secret")
		}

		// When INSIGHTFORGE_MCP_URL and INSIGHTFORGE_URL are both unset,
		// ResolveEndpoint must derive /mcp from INSIGHTFORGE_BASE_URL (stripping /v1).
		for _, baseCase := range []struct {
			base string
			want string
		}{
			{base: "https://galtforge.example.com/v1", want: "https://galtforge.example.com/mcp"},
			{base: "https://galtforge.example.com/v1/", want: "https://galtforge.example.com/mcp"},
			{base: "http://127.0.0.1:8080/mcp", want: "http://127.0.0.1:8080/mcp"},
		} {
			spec := ServerSpec{
				ID:           "insightforge",
				Transport:    TransportStreamableHTTP,
				URLEnv:       "INSIGHTFORGE_MCP_URL",
				AllowedTools: []string{"code_validate"},
			}
			gotEP, epErr := spec.ResolveEndpoint(map[string]string{
				"INSIGHTFORGE_BASE_URL": baseCase.base,
			})
			if epErr != nil {
				t.Fatalf("ResolveEndpoint(INSIGHTFORGE_BASE_URL=%q) error: %v", baseCase.base, epErr)
			}
			if gotEP != baseCase.want {
				t.Errorf("ResolveEndpoint(INSIGHTFORGE_BASE_URL=%q) = %q, want %q", baseCase.base, gotEP, baseCase.want)
			}
		}
	})

	t.Run("rejects unknown fields", func(t *testing.T) {
		raw := []byte(`{
			"version": 1,
			"unexpected_field": true,
			"servers": []
		}`)
		if _, err := ParseToolsetConfig(raw); err == nil {
			t.Fatal("expected unknown field error, got nil")
		}
	})

	t.Run("rejects empty allowed_tools", func(t *testing.T) {
		raw := []byte(`{
			"version": 1,
			"servers": [
				{
					"id": "unbounded",
					"transport": "http",
					"url": "http://127.0.0.1:9000/mcp",
					"allowed_tools": []
				}
			]
		}`)
		if _, err := ParseToolsetConfig(raw); err == nil || !strings.Contains(err.Error(), "allowed_tools") {
			t.Fatalf("expected allowed_tools validation error, got: %v", err)
		}
	})

	t.Run("rejects invalid env_passthrough KEY=VALUE literal", func(t *testing.T) {
		raw := []byte(`{
			"version": 1,
			"servers": [
				{
					"id": "bad_env",
					"transport": "stdio",
					"command": ["tool"],
					"env_passthrough": ["SECRET=inline_leak"],
					"allowed_tools": ["ping"]
				}
			]
		}`)
		if _, err := ParseToolsetConfig(raw); err == nil {
			t.Fatal("expected error for KEY=VALUE in env_passthrough")
		}
	})

	t.Run("stdio env passthrough isolation", func(t *testing.T) {
		t.Setenv("SUPER_SECRET_API_KEY", "never-leak-this")
		t.Setenv("AWS_SECRET_ACCESS_KEY", "never-leak-aws")
		t.Setenv("EXPLICIT_SAFE_VAR", "passed-from-env")

		spec := ServerSpec{
			ID:             "isolated_stdio",
			Transport:      TransportStdio,
			Command:        []string{"mcp-tool"},
			EnvPassthrough: []string{"EXPLICIT_SAFE_VAR", "DOTENV_ALLOWED_VAR"},
			AllowedTools:   []string{"check"},
		}
		dotEnv := map[string]string{
			"INSIGHTFORGE_API_KEY": "never-leak-dotenv",
			"DOTENV_ALLOWED_VAR":   "passed-from-dotenv",
		}

		childEnv := spec.BuildStdioEnv(dotEnv)
		if childEnv == nil {
			t.Fatal("BuildStdioEnv must return non-nil slice so os/exec does not inherit os.Environ()")
		}

		envMap := make(map[string]string, len(childEnv))
		for _, kv := range childEnv {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				t.Fatalf("malformed env entry %q", kv)
			}
			envMap[k] = v
		}

		for _, forbidden := range []string{"SUPER_SECRET_API_KEY", "AWS_SECRET_ACCESS_KEY", "INSIGHTFORGE_API_KEY"} {
			if val, leaked := envMap[forbidden]; leaked {
				t.Fatalf("secret %s leaked into stdio env with value %q", forbidden, val)
			}
		}
		if got := envMap["EXPLICIT_SAFE_VAR"]; got != "passed-from-env" {
			t.Errorf("EXPLICIT_SAFE_VAR = %q, want %q", got, "passed-from-env")
		}
		if got := envMap["DOTENV_ALLOWED_VAR"]; got != "passed-from-dotenv" {
			t.Errorf("DOTENV_ALLOWED_VAR = %q, want %q", got, "passed-from-dotenv")
		}
		for k := range envMap {
			if k != "PATH" && k != "HOME" && k != "TMPDIR" && k != "EXPLICIT_SAFE_VAR" && k != "DOTENV_ALLOWED_VAR" {
				t.Errorf("unexpected extra variable %q in isolated stdio env", k)
			}
		}
	})
}

func TestToolsetStreamableHTTP_EndToEnd(t *testing.T) {
	const expectedToken = "fb_test_bearer_998877"

	var (
		authCheckedRequests atomic.Int64
		specialistCalled    atomic.Bool
		searchMode          atomic.Int32 // 0 = normal, 1 = oversized UTF-8, 2 = remote tool error
	)

	galtServer := NewServer(ServerHandlers{
		CacheSearch: func(_ context.Context, query string, capabilityTag string, limit int) (string, error) {
			switch searchMode.Load() {
			case 1:
				// Build multi-byte UTF-8 text ("🔥" is 4 bytes, "世界" is 6 bytes) that
				// straddles the 30-byte MaxOutputBytes boundary (bytes 28..32 are a 4-byte '🔥').
				return strings.Repeat("a", 27) + "🔥世界-trailing-overflow", nil
			case 2:
				return "", errors.New("sqlite store temporarily locked")
			default:
				return fmt.Sprintf("hit: query=%s tag=%s limit=%d", query, capabilityTag, limit), nil
			}
		},
		PruneContext: func(_ context.Context, workDir string, prompt string, budgetTokens int) (string, error) {
			return fmt.Sprintf("pruned:%s:%s:%d", workDir, prompt, budgetTokens), nil
		},
		RunSpecialist: func(_ context.Context, _ string, _ string, _ string, _ bool, _ string) (string, error) {
			specialistCalled.Store(true)
			return "should-never-be-called", nil
		},
		ProvidersStatus: func(_ context.Context) (string, error) {
			return "insightforge_local: ACTIVE", nil
		},
	})

	// Wrap Galt's MCP HTTP handler in strict Bearer token verification middleware.
	mcpHandler := galtServer.HTTPHandler()
	authedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authCheckedRequests.Add(1)
		const prefix = "Bearer "
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, prefix) || strings.TrimPrefix(auth, prefix) != expectedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	})

	httpSrv := httptest.NewServer(authedHandler)
	defer httpSrv.Close()

	ctx := context.Background()

	// 1. Verify wrong/missing Bearer token is rejected by middleware.
	badCfg := &ToolsetConfig{
		Version: 1,
		Servers: []ServerSpec{
			{
				ID:             "galt_loopback",
				Transport:      TransportStreamableHTTP,
				URL:            httpSrv.URL,
				BearerTokenEnv: "TEST_GALT_BEARER",
				AllowedTools:   []string{ToolCacheSearch},
			},
		},
	}
	if _, err := ConnectToolset(ctx, badCfg, ToolsetOptions{
		DotEnv: map[string]string{"TEST_GALT_BEARER": "wrong-token"},
	}); err == nil {
		t.Fatal("expected ConnectToolset with invalid Bearer token to fail")
	}

	// 2. Connect with valid Bearer token and allowlist ONLY 2 of the 4 server tools
	// (deliberately listed in reverse alphabetical order to prove canonical sorting).
	const maxBytes = 30
	cfg := &ToolsetConfig{
		Version: 1,
		Servers: []ServerSpec{
			{
				ID:             "galt_loopback",
				Transport:      TransportStreamableHTTP,
				URL:            httpSrv.URL,
				BearerTokenEnv: "TEST_GALT_BEARER",
				AllowedTools:   []string{ToolProvidersStatus, ToolCacheSearch},
				TimeoutSeconds: 10,
				MaxOutputBytes: maxBytes,
			},
		},
	}

	toolset, err := ConnectToolset(ctx, cfg, ToolsetOptions{
		DotEnv: map[string]string{"TEST_GALT_BEARER": expectedToken},
	})
	if err != nil {
		t.Fatalf("ConnectToolset failed: %v", err)
	}
	defer func() {
		if cErr := toolset.Close(); cErr != nil {
			t.Errorf("Toolset.Close() unexpected error: %v", cErr)
		}
	}()

	if authCheckedRequests.Load() == 0 {
		t.Fatal("expected Bearer auth middleware to inspect HTTP requests")
	}

	// 3. Assert ToolDefs contains ONLY the 2 allowlisted tools in canonical sorted order.
	defs := toolset.ToolDefs()
	if len(defs) != 2 {
		t.Fatalf("len(ToolDefs()) = %d, want 2", len(defs))
	}
	gotToolNames := []string{defs[0].Function.Name, defs[1].Function.Name}
	wantToolNames := []string{ToolCacheSearch, ToolProvidersStatus}
	if !slices.Equal(gotToolNames, wantToolNames) {
		t.Fatalf("ToolDefs names = %v, want %v", gotToolNames, wantToolNames)
	}
	for _, d := range defs {
		canonCheck, err := CanonicalizeJSONSchema(d.Function.Parameters)
		if err != nil {
			t.Fatalf("CanonicalizeJSONSchema(%s): %v", d.Function.Name, err)
		}
		if !bytes.Equal(d.Function.Parameters, canonCheck) {
			t.Errorf("tool %q Parameters not canonical:\ngot:  %s\nwant: %s", d.Function.Name, d.Function.Parameters, canonCheck)
		}
	}

	if !toolset.HasTool(ToolCacheSearch) || !toolset.HasTool(ToolProvidersStatus) {
		t.Fatal("expected HasTool=true for allowlisted tools")
	}
	if toolset.HasTool(ToolRunSpecialist) || toolset.HasTool(ToolPruneContext) {
		t.Fatal("expected HasTool=false for non-allowlisted server tools")
	}

	// 4. Assert calling allowlisted galt_cache_search and galt_providers_status succeeds.
	out, err := toolset.CallTool(ctx, ToolCacheSearch, `{"query":"wal","capability_tag":"lang:go","limit":3}`)
	if err != nil {
		t.Fatalf("CallTool(galt_cache_search) error: %v", err)
	}
	wantOut := "hit: query=wal tag=lang:go limit=3"
	// Note: maxBytes=30 truncates 34-byte wantOut cleanly at 30 ASCII bytes!
	if out != wantOut[:maxBytes] {
		t.Errorf("CallTool(galt_cache_search) = %q, want %q", out, wantOut[:maxBytes])
	}

	statusOut, err := toolset.CallTool(ctx, ToolProvidersStatus, `{}`)
	if err != nil {
		t.Fatalf("CallTool(galt_providers_status) error: %v", err)
	}
	if statusOut != "insightforge_local: ACTIVE" {
		t.Errorf("CallTool(galt_providers_status) = %q, want %q", statusOut, "insightforge_local: ACTIVE")
	}

	// 5. Assert output > MaxOutputBytes truncates strictly on a valid UTF-8 rune boundary.
	// 27 'a' bytes + 4-byte '🔥' (bytes 27..31) straddles maxBytes=30 -> must cut at 27 bytes!
	searchMode.Store(1)
	truncOut, err := toolset.CallTool(ctx, ToolCacheSearch, `{"query":"utf8"}`)
	if err != nil {
		t.Fatalf("CallTool(utf8 truncation) error: %v", err)
	}
	if len(truncOut) > maxBytes {
		t.Fatalf("len(truncOut) = %d exceeds maxBytes %d", len(truncOut), maxBytes)
	}
	if !utf8.ValidString(truncOut) {
		t.Fatalf("truncated output is invalid UTF-8: %x", []byte(truncOut))
	}
	if len(truncOut) != 27 || truncOut != strings.Repeat("a", 27) {
		t.Errorf("truncOut = %q (len=%d), want 27 'a' bytes without split 4-byte rune", truncOut, len(truncOut))
	}

	// 6. Assert remote tool IsError surfaces cleanly via ErrRemoteToolError.
	searchMode.Store(2)
	errText, err := toolset.CallTool(ctx, ToolCacheSearch, `{"query":"err"}`)
	if !errors.Is(err, ErrRemoteToolError) {
		t.Fatalf("expected ErrRemoteToolError, got err=%v text=%q", err, errText)
	}
	if !utf8.ValidString(errText) || len(errText) > maxBytes {
		t.Errorf("error text violated UTF-8 or MaxOutputBytes: %q (len=%d)", errText, len(errText))
	}

	// 7. Assert calling non-allowlisted galt_run_specialist fails closed with ErrToolNotAllowed.
	_, err = toolset.CallTool(ctx, ToolRunSpecialist, `{"capability_tag":"lang:go","prompt":"boom"}`)
	if !errors.Is(err, ErrToolNotAllowed) {
		t.Fatalf("CallTool(non-allowlisted) err = %v, want ErrToolNotAllowed", err)
	}
	if specialistCalled.Load() {
		t.Fatal("non-allowlisted tool galt_run_specialist must NEVER reach the upstream server")
	}

	// 8. Verify LoadToolsetConfig from disk + remaining server tools (galt_prune_context, galt_run_specialist)
	// when explicitly allowlisted, plus duplicate tool collision rejection across servers.
	manifestPath := filepath.Join(t.TempDir(), "tools.mcp.json")
	manifestJSON := fmt.Sprintf(`{
		"version": 1,
		"servers": [
			{
				"id": "galt_full",
				"transport": "http",
				"url": %q,
				"bearer_token_env": "TEST_GALT_BEARER",
				"allowed_tools": [%q, %q]
			}
		]
	}`, httpSrv.URL, ToolPruneContext, ToolRunSpecialist)
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatalf("write temp tools.mcp.json: %v", err)
	}
	loadedCfg, err := LoadToolsetConfig(manifestPath)
	if err != nil {
		t.Fatalf("LoadToolsetConfig failed: %v", err)
	}
	fullToolset, err := NewToolset(ctx, loadedCfg, ToolsetOptions{
		DotEnv: map[string]string{"TEST_GALT_BEARER": expectedToken},
	})
	if err != nil {
		t.Fatalf("NewToolset(full) failed: %v", err)
	}
	defer fullToolset.Close()

	pruneOut, err := fullToolset.CallTool(ctx, ToolPruneContext, `{"work_dir":"/repo","prompt":"fix race","budget_tokens":4096}`)
	if err != nil {
		t.Fatalf("CallTool(galt_prune_context) failed: %v", err)
	}
	if pruneOut != "pruned:/repo:fix race:4096" {
		t.Errorf("pruneOut = %q, want %q", pruneOut, "pruned:/repo:fix race:4096")
	}

	specOut, err := fullToolset.CallTool(ctx, ToolRunSpecialist, `{"capability_tag":"lang:go","prompt":"audit","work_dir":"/repo","verify":true,"tier":"local"}`)
	if err != nil {
		t.Fatalf("CallTool(galt_run_specialist) failed: %v", err)
	}
	if specOut != "should-never-be-called" || !specialistCalled.Load() {
		t.Errorf("expected allowlisted galt_run_specialist to invoke handler, got %q", specOut)
	}

	collisionCfg := &ToolsetConfig{
		Version: 1,
		Servers: []ServerSpec{
			{
				ID:             "srv_a",
				Transport:      TransportStreamableHTTP,
				URL:            httpSrv.URL,
				BearerTokenEnv: "TEST_GALT_BEARER",
				AllowedTools:   []string{ToolProvidersStatus},
			},
			{
				ID:             "srv_b",
				Transport:      TransportStreamableHTTP,
				URL:            httpSrv.URL,
				BearerTokenEnv: "TEST_GALT_BEARER",
				AllowedTools:   []string{ToolProvidersStatus},
			},
		},
	}
	if _, err := ConnectToolset(ctx, collisionCfg, ToolsetOptions{
		DotEnv: map[string]string{"TEST_GALT_BEARER": expectedToken},
	}); err == nil || !strings.Contains(err.Error(), "duplicate allowlisted tool") {
		t.Fatalf("expected duplicate allowlisted tool collision error, got: %v", err)
	}
}

func TestToolset_PerServerTimeoutEnforcement(t *testing.T) {
	t.Parallel()

	unblockServer := make(chan struct{})

	slowServer := NewServer(ServerHandlers{
		ProvidersStatus: func(ctx context.Context) (string, error) {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-unblockServer:
				return "unblocked", nil
			}
		},
	})
	httpSrv := httptest.NewServer(slowServer.HTTPHandler())
	defer httpSrv.Close()

	cfg := &ToolsetConfig{
		Version: 1,
		Servers: []ServerSpec{
			{
				ID:             "slow_srv",
				Transport:      TransportStreamableHTTP,
				URL:            httpSrv.URL,
				AllowedTools:   []string{ToolProvidersStatus},
				TimeoutSeconds: 1,
			},
		},
	}
	toolset, err := ConnectToolset(context.Background(), cfg, ToolsetOptions{})
	if err != nil {
		close(unblockServer)
		t.Fatalf("ConnectToolset(slow) failed: %v", err)
	}
	defer toolset.Close()
	defer close(unblockServer)

	if _, err := toolset.CallTool(context.Background(), ToolProvidersStatus, `{}`); err == nil {
		t.Fatal("expected CallTool to time out after 1s")
	}
}

// TestHelperStdioMCPServer runs inside a child test subprocess when
// GO_WANT_HELPER_MCP_SERVER=1 to exercise ServeStdio + CommandTransport end-to-end.
func TestHelperStdioMCPServer(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_MCP_SERVER") != "1" {
		return
	}
	srv := NewServer(ServerHandlers{
		ProvidersStatus: func(_ context.Context) (string, error) {
			leaked := os.Getenv("PARENT_SECRET_SHOULD_NOT_LEAK")
			allowed := os.Getenv("CHILD_ALLOWED_TOKEN")
			return fmt.Sprintf("leaked=%q allowed=%q", leaked, allowed), nil
		},
	})
	_ = srv.ServeStdio(context.Background())
	os.Exit(0)
}

func TestToolsetStdio_ServeStdioAndProcessEnvIsolation(t *testing.T) {
	t.Setenv("PARENT_SECRET_SHOULD_NOT_LEAK", "top-secret-parent-key")
	t.Setenv("GO_WANT_HELPER_MCP_SERVER", "1")
	t.Setenv("CHILD_ALLOWED_TOKEN", "explicit-ok")

	cfg := &ToolsetConfig{
		Version: 1,
		Servers: []ServerSpec{
			{
				ID:             "stdio_self",
				Transport:      TransportStdio,
				Command:        []string{os.Args[0], "-test.run=^TestHelperStdioMCPServer$"},
				EnvPassthrough: []string{"GO_WANT_HELPER_MCP_SERVER", "CHILD_ALLOWED_TOKEN"},
				AllowedTools:   []string{ToolProvidersStatus},
				TimeoutSeconds: 10,
			},
		},
	}

	ctx := context.Background()
	toolset, err := ConnectToolset(ctx, cfg, ToolsetOptions{})
	if err != nil {
		t.Fatalf("ConnectToolset(stdio) failed: %v", err)
	}
	defer func() {
		if cErr := toolset.Close(); cErr != nil {
			t.Errorf("Toolset.Close(stdio) unexpected error: %v", cErr)
		}
	}()

	got, err := toolset.CallTool(ctx, ToolProvidersStatus, "")
	if err != nil {
		t.Fatalf("CallTool(stdio) failed: %v", err)
	}
	want := `leaked="" allowed="explicit-ok"`
	if got != want {
		t.Fatalf("stdio child env report = %q, want %q", got, want)
	}
}
