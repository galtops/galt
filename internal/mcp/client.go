package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/providers"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxListPages = 64
)

var (
	// ErrToolNotAllowed is returned when a caller or model attempts to invoke
	// a tool name outside the Cartridge's configured allowed_tools set.
	ErrToolNotAllowed = errors.New("mcp: tool is not in cartridge allowlist")

	// ErrRemoteToolError is returned when an upstream MCP server sets IsError=true
	// on a CallToolResult.
	ErrRemoteToolError = errors.New("mcp: remote tool execution error")
)

// ToolsetOptions configures runtime environment resolution and transport overrides
// when connecting a Cartridge's MCP Toolset.
type ToolsetOptions struct {
	// DotEnv holds optional parsed .env key-value pairs for resolving url_env,
	// INSIGHTFORGE_URL, bearer_token_env, and explicit env_passthrough keys.
	DotEnv map[string]string

	// HTTPClient optionally supplies a base HTTP client for Streamable HTTP servers.
	// It is shallow-copied before wrapping its Transport for Bearer auth injection.
	HTTPClient *http.Client

	// WorkDir optionally sets the working directory for stdio child processes.
	WorkDir string
}

type toolRoute struct {
	serverID       string
	session        *mcpsdk.ClientSession
	remoteToolName string
	timeout        time.Duration
	maxOutputBytes int
}

// Toolset manages active MCP client sessions for a Cartridge, enforces strict
// allowlists, timeouts, and UTF-8-safe output byte caps, and exposes canonicalized
// OpenAI-compatible ToolDefs for KV-cache-deterministic TurnCompleter loops.
type Toolset struct {
	sessions []*mcpsdk.ClientSession
	routes   map[string]toolRoute
	toolDefs []providers.ToolDef

	closeOnce sync.Once
	closeErr  error
}

// NewToolset connects to every MCP server configured in cfg, discovers and filters
// tools against each server's AllowedTools list, canonicalizes all JSON Schemas,
// and returns a ready-to-use Toolset.
func NewToolset(ctx context.Context, cfg *ToolsetConfig, opts ToolsetOptions) (*Toolset, error) {
	return ConnectToolset(ctx, cfg, opts)
}

// ConnectToolset connects to every MCP server configured in cfg, discovers and
// filters tools against each server's AllowedTools list, canonicalizes all JSON
// Schemas, and returns a ready-to-use Toolset.
func ConnectToolset(ctx context.Context, cfg *ToolsetConfig, opts ToolsetOptions) (*Toolset, error) {
	if cfg == nil {
		return nil, errors.New("mcp toolset: nil config")
	}
	// Work on a cloned config so Validate's default normalization does not mutate
	// a struct shared concurrently across goroutines.
	cfgCopy := ToolsetConfig{
		Version: cfg.Version,
		Servers: slices.Clone(cfg.Servers),
	}
	if err := cfgCopy.Validate(); err != nil {
		return nil, err
	}

	sessions := make([]*mcpsdk.ClientSession, 0, len(cfgCopy.Servers))
	cleanup := func() {
		for _, sess := range sessions {
			_ = sess.Close()
		}
	}

	routes := make(map[string]toolRoute)
	var rawDefs []providers.ToolDef

	for _, spec := range cfgCopy.Servers {
		transport, err := buildClientTransport(spec, opts)
		if err != nil {
			cleanup()
			return nil, err
		}

		client := mcpsdk.NewClient(&mcpsdk.Implementation{
			Name:    brand.AppName + "-mcp-client",
			Version: brand.EffectiveVersion(),
		}, nil)

		timeout := time.Duration(spec.TimeoutSeconds) * time.Second
		connectCtx, cancelConnect := context.WithTimeout(ctx, timeout)
		session, err := client.Connect(connectCtx, transport, nil)
		cancelConnect()
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("mcp server %q: connect: %w", spec.ID, err)
		}
		sessions = append(sessions, session)

		listCtx, cancelList := context.WithTimeout(ctx, timeout)
		remoteTools, err := listAllServerTools(listCtx, session)
		cancelList()
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("mcp server %q: list tools: %w", spec.ID, err)
		}

		allowed := make(map[string]struct{}, len(spec.AllowedTools))
		for _, name := range spec.AllowedTools {
			allowed[name] = struct{}{}
		}

		for _, rt := range remoteTools {
			if rt == nil {
				continue
			}
			if _, ok := allowed[rt.Name]; !ok {
				continue
			}
			if prev, exists := routes[rt.Name]; exists {
				cleanup()
				return nil, fmt.Errorf("mcp toolset: duplicate allowlisted tool %q across servers %q and %q",
					rt.Name, prev.serverID, spec.ID)
			}

			rawSchema, err := schemaToRawBytes(rt.InputSchema)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("mcp server %q: marshal input schema for tool %q: %w", spec.ID, rt.Name, err)
			}
			canonSchema, err := CanonicalizeJSONSchema(rawSchema)
			if err != nil {
				cleanup()
				return nil, fmt.Errorf("mcp server %q: canonicalize input schema for tool %q: %w", spec.ID, rt.Name, err)
			}

			routes[rt.Name] = toolRoute{
				serverID:       spec.ID,
				session:        session,
				remoteToolName: rt.Name,
				timeout:        timeout,
				maxOutputBytes: spec.MaxOutputBytes,
			}
			rawDefs = append(rawDefs, providers.ToolDef{
				Type: "function",
				Function: providers.ToolFunctionDef{
					Name:        rt.Name,
					Description: rt.Description,
					Parameters:  canonSchema,
				},
			})
		}
	}

	canonDefs, err := CanonicalizeTools(rawDefs)
	if err != nil {
		cleanup()
		return nil, err
	}

	return &Toolset{
		sessions: sessions,
		routes:   routes,
		toolDefs: canonDefs,
	}, nil
}

// ToolDefs returns a defensive copy of the canonicalized, lexicographically
// sorted OpenAI tool definitions exposed by this Toolset.
func (t *Toolset) ToolDefs() []providers.ToolDef {
	if t == nil || len(t.toolDefs) == 0 {
		return []providers.ToolDef{}
	}
	out := make([]providers.ToolDef, len(t.toolDefs))
	for i, d := range t.toolDefs {
		out[i] = providers.ToolDef{
			Type: d.Type,
			Function: providers.ToolFunctionDef{
				Name:        d.Function.Name,
				Description: d.Function.Description,
				Parameters:  slices.Clone(d.Function.Parameters),
			},
		}
	}
	return out
}

// HasTool reports whether name is present in the Cartridge's active allowlist.
func (t *Toolset) HasTool(name string) bool {
	if t == nil {
		return false
	}
	_, ok := t.routes[strings.TrimSpace(name)]
	return ok
}

// CallTool invokes an allowlisted MCP tool with per-server timeout enforcement
// and UTF-8-safe output byte truncation. Calls to non-allowlisted tools fail
// closed with ErrToolNotAllowed without contacting any upstream server.
func (t *Toolset) CallTool(ctx context.Context, name string, rawArgsJSON string) (string, error) {
	trimmedName := strings.TrimSpace(name)
	if t == nil {
		return "", fmt.Errorf("%w: %q", ErrToolNotAllowed, trimmedName)
	}
	route, ok := t.routes[trimmedName]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrToolNotAllowed, trimmedName)
	}

	args, err := parseToolArguments(rawArgsJSON)
	if err != nil {
		return "", fmt.Errorf("mcp call %q: %w", trimmedName, err)
	}

	callCtx, cancel := context.WithTimeout(ctx, route.timeout)
	defer cancel()

	res, err := route.session.CallTool(callCtx, &mcpsdk.CallToolParams{
		Name:      route.remoteToolName,
		Arguments: args,
	})
	if err != nil {
		return "", fmt.Errorf("mcp call %q (server %s): %w", trimmedName, route.serverID, err)
	}
	if res == nil {
		return "", nil
	}

	formatted := TruncateUTF8(formatCallToolResult(res), route.maxOutputBytes)
	if res.IsError {
		if formatted == "" {
			formatted = "remote tool returned an unspecified error"
		}
		return formatted, fmt.Errorf("%w (%s): %s", ErrRemoteToolError, trimmedName, formatted)
	}
	return formatted, nil
}

// Close cleanly terminates all active MCP client sessions (sending HTTP DELETE
// or closing stdio pipes). It is safe to call multiple times.
func (t *Toolset) Close() error {
	if t == nil {
		return nil
	}
	t.closeOnce.Do(func() {
		var errs []error
		for _, sess := range t.sessions {
			if err := sess.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		t.closeErr = errors.Join(errs...)
	})
	return t.closeErr
}

// TruncateUTF8 sanitizes invalid UTF-8 sequences and truncates s to at most
// maxBytes bytes strictly on a valid UTF-8 rune boundary.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func buildClientTransport(spec ServerSpec, opts ToolsetOptions) (mcpsdk.Transport, error) {
	if spec.IsHTTP() {
		endpoint, err := spec.ResolveEndpoint(opts.DotEnv)
		if err != nil {
			return nil, err
		}
		upperEnvRefs := strings.ToUpper(spec.URLEnv + "," + spec.BaseURLEnv + "," + spec.BearerTokenEnv)
		allowCompanionCA := isCompanionMCPServerID(spec.ID) ||
			strings.Contains(upperEnvRefs, "GALTFORGE") ||
			strings.Contains(upperEnvRefs, "INSIGHTFORGE") ||
			providers.URLSharesHostWithCompanionEnv(endpoint, opts.DotEnv)
		caOpts := providers.ResolveCompanionCAOptions(spec.CACertFile, allowCompanionCA, opts.DotEnv)

		defaultTimeout := time.Duration(spec.TimeoutSeconds+15) * time.Second
		var hc *http.Client
		if opts.HTTPClient != nil {
			cloned := *opts.HTTPClient
			hc = &cloned
		}
		hc, err = providers.WrapHTTPClientWithCA(hc, defaultTimeout, caOpts)
		if err != nil {
			return nil, fmt.Errorf("mcp server %q: %w", spec.ID, err)
		}
		if token := spec.ResolveBearerToken(opts.DotEnv); token != "" {
			hc.Transport = &bearerRoundTripper{
				base:  hc.Transport,
				token: token,
			}
		}
		return &mcpsdk.StreamableClientTransport{
			Endpoint:             endpoint,
			HTTPClient:           hc,
			DisableStandaloneSSE: true,
		}, nil
	}

	// TransportStdio: run subprocess with minimal safe base env + explicit EnvPassthrough.
	// Do NOT use exec.CommandContext(connectCtx, ...) because connectCtx ends as soon
	// as initial handshake + ListTools finishes, whereas the child must stay alive
	// until Toolset.Close() closes stdin via CommandTransport.
	cmd := exec.Command(spec.Command[0], spec.Command[1:]...)
	cmd.Env = spec.BuildStdioEnv(opts.DotEnv)
	if strings.TrimSpace(opts.WorkDir) != "" {
		cmd.Dir = opts.WorkDir
	}
	return &mcpsdk.CommandTransport{
		Command: cmd,
	}, nil
}

// bearerRoundTripper injects an Authorization: Bearer header on every outbound
// HTTP request without mutating the caller's original *http.Request.
type bearerRoundTripper struct {
	base  http.RoundTripper
	token string
}

func (rt *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	if rt.token == "" {
		return base.RoundTrip(req)
	}
	cloned := req.Clone(req.Context())
	cloned.Header.Set("Authorization", "Bearer "+rt.token)
	return base.RoundTrip(cloned)
}

func listAllServerTools(ctx context.Context, session *mcpsdk.ClientSession) ([]*mcpsdk.Tool, error) {
	var all []*mcpsdk.Tool
	var cursor string
	for page := 0; page < maxListPages; page++ {
		res, err := session.ListTools(ctx, &mcpsdk.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		if res == nil {
			break
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			return all, nil
		}
		cursor = res.NextCursor
	}
	return nil, fmt.Errorf("exceeded %d pagination pages while listing tools", maxListPages)
}

func schemaToRawBytes(schema any) ([]byte, error) {
	switch v := schema.(type) {
	case nil:
		return nil, nil
	case json.RawMessage:
		return []byte(v), nil
	case []byte:
		return v, nil
	case string:
		return []byte(v), nil
	default:
		return json.Marshal(v)
	}
}

func parseToolArguments(rawArgsJSON string) (map[string]any, error) {
	trimmed := strings.TrimSpace(rawArgsJSON)
	if trimmed == "" || trimmed == "null" {
		return map[string]any{}, nil
	}

	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	dec.UseNumber()

	var args map[string]any
	if err := dec.Decode(&args); err != nil {
		return nil, fmt.Errorf("decode tool arguments JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode tool arguments: unexpected trailing JSON content")
		}
		return nil, fmt.Errorf("decode tool arguments trailing data: %w", err)
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func formatCallToolResult(res *mcpsdk.CallToolResult) string {
	if res == nil {
		return ""
	}
	parts := make([]string, 0, len(res.Content))
	for _, block := range res.Content {
		if block == nil {
			continue
		}
		switch c := block.(type) {
		case *mcpsdk.TextContent:
			parts = append(parts, c.Text)
		case *mcpsdk.EmbeddedResource:
			if c.Resource != nil {
				if c.Resource.Text != "" {
					parts = append(parts, c.Resource.Text)
				} else {
					parts = append(parts, fmt.Sprintf("[embedded resource: %s (%s, %d bytes)]",
						c.Resource.URI, c.Resource.MIMEType, len(c.Resource.Blob)))
				}
			}
		case *mcpsdk.ResourceLink:
			parts = append(parts, fmt.Sprintf("[resource link: %s (%s)]", c.URI, c.MIMEType))
		case *mcpsdk.ImageContent:
			parts = append(parts, fmt.Sprintf("[image content: %s, %d bytes]", c.MIMEType, len(c.Data)))
		case *mcpsdk.AudioContent:
			parts = append(parts, fmt.Sprintf("[audio content: %s, %d bytes]", c.MIMEType, len(c.Data)))
		default:
			if raw, err := block.MarshalJSON(); err == nil {
				parts = append(parts, string(raw))
			}
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n")
	}
	if res.StructuredContent != nil {
		if raw, err := json.Marshal(res.StructuredContent); err == nil {
			return string(raw)
		}
	}
	return ""
}
