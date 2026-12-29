package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/galtops/galt/internal/providers"
)

const (
	// DefaultConfigVersion is the supported tools.mcp.json schema version.
	DefaultConfigVersion = 1

	// DefaultTimeoutSeconds bounds individual MCP tool calls when timeout_seconds is omitted.
	DefaultTimeoutSeconds = 30

	// DefaultMaxOutputBytes caps individual MCP tool outputs (64 KiB) when max_output_bytes is omitted.
	DefaultMaxOutputBytes = 65536

	// TransportStreamableHTTP selects the MCP Streamable HTTP transport.
	TransportStreamableHTTP = "streamable_http"

	// TransportHTTP is an accepted alias for TransportStreamableHTTP.
	TransportHTTP = "http"

	// TransportStdio selects the local subprocess newline-delimited JSON-RPC transport.
	TransportStdio = "stdio"
)

// minimalSafeBaseEnvKeys defines the only host environment variables inherited
// by stdio MCP subprocesses unless explicitly extended via EnvPassthrough.
var minimalSafeBaseEnvKeys = []string{"PATH", "HOME", "TMPDIR"}

// ToolsetConfig models a Cartridge's tools.mcp.json manifest.
type ToolsetConfig struct {
	Version int          `json:"version"`
	Servers []ServerSpec `json:"servers"`
}

// ServerSpec configures one upstream MCP server and its strict Cartridge allowlist.
type ServerSpec struct {
	ID             string   `json:"id"`
	Transport      string   `json:"transport"`
	URL            string   `json:"url,omitempty"`
	URLEnv         string   `json:"url_env,omitempty"`
	BaseURLEnv     string   `json:"base_url_env,omitempty"`
	CACertFile     string   `json:"ca_cert_file,omitempty"`
	BearerTokenEnv string   `json:"bearer_token_env,omitempty"`
	Command        []string `json:"command,omitempty"`
	EnvPassthrough []string `json:"env_passthrough,omitempty"`
	AllowedTools   []string `json:"allowed_tools"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	MaxOutputBytes int      `json:"max_output_bytes,omitempty"`
}

// LoadToolsetConfig reads and strictly validates a tools.mcp.json file.
func LoadToolsetConfig(path string) (*ToolsetConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read mcp toolset config %q: %w", path, err)
	}
	return ParseToolsetConfig(raw)
}

// ParseToolsetConfig parses and validates tools.mcp.json bytes with DisallowUnknownFields.
func ParseToolsetConfig(raw []byte) (*ToolsetConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("parse mcp toolset config: empty config")
	}

	var cfg ToolsetConfig
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse mcp toolset config: %w", err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("parse mcp toolset config: unexpected trailing JSON content")
		}
		return nil, fmt.Errorf("parse mcp toolset config trailing content: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate normalizes defaults and enforces strict structural and security invariants.
func (c *ToolsetConfig) Validate() error {
	if c == nil {
		return errors.New("mcp toolset config: nil config")
	}
	if c.Version == 0 {
		c.Version = DefaultConfigVersion
	}
	if c.Version != DefaultConfigVersion {
		return fmt.Errorf("mcp toolset config: unsupported version %d (expected %d)", c.Version, DefaultConfigVersion)
	}

	seenIDs := make(map[string]struct{}, len(c.Servers))
	for i := range c.Servers {
		s := &c.Servers[i]
		s.ID = strings.TrimSpace(s.ID)
		if s.ID == "" {
			return fmt.Errorf("mcp toolset config: servers[%d].id is required", i)
		}
		if _, dup := seenIDs[s.ID]; dup {
			return fmt.Errorf("mcp toolset config: duplicate server id %q", s.ID)
		}
		seenIDs[s.ID] = struct{}{}

		s.Transport = strings.ToLower(strings.TrimSpace(s.Transport))
		s.URL = strings.TrimSpace(s.URL)
		s.URLEnv = strings.TrimSpace(s.URLEnv)
		s.BaseURLEnv = strings.TrimSpace(s.BaseURLEnv)
		s.CACertFile = strings.TrimSpace(s.CACertFile)
		s.BearerTokenEnv = strings.TrimSpace(s.BearerTokenEnv)

		switch s.Transport {
		case TransportStreamableHTTP, TransportHTTP:
			if len(s.Command) > 0 {
				return fmt.Errorf("mcp toolset config: server %q (%s) must not set command", s.ID, s.Transport)
			}
			if s.URL == "" && s.URLEnv == "" && s.BaseURLEnv == "" && !isCompanionMCPServerID(s.ID) {
				return fmt.Errorf("mcp toolset config: server %q (%s) requires url, url_env, or base_url_env", s.ID, s.Transport)
			}
			if s.URL != "" {
				if err := validateHTTPURL(s.URL); err != nil {
					return fmt.Errorf("mcp toolset config: server %q invalid url %q: %w", s.ID, s.URL, err)
				}
			}
		case TransportStdio:
			if len(s.Command) == 0 || strings.TrimSpace(s.Command[0]) == "" {
				return fmt.Errorf("mcp toolset config: stdio server %q requires non-empty command", s.ID)
			}
			cmdCopy := make([]string, len(s.Command))
			copy(cmdCopy, s.Command)
			cmdCopy[0] = strings.TrimSpace(cmdCopy[0])
			s.Command = cmdCopy
			if s.URL != "" || s.URLEnv != "" || s.BaseURLEnv != "" || s.CACertFile != "" {
				return fmt.Errorf("mcp toolset config: stdio server %q must not set url, url_env, base_url_env, or ca_cert_file", s.ID)
			}
		default:
			return fmt.Errorf("mcp toolset config: server %q has unsupported transport %q (expected %q, %q, or %q)",
				s.ID, s.Transport, TransportStreamableHTTP, TransportHTTP, TransportStdio)
		}

		// Cartridges must explicitly bound the tool surface exposed to local models.
		if len(s.AllowedTools) == 0 {
			return fmt.Errorf("mcp toolset config: server %q requires a non-empty allowed_tools list", s.ID)
		}
		normTools := make([]string, 0, len(s.AllowedTools))
		seenTools := make(map[string]struct{}, len(s.AllowedTools))
		for j, rawName := range s.AllowedTools {
			name := strings.TrimSpace(rawName)
			if name == "" {
				return fmt.Errorf("mcp toolset config: server %q allowed_tools[%d] cannot be empty", s.ID, j)
			}
			if _, dup := seenTools[name]; !dup {
				seenTools[name] = struct{}{}
				normTools = append(normTools, name)
			}
		}
		s.AllowedTools = normTools

		if len(s.EnvPassthrough) > 0 {
			normEnv := make([]string, 0, len(s.EnvPassthrough))
			seenEnv := make(map[string]struct{}, len(s.EnvPassthrough))
			for j, rawKey := range s.EnvPassthrough {
				key := strings.TrimSpace(rawKey)
				if key == "" {
					return fmt.Errorf("mcp toolset config: server %q env_passthrough[%d] cannot be empty", s.ID, j)
				}
				if strings.Contains(key, "=") {
					return fmt.Errorf("mcp toolset config: server %q env_passthrough[%d] (%q) must be a variable name, not KEY=VALUE", s.ID, j, key)
				}
				if _, dup := seenEnv[key]; !dup {
					seenEnv[key] = struct{}{}
					normEnv = append(normEnv, key)
				}
			}
			s.EnvPassthrough = normEnv
		}

		if s.TimeoutSeconds < 0 {
			return fmt.Errorf("mcp toolset config: server %q timeout_seconds cannot be negative (%d)", s.ID, s.TimeoutSeconds)
		}
		if s.TimeoutSeconds == 0 {
			s.TimeoutSeconds = DefaultTimeoutSeconds
		}

		if s.MaxOutputBytes < 0 {
			return fmt.Errorf("mcp toolset config: server %q max_output_bytes cannot be negative (%d)", s.ID, s.MaxOutputBytes)
		}
		if s.MaxOutputBytes == 0 {
			s.MaxOutputBytes = DefaultMaxOutputBytes
		}
	}

	return nil
}

// IsHTTP reports whether s uses the MCP Streamable HTTP transport.
func (s ServerSpec) IsHTTP() bool {
	t := strings.ToLower(strings.TrimSpace(s.Transport))
	return t == TransportStreamableHTTP || t == TransportHTTP
}

// ResolveEndpoint resolves the target HTTP endpoint URL for a Streamable HTTP server.
// Supports comma-separated fallback env var lists in `url_env` and `base_url_env`
// (deriving `<base>/mcp` by stripping trailing `/v1`), plus companion fallback env vars
// for `"companion_tools"`, `"galtforge"`, and backward-compatible `"insightforge"`.
func (s ServerSpec) ResolveEndpoint(dotEnv map[string]string) (string, error) {
	if !s.IsHTTP() {
		return "", fmt.Errorf("mcp server %q: endpoint URL applies only to HTTP transports", s.ID)
	}

	endpoint := strings.TrimSpace(s.URL)
	if endpoint == "" && strings.TrimSpace(s.URLEnv) != "" {
		endpoint = resolveFirstCSVEnv(s.URLEnv, dotEnv)
	}
	if endpoint == "" && strings.TrimSpace(s.BaseURLEnv) != "" {
		if base := resolveFirstCSVEnv(s.BaseURLEnv, dotEnv); base != "" {
			endpoint = deriveInsightForgeMCPURL(base)
		}
	}
	if endpoint == "" && isCompanionMCPServerID(s.ID) {
		if mcpURL := resolveFirstCSVEnv("GALT_MCP_TOOLS_URL,GALTFORGE_MCP_URL,INSIGHTFORGE_MCP_URL", dotEnv); mcpURL != "" {
			endpoint = mcpURL
		} else if base := resolveFirstCSVEnv("GALT_MCP_TOOLS_BASE_URL,GALTFORGE_URL,GALTFORGE_BASE_URL,INSIGHTFORGE_URL,INSIGHTFORGE_BASE_URL", dotEnv); base != "" {
			endpoint = deriveInsightForgeMCPURL(base)
		}
	}
	if endpoint == "" {
		if strings.TrimSpace(s.URLEnv) != "" {
			return "", fmt.Errorf("mcp server %q: environment variable %q is not set", s.ID, s.URLEnv)
		}
		return "", fmt.Errorf("mcp server %q: no endpoint url configured", s.ID)
	}
	if err := validateHTTPURL(endpoint); err != nil {
		return "", fmt.Errorf("mcp server %q: invalid endpoint url %q: %w", s.ID, endpoint, err)
	}
	return endpoint, nil
}

// ResolveBearerToken looks up BearerTokenEnv (supporting comma-separated fallback env var names)
// via os.LookupEnv with dotEnv fallback.
func (s ServerSpec) ResolveBearerToken(dotEnv map[string]string) string {
	return resolveFirstCSVEnv(s.BearerTokenEnv, dotEnv)
}

func resolveFirstCSVEnv(csvKeys string, dotEnv map[string]string) string {
	for _, rawKey := range strings.Split(csvKeys, ",") {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		if val := strings.TrimSpace(providers.ResolveEnv(k, dotEnv)); val != "" {
			return val
		}
	}
	return ""
}

func isCompanionMCPServerID(id string) bool {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "companion_tools", "galtforge", "insightforge":
		return true
	default:
		return false
	}
}

// BuildStdioEnv constructs the isolated environment slice passed to a stdio
// MCP child process.
//
// Security boundary: returns a non-nil slice containing ONLY minimal safe base
// variables (PATH, HOME, TMPDIR) plus keys explicitly listed in s.EnvPassthrough
// so API keys, tokens, and workstation secrets in the parent environment or .env
// never leak to third-party stdio MCP tools.
func (s ServerSpec) BuildStdioEnv(dotEnv map[string]string) []string {
	values := make(map[string]string, len(minimalSafeBaseEnvKeys)+len(s.EnvPassthrough))
	order := make([]string, 0, len(minimalSafeBaseEnvKeys)+len(s.EnvPassthrough))

	addVar := func(key, val string) {
		if _, exists := values[key]; !exists {
			order = append(order, key)
		}
		values[key] = val
	}

	for _, baseKey := range minimalSafeBaseEnvKeys {
		if val, ok := os.LookupEnv(baseKey); ok && val != "" {
			addVar(baseKey, val)
		}
	}

	for _, rawKey := range s.EnvPassthrough {
		key := strings.TrimSpace(rawKey)
		if key == "" || strings.Contains(key, "=") {
			continue
		}
		if val, ok := os.LookupEnv(key); ok && val != "" {
			addVar(key, val)
			continue
		}
		if dotEnv != nil {
			if val := strings.TrimSpace(dotEnv[key]); val != "" {
				addVar(key, val)
			}
		}
	}

	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, key+"="+values[key])
	}
	return out
}

func deriveInsightForgeMCPURL(rawBase string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(rawBase), "/")
	if strings.HasSuffix(trimmed, "/mcp") {
		return trimmed
	}
	trimmed = strings.TrimSuffix(trimmed, "/v1")
	trimmed = strings.TrimRight(trimmed, "/")
	return trimmed + "/mcp"
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme %q must be http or https", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return errors.New("missing host")
	}
	return nil
}
