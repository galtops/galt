package cartridge

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
)

// InitOptions configures `galt cartridge init <dir> --tag <domain:name>`.
type InitOptions struct {
	Name          string
	CapabilityTag string
	Description   string
	License       string
	BaseSocket    string
	WithMCP       bool
	Force         bool
}

// Init scaffolds a valid, clean-room v1alpha1 Cartridge directory on disk so
// users and community contributors can author new domain specialists without
// touching or recompiling Galt's Go source.
func Init(dir string, opts InitOptions) (*Cartridge, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("cartridge init: target directory is required")
	}
	tag := strings.TrimSpace(opts.CapabilityTag)
	if tag == "" || !strings.Contains(tag, ":") {
		return nil, errors.New("cartridge init: capability_tag must be non-empty in '<domain>:<name>' format (e.g. 'ops:mise' or 'lang:rust')")
	}

	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = strings.ReplaceAll(tag, ":", "-")
	}
	desc := strings.TrimSpace(opts.Description)
	if desc == "" {
		desc = fmt.Sprintf("Focused specialist for %s workflows.", tag)
	}
	lic := strings.TrimSpace(opts.License)
	if lic == "" {
		lic = provenance.LicenseApache2
	}
	if !provenance.IsPermissiveOpenLicense(lic) {
		return nil, fmt.Errorf("cartridge init: clean-room scaffold requires a permissive open license (Apache-2.0, MIT, CC0-1.0), got %q", lic)
	}
	socket := strings.TrimSpace(opts.BaseSocket)
	if socket == "" {
		socket = "qwen3.5-9b-apache2"
	}

	if err := os.MkdirAll(cleanDir, 0o755); err != nil {
		return nil, fmt.Errorf("create cartridge dir %q: %w", cleanDir, err)
	}
	manifestDest := filepath.Join(cleanDir, ManifestFileName)
	if !opts.Force {
		if _, err := os.Stat(manifestDest); err == nil {
			return nil, fmt.Errorf("cartridge init: %q already exists (pass --force to overwrite)", manifestDest)
		}
	}

	toolsBlock := ""
	if opts.WithMCP {
		toolsBlock = "\ntools:\n  mcp_config: tools.mcp.json\n"
	}

	manifestYAML := fmt.Sprintf(`apiVersion: %s
kind: %s

metadata:
  name: %q
  version: 0.1.0
  capability_tag: %q
  description: %q
  license: %q
  authors:
    - name: community

runtime:
  mode: soft
  base_socket: %q
  adapter_gguf: ""
  min_context_tokens: 12288
  preferred_local_models:
    - qwen3.8:27b
    - qwen3.5:9b
    - gpt-oss:20b
  escalation_allowed: true

provenance:
  clean_room: true
  source_license: %q
  trainable: true

prompt:
  system_file: system.md
  max_recipe_hints: 3

recipes:
  seed_file: recipes.jsonl
%s
verification:
  sandbox: none
  commands: []
`, brand.CartridgeAPIVersion, brand.CartridgeKind, name, tag, desc, lic, socket, lic, toolsBlock)

	systemMD := fmt.Sprintf(`You are a focused %s specialist (%s).
- Prefer clean, deterministic, idiomatic solutions with explicit error handling.
- Explain non-obvious architectural trade-offs concisely.
- Ensure changes pass deterministic verification checks before completion.
`, name, tag)

	langStack := tag
	if _, suffix, ok := strings.Cut(tag, ":"); ok && suffix != "" {
		langStack = suffix
	}
	seedLine := fmt.Sprintf(
		`{"title":"Starter %s pattern","intent":"Baseline clean-room idiom for %s","capability_tag":%q,"lang_stack":%q,"solution_pattern":"// Replace with domain-specific verified idiom","source_license":%q,"trainable":true}`+"\n",
		name, tag, tag, langStack, lic,
	)

	if err := os.WriteFile(manifestDest, []byte(manifestYAML), 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", manifestDest, err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "system.md"), []byte(systemMD), 0o644); err != nil {
		return nil, fmt.Errorf("write system.md: %w", err)
	}
	if err := os.WriteFile(filepath.Join(cleanDir, "recipes.jsonl"), []byte(seedLine), 0o644); err != nil {
		return nil, fmt.Errorf("write recipes.jsonl: %w", err)
	}
	if opts.WithMCP {
		mcpJSON := `{
  "version": 1,
  "servers": [
    {
      "id": "companion_tools",
      "transport": "streamable_http",
      "url_env": "GALT_MCP_TOOLS_URL,GALTFORGE_MCP_URL,INSIGHTFORGE_MCP_URL",
      "base_url_env": "GALT_MCP_TOOLS_BASE_URL,GALTFORGE_URL,GALTFORGE_BASE_URL,INSIGHTFORGE_URL,INSIGHTFORGE_BASE_URL",
      "bearer_token_env": "GALT_MCP_TOOLS_API_KEY,GALTFORGE_API_KEY,INSIGHTFORGE_API_KEY",
      "allowed_tools": [
        "code_validate"
      ],
      "timeout_seconds": 30,
      "max_output_bytes": 65536
    }
  ]
}
`
		if err := os.WriteFile(filepath.Join(cleanDir, "tools.mcp.json"), []byte(mcpJSON), 0o644); err != nil {
			return nil, fmt.Errorf("write tools.mcp.json: %w", err)
		}
	}

	return Load(cleanDir)
}
