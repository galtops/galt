// Package cartridge parses, validates, discovers, and seeds Galt v1alpha1
// Cartridge bundles from disk.
//
// Architectural notes:
//   - Strict Schema & Provenance Enforcement: Manifests are decoded with
//     yaml.Decoder.KnownFields(true) and JSONL seed files with
//     json.Decoder.DisallowUnknownFields() so typos in capability tags,
//     clean-room flags, or verification commands fail fast at load time rather
//     than silently falling back to defaults.
//   - Containment Guard: Every file referenced by cartridge.yaml (including
//     cartridge.yaml itself) is resolved through lexical relative-path checks
//     AND filepath.EvalSymlinks containment so untrusted community Cartridges
//     cannot read host files outside their directory via "../" or symlinks.
package cartridge

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
)

const (
	// ManifestFileName is the canonical manifest filename inside a Cartridge directory.
	ManifestFileName = "cartridge.yaml"

	// DefaultMaxRecipeHints is injected when prompt.max_recipe_hints is omitted.
	DefaultMaxRecipeHints = 3

	// MinContextTokensFloor is the schema minimum when runtime.min_context_tokens is specified.
	MinContextTokensFloor = 1024

	// Runtime modes supported by v1alpha1 Cartridges.
	ModeSoft    = "soft"
	ModeAdapter = "adapter"

	// Verification sandbox modes supported by v1alpha1 Cartridges.
	SandboxNone   = "none"
	SandboxPodman = "podman"
	SandboxDocker = "docker"
)

var (
	// ErrCartridgeNotFound is returned by DiscoverByTag when no Cartridge in
	// searchDirs declares the requested capability_tag.
	ErrCartridgeNotFound = errors.New("cartridge: capability tag not found")

	// ErrPathEscapesCartridge is returned when a manifest asset path is absolute,
	// traverses above the Cartridge root (".."), or resolves via symlinks outside
	// the Cartridge directory.
	ErrPathEscapesCartridge = errors.New("cartridge: asset path escapes cartridge directory")
)

// Cartridge represents a validated Cartridge bundle loaded from disk or decrypted in RAM.
type Cartridge struct {
	Dir                 string               // Canonical directory containing cartridge.yaml (empty for in-RAM .cartridge.enc)
	ManifestPath        string               // Resolved path to cartridge.yaml or .cartridge.enc
	EncryptedBundlePath string               // Non-empty when loaded in-RAM from a commercial .cartridge.enc bundle
	Manifest            Manifest             // Validated v1alpha1 manifest
	SystemPrompt        string               // Raw contents of prompt.system_file (or decrypted in-RAM system.md)
	SeedRecipes         []SeedRecipe         // Parsed static recipes from recipes.seed_file (or decrypted in-RAM recipes.jsonl)
	PrecomputedVectors  [][]float32          // Optional in-RAM float32 embeddings decoded from .cartridge.enc recipes.vec.bin
	EncryptedMeta       *EncryptedBundleMeta // Populated when loaded from a commercial .cartridge.enc bundle
}

// IsEncrypted reports whether c was loaded in-memory from a `.cartridge.enc` v2 bundle.
func (c *Cartridge) IsEncrypted() bool {
	return c != nil && (c.EncryptedMeta != nil || strings.TrimSpace(c.EncryptedBundlePath) != "")
}

// IsCommercial reports whether c carries `GaltOps-Commercial` provenance.
func (c *Cartridge) IsCommercial() bool {
	if c == nil {
		return false
	}
	return c.IsEncrypted() || strings.TrimSpace(c.Manifest.Provenance.SourceLicense) == provenance.LicenseGaltOpsCommercial
}

// CommercialProvenanceRefs returns `(name@version, bundle_serial)` for ADR-001
// audit recording on executions and workspace-adapted recipes when IsCommercial() is true.
func (c *Cartridge) CommercialProvenanceRefs() (cartridgeRef string, bundleSerial string) {
	if !c.IsCommercial() {
		return "", ""
	}
	ver := strings.TrimSpace(c.Manifest.Metadata.Version)
	if ver != "" {
		cartridgeRef = c.Name() + "@" + ver
	} else {
		cartridgeRef = c.Name()
	}
	if c.EncryptedMeta != nil {
		bundleSerial = strings.TrimSpace(c.EncryptedMeta.BundleSerial)
	}
	return cartridgeRef, bundleSerial
}

// Name returns the Cartridge's metadata.name.
func (c *Cartridge) Name() string {
	if c == nil {
		return ""
	}
	return c.Manifest.Metadata.Name
}

// CapabilityTag returns the Cartridge's metadata.capability_tag.
func (c *Cartridge) CapabilityTag() string {
	if c == nil {
		return ""
	}
	return c.Manifest.Metadata.CapabilityTag
}

// EscalationAllowed reports whether the router may escalate tasks for this
// Cartridge to frontier providers. Defaults to true when omitted in YAML.
func (c *Cartridge) EscalationAllowed() bool {
	if c == nil {
		return true
	}
	return c.Manifest.EscalationAllowed()
}

// EffectiveMaxRecipeHints returns the maximum number of cached recipe hints to
// inject into prompts. Defaults to 3 when omitted, or honors explicit 0.
func (c *Cartridge) EffectiveMaxRecipeHints() int {
	if c == nil {
		return DefaultMaxRecipeHints
	}
	return c.Manifest.EffectiveMaxRecipeHints()
}

// MCPConfigPath resolves tools.mcp_config with strict symlink and path-traversal
// containment inside the Cartridge directory. Returns ("", false, nil) when
// tools.mcp_config is omitted, when the Cartridge is an in-RAM .cartridge.enc,
// or when the optional file does not exist on disk.
func (c *Cartridge) MCPConfigPath() (string, bool, error) {
	if c == nil || c.IsEncrypted() || strings.TrimSpace(c.Dir) == "" || strings.TrimSpace(c.Manifest.Tools.MCPConfig) == "" {
		return "", false, nil
	}
	resolved, err := resolveContainedPath(c.Dir, c.Manifest.Tools.MCPConfig, false, false)
	if err != nil {
		return "", false, err
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	if fi.IsDir() {
		return "", false, fmt.Errorf("cartridge %q: tools.mcp_config %q is a directory", c.Name(), c.Manifest.Tools.MCPConfig)
	}
	return resolved, true, nil
}

// Manifest models schemas/cartridge.v1alpha1.schema.json.
type Manifest struct {
	APIVersion   string              `yaml:"apiVersion"`
	Kind         string              `yaml:"kind"`
	Metadata     MetadataSection     `yaml:"metadata"`
	Runtime      RuntimeSection      `yaml:"runtime"`
	Provenance   ProvenanceSection   `yaml:"provenance"`
	Prompt       PromptSection       `yaml:"prompt"`
	Recipes      RecipesSection      `yaml:"recipes"`
	Tools        ToolsSection        `yaml:"tools"`
	Verification VerificationSection `yaml:"verification"`
	Eval         EvalSection         `yaml:"eval"`
	Triggers     []TriggerSpec       `yaml:"triggers,omitempty"`
}

// EscalationAllowed resolves runtime.escalation_allowed, defaulting to true when nil.
func (m Manifest) EscalationAllowed() bool {
	return m.Runtime.EffectiveEscalationAllowed()
}

// EffectiveMaxRecipeHints resolves prompt.max_recipe_hints, defaulting to 3 when nil.
func (m Manifest) EffectiveMaxRecipeHints() int {
	return m.Prompt.EffectiveMaxRecipeHints()
}

// Author identifies a Cartridge contributor in metadata.authors.
type Author struct {
	Name string `yaml:"name"`
}

// MetadataSection identifies the Cartridge package, routing tag, and package license.
type MetadataSection struct {
	Name          string   `yaml:"name"`
	Version       string   `yaml:"version"`
	CapabilityTag string   `yaml:"capability_tag"`
	Description   string   `yaml:"description"`
	License       string   `yaml:"license"`
	Authors       []Author `yaml:"authors"`
}

// RuntimeSection defines model socket preferences, adapter mode, version floor, and escalation policy.
type RuntimeSection struct {
	Mode                 string   `yaml:"mode"`
	BaseSocket           string   `yaml:"base_socket"`
	AdapterGGUF          string   `yaml:"adapter_gguf"`
	MinGaltVersion       string   `yaml:"min_galt_version,omitempty"`
	MinContextTokens     int      `yaml:"min_context_tokens"`
	PreferredLocalModels []string `yaml:"preferred_local_models"`
	EscalationAllowed    *bool    `yaml:"escalation_allowed"`
}

// EffectiveEscalationAllowed returns true when EscalationAllowed is nil, or *EscalationAllowed.
func (r RuntimeSection) EffectiveEscalationAllowed() bool {
	if r.EscalationAllowed == nil {
		return true
	}
	return *r.EscalationAllowed
}

// ProvenanceSection declares clean-room training eligibility for the Cartridge's static assets.
type ProvenanceSection struct {
	CleanRoom     bool   `yaml:"clean_room"`
	SourceLicense string `yaml:"source_license"`
	Trainable     bool   `yaml:"trainable"`
}

// PromptSection points to the domain system prompt and bounds recipe hint injection.
type PromptSection struct {
	SystemFile     string `yaml:"system_file"`
	MaxRecipeHints *int   `yaml:"max_recipe_hints"`
}

// EffectiveMaxRecipeHints returns DefaultMaxRecipeHints (3) when MaxRecipeHints
// is nil, or *MaxRecipeHints (preserving explicit 0 to disable recipe injection).
func (p PromptSection) EffectiveMaxRecipeHints() int {
	if p.MaxRecipeHints == nil {
		return DefaultMaxRecipeHints
	}
	return *p.MaxRecipeHints
}

// RecipesSection configures optional static JSONL recipes shipped with the Cartridge.
type RecipesSection struct {
	SeedFile string `yaml:"seed_file"`
}

// ToolsSection configures optional Phase 2 MCP tool bindings.
type ToolsSection struct {
	MCPConfig string `yaml:"mcp_config"`
}

// VerificationSection declares deterministic post-generation checks without
// coupling internal/cartridge to internal/verify.
type VerificationSection struct {
	Sandbox  string                `yaml:"sandbox"`
	Image    string                `yaml:"image,omitempty"`
	Commands []VerificationCommand `yaml:"commands"`
}

// VerificationCommand defines one argv-based verification command.
type VerificationCommand struct {
	Name         string   `yaml:"name"`
	Cmd          []string `yaml:"cmd"`
	Required     *bool    `yaml:"required"`
	FailOnOutput bool     `yaml:"fail_on_output,omitempty"`
}

// IsRequired reports whether a failure in this command fails overall verification.
// Defaults to true when omitted.
func (vc VerificationCommand) IsRequired() bool {
	if vc.Required == nil {
		return true
	}
	return *vc.Required
}

// EvalSection holds optional Phase 2+ benchmark suite configuration and metrics.
type EvalSection struct {
	SuiteDir string         `yaml:"suite_dir"`
	Metrics  map[string]any `yaml:"metrics"`
}

// SeedRecipe models a single JSON object line inside recipes.jsonl.
type SeedRecipe struct {
	Title           string   `json:"title"`
	Intent          string   `json:"intent"`
	IntentVariants  []string `json:"intent_variants,omitempty"` // Optional authoring-only prose variant selector hook for PackEncryptedBundle watermarking
	CapabilityTag   string   `json:"capability_tag"`
	LangStack       string   `json:"lang_stack"`
	SolutionPattern string   `json:"solution_pattern"`
	SourceLicense   string   `json:"source_license"`
	Trainable       bool     `json:"trainable"`
}

// ParseManifest decodes and strictly validates raw cartridge.yaml bytes.
func ParseManifest(raw []byte) (*Manifest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("cartridge: manifest is empty")
	}

	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode cartridge yaml: %w", err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode cartridge yaml: multiple YAML documents are not allowed")
		}
		return nil, fmt.Errorf("decode cartridge yaml trailing content: %w", err)
	}

	// Distinguish an omitted min_context_tokens field from an explicit 0 in YAML,
	// since JSON Schema enforces minimum: 1024 whenever the key is present.
	if m.Runtime.MinContextTokens == 0 && hasExplicitNonNullMinContext(raw) {
		return nil, fmt.Errorf("cartridge manifest: runtime.min_context_tokens must be >= %d when specified", MinContextTokensFloor)
	}

	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// hasExplicitNonNullMinContext inspects the raw YAML AST to detect whether
// runtime.min_context_tokens was explicitly set to 0 rather than omitted/null.
func hasExplicitNonNullMinContext(raw []byte) bool {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "runtime" && root.Content[i+1].Kind == yaml.MappingNode {
			rt := root.Content[i+1]
			for j := 0; j+1 < len(rt.Content); j += 2 {
				if rt.Content[j].Value == "min_context_tokens" {
					val := rt.Content[j+1]
					return val.Kind == yaml.ScalarNode && val.Tag != "!!null"
				}
			}
		}
	}
	return false
}

// Validate enforces all v1alpha1 schema and ADR-001 clean-room invariants on Manifest.
func (m *Manifest) Validate() error {
	if m == nil {
		return errors.New("cartridge manifest: nil manifest")
	}

	m.APIVersion = strings.TrimSpace(m.APIVersion)
	if m.APIVersion != brand.CartridgeAPIVersion {
		return fmt.Errorf("cartridge manifest: unsupported apiVersion %q (expected %q)", m.APIVersion, brand.CartridgeAPIVersion)
	}

	m.Kind = strings.TrimSpace(m.Kind)
	if m.Kind != brand.CartridgeKind {
		return fmt.Errorf("cartridge manifest: invalid kind %q (expected %q)", m.Kind, brand.CartridgeKind)
	}

	// Metadata validation: all core descriptive and routing fields are mandatory.
	m.Metadata.Name = strings.TrimSpace(m.Metadata.Name)
	m.Metadata.Version = strings.TrimSpace(m.Metadata.Version)
	m.Metadata.CapabilityTag = strings.TrimSpace(m.Metadata.CapabilityTag)
	m.Metadata.Description = strings.TrimSpace(m.Metadata.Description)
	m.Metadata.License = strings.TrimSpace(m.Metadata.License)

	if m.Metadata.Name == "" {
		return errors.New("cartridge manifest: metadata.name is required")
	}
	if m.Metadata.Version == "" {
		return errors.New("cartridge manifest: metadata.version is required")
	}
	if m.Metadata.CapabilityTag == "" {
		return errors.New("cartridge manifest: metadata.capability_tag is required")
	}
	if m.Metadata.Description == "" {
		return errors.New("cartridge manifest: metadata.description is required")
	}
	if m.Metadata.License == "" {
		return errors.New("cartridge manifest: metadata.license is required")
	}
	for i := range m.Metadata.Authors {
		m.Metadata.Authors[i].Name = strings.TrimSpace(m.Metadata.Authors[i].Name)
		if m.Metadata.Authors[i].Name == "" {
			return fmt.Errorf("cartridge manifest: metadata.authors[%d].name must not be empty", i)
		}
	}

	// Runtime validation.
	m.Runtime.Mode = strings.TrimSpace(m.Runtime.Mode)
	switch m.Runtime.Mode {
	case ModeSoft, ModeAdapter:
	default:
		return fmt.Errorf("cartridge manifest: runtime.mode %q must be %q or %q", m.Runtime.Mode, ModeSoft, ModeAdapter)
	}

	m.Runtime.BaseSocket = strings.TrimSpace(m.Runtime.BaseSocket)
	if m.Runtime.BaseSocket == "" {
		return errors.New("cartridge manifest: runtime.base_socket is required")
	}

	m.Runtime.AdapterGGUF = strings.TrimSpace(m.Runtime.AdapterGGUF)
	if m.Runtime.Mode == ModeAdapter && m.Runtime.AdapterGGUF == "" {
		return errors.New("cartridge manifest: runtime.adapter_gguf is required when runtime.mode is \"adapter\"")
	}

	m.Runtime.MinGaltVersion = strings.TrimSpace(m.Runtime.MinGaltVersion)
	if m.Runtime.MinGaltVersion != "" {
		if _, err := brand.ParseSemVer(m.Runtime.MinGaltVersion); err != nil {
			return fmt.Errorf("cartridge manifest: invalid runtime.min_galt_version %q: %w", m.Runtime.MinGaltVersion, err)
		}
	}

	if m.Runtime.MinContextTokens < 0 || (m.Runtime.MinContextTokens > 0 && m.Runtime.MinContextTokens < MinContextTokensFloor) {
		return fmt.Errorf("cartridge manifest: runtime.min_context_tokens (%d) must be >= %d", m.Runtime.MinContextTokens, MinContextTokensFloor)
	}

	for i := range m.Runtime.PreferredLocalModels {
		m.Runtime.PreferredLocalModels[i] = strings.TrimSpace(m.Runtime.PreferredLocalModels[i])
		if m.Runtime.PreferredLocalModels[i] == "" {
			return fmt.Errorf("cartridge manifest: runtime.preferred_local_models[%d] must not be empty", i)
		}
	}

	// Provenance & clean-room consistency validation (ADR-001).
	m.Provenance.SourceLicense = strings.TrimSpace(m.Provenance.SourceLicense)
	if m.Provenance.SourceLicense == "" {
		return errors.New("cartridge manifest: provenance.source_license is required")
	}
	if m.Provenance.CleanRoom || m.Provenance.Trainable {
		if !provenance.IsPermissiveOpenLicense(m.Provenance.SourceLicense) {
			return fmt.Errorf(
				"cartridge manifest: provenance.source_license %q must be a permissive open license (Apache-2.0, MIT, or CC0-1.0) when clean_room or trainable is true",
				m.Provenance.SourceLicense,
			)
		}
	}
	if m.Provenance.CleanRoom && !provenance.IsPermissiveOpenLicense(m.Metadata.License) {
		return fmt.Errorf(
			"cartridge manifest: metadata.license %q must be a permissive open license when provenance.clean_room is true",
			m.Metadata.License,
		)
	}
	if m.Provenance.SourceLicense == provenance.LicenseGaltOpsCommercial && (m.Provenance.CleanRoom || m.Provenance.Trainable) {
		return fmt.Errorf(
			"cartridge manifest: %s cartridges must set provenance.clean_room=false and provenance.trainable=false",
			provenance.LicenseGaltOpsCommercial,
		)
	}

	// Prompt validation.
	m.Prompt.SystemFile = strings.TrimSpace(m.Prompt.SystemFile)
	if m.Prompt.SystemFile == "" {
		return errors.New("cartridge manifest: prompt.system_file is required")
	}
	if m.Prompt.MaxRecipeHints != nil && *m.Prompt.MaxRecipeHints < 0 {
		return fmt.Errorf("cartridge manifest: prompt.max_recipe_hints (%d) must be >= 0", *m.Prompt.MaxRecipeHints)
	}

	// Optional asset references trimmed for clean downstream handling.
	m.Recipes.SeedFile = strings.TrimSpace(m.Recipes.SeedFile)
	m.Tools.MCPConfig = strings.TrimSpace(m.Tools.MCPConfig)
	m.Eval.SuiteDir = strings.TrimSpace(m.Eval.SuiteDir)

	// Verification validation.
	m.Verification.Sandbox = strings.TrimSpace(m.Verification.Sandbox)
	switch m.Verification.Sandbox {
	case "", SandboxNone, SandboxPodman, SandboxDocker:
	default:
		return fmt.Errorf("cartridge manifest: verification.sandbox %q must be one of none, podman, or docker", m.Verification.Sandbox)
	}
	m.Verification.Image = strings.TrimSpace(m.Verification.Image)
	if strings.HasPrefix(m.Verification.Image, "-") || strings.ContainsAny(m.Verification.Image, " \t\r\n\x00") {
		return fmt.Errorf("cartridge manifest: invalid verification.image %q", m.Verification.Image)
	}
	for i, cmd := range m.Verification.Commands {
		name := strings.TrimSpace(cmd.Name)
		if name == "" {
			return fmt.Errorf("cartridge manifest: verification.commands[%d].name is required", i)
		}
		if len(cmd.Cmd) == 0 || strings.TrimSpace(cmd.Cmd[0]) == "" {
			return fmt.Errorf("cartridge manifest: verification.commands[%d] (%q) requires a non-empty cmd argv", i, name)
		}
		m.Verification.Commands[i].Name = name
	}

	if err := ValidateTriggers(m.Triggers); err != nil {
		return err
	}

	return nil
}

// LoadOptions configures optional SemVer floor dogfooding overrides and commercial
// `.cartridge.enc` keyring / trust-anchor context during Cartridge loading.
type LoadOptions struct {
	// AllowPrereleaseFloor permits a prerelease galt binary (e.g. 0.3.0-dev+<sha>)
	// to load a Cartridge whose runtime.min_galt_version shares the same (Major, Minor, Patch)
	// core (e.g. "0.3.0"), emitting an explicit diagnostic warning via OnWarning.
	AllowPrereleaseFloor bool

	// BinaryVersion optionally overrides brand.EffectiveVersion() during unit tests.
	BinaryVersion string

	// ConfigDir optionally supplies the active ~/.config/galt directory for keyring lookup.
	ConfigDir string

	// CustomerKeyFile optionally overrides the customer X25519 key file path.
	CustomerKeyFile string

	// CustomerKeyring optionally supplies a pre-loaded customer X25519 keyring.
	CustomerKeyring *CustomerKeyring

	// ExtraSigningPublicKeys optionally adds trusted Ed25519 verification keys for partner/test bundles.
	ExtraSigningPublicKeys map[string]ed25519.PublicKey

	// VerifiedEntitlement optionally supplies an already-verified EntitlementManifest during atomic sync staging.
	VerifiedEntitlement *EntitlementManifest

	// EntitlementFile optionally overrides `<ConfigDir>/entitlements.json`.
	EntitlementFile string

	// RuntimeMode identifies the active commercial execution surface ("run", "batch", "chat", "mcp", or "" inspect)
	// checked against EntitlementManifest.AllowedModes.
	RuntimeMode string

	// SkipEntitlementCheck is set strictly during PackEncryptedBundle authoring loads.
	SkipEntitlementCheck bool

	// Now optionally injects a deterministic clock for lease expiry unit tests.
	Now time.Time

	// AllowAuthoringIntentVarKey permits optional authoring-only `intent_variants` in recipes.jsonl during PackEncryptedBundle.
	AllowAuthoringIntentVarKey bool

	// OnWarning receives any non-fatal SemVer prerelease-floor override warning.
	OnWarning func(string)
}

// MinVersionError wraps brand.ErrVersionFloorUnsatisfied with Cartridge identity metadata.
type MinVersionError struct {
	CartridgeName string
	CapabilityTag string
	MinVersion    string
	BinaryVersion string
	Err           error
}

func (e *MinVersionError) Error() string {
	return fmt.Sprintf("cartridge %q (%s): %v", e.CartridgeName, e.CapabilityTag, e.Err)
}

func (e *MinVersionError) Unwrap() error {
	return e.Err
}

// Load reads and validates a Cartridge directory (including cartridge.yaml,
// runtime.min_galt_version floor enforcement, prompt.system_file, and optional
// recipes.seed_file) with strict symlink and path-traversal containment.
func Load(dir string) (*Cartridge, error) {
	return LoadWithOptions(dir, LoadOptions{})
}

// LoadWithOptions behaves like Load while honoring opts.AllowPrereleaseFloor.
func LoadWithOptions(dir string, opts LoadOptions) (*Cartridge, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, errors.New("cartridge: directory path is required")
	}

	fi, err := os.Stat(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("stat cartridge path %q: %w", cleanDir, err)
	}
	if !fi.IsDir() {
		if IsEncryptedBundlePath(cleanDir) {
			return LoadEncryptedBundle(cleanDir, opts)
		}
		// Allow callers (e.g. CLI `galt cartridge load path/to/cartridge.yaml`)
		// to pass the manifest path directly while rejecting arbitrary non-directories.
		if filepath.Base(cleanDir) != ManifestFileName {
			return nil, fmt.Errorf("cartridge path %q is not a directory or %s bundle", cleanDir, EncryptedBundleExt)
		}
		cleanDir = filepath.Dir(cleanDir)
	}

	absRoot, err := filepath.Abs(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("resolve cartridge directory %q: %w", cleanDir, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for cartridge directory %q: %w", cleanDir, err)
	}

	manifestPath, err := resolveContainedFile(realRoot, ManifestFileName)
	if err != nil {
		return nil, fmt.Errorf("resolve %s in %q: %w", ManifestFileName, cleanDir, err)
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", manifestPath, err)
	}

	manifest, err := ParseManifest(rawManifest)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", manifestPath, err)
	}

	if manifest.Runtime.MinGaltVersion != "" {
		binVer := strings.TrimSpace(opts.BinaryVersion)
		if binVer == "" {
			binVer = brand.EffectiveVersion()
		}
		warn, floorErr := brand.CheckMinGaltVersion(binVer, manifest.Runtime.MinGaltVersion, opts.AllowPrereleaseFloor)
		if floorErr != nil {
			return nil, &MinVersionError{
				CartridgeName: manifest.Metadata.Name,
				CapabilityTag: manifest.Metadata.CapabilityTag,
				MinVersion:    manifest.Runtime.MinGaltVersion,
				BinaryVersion: binVer,
				Err:           floorErr,
			}
		}
		if warn != "" && opts.OnWarning != nil {
			opts.OnWarning(fmt.Sprintf("[%s] %s", manifest.Metadata.CapabilityTag, warn))
		}
	}

	// Enforce path containment even on optional/Phase 2 paths so manifests cannot
	// smuggle "../" or escaping symlinks awaiting future activation.
	if manifest.Runtime.AdapterGGUF != "" {
		if _, err := resolveContainedPath(realRoot, manifest.Runtime.AdapterGGUF, false, false); err != nil {
			return nil, fmt.Errorf("validate runtime.adapter_gguf: %w", err)
		}
	}
	if manifest.Tools.MCPConfig != "" {
		if _, err := resolveContainedPath(realRoot, manifest.Tools.MCPConfig, false, false); err != nil {
			return nil, fmt.Errorf("validate tools.mcp_config: %w", err)
		}
	}
	if manifest.Eval.SuiteDir != "" {
		if _, err := resolveContainedPath(realRoot, manifest.Eval.SuiteDir, false, true); err != nil {
			return nil, fmt.Errorf("validate eval.suite_dir: %w", err)
		}
	}

	systemPath, err := resolveContainedFile(realRoot, manifest.Prompt.SystemFile)
	if err != nil {
		return nil, fmt.Errorf("resolve prompt.system_file %q: %w", manifest.Prompt.SystemFile, err)
	}
	systemBytes, err := os.ReadFile(systemPath)
	if err != nil {
		return nil, fmt.Errorf("read prompt.system_file %q: %w", systemPath, err)
	}
	if strings.TrimSpace(string(systemBytes)) == "" {
		return nil, fmt.Errorf("cartridge %q: prompt.system_file %q is empty", manifest.Metadata.Name, manifest.Prompt.SystemFile)
	}

	var seeds []SeedRecipe
	if manifest.Recipes.SeedFile != "" {
		seedPath, err := resolveContainedFile(realRoot, manifest.Recipes.SeedFile)
		if err != nil {
			return nil, fmt.Errorf("resolve recipes.seed_file %q: %w", manifest.Recipes.SeedFile, err)
		}
		seeds, err = loadSeedRecipesFileWithOptions(seedPath, manifest, opts.AllowAuthoringIntentVarKey)
		if err != nil {
			return nil, fmt.Errorf("load recipes.seed_file %q: %w", manifest.Recipes.SeedFile, err)
		}
	}

	return &Cartridge{
		Dir:          realRoot,
		ManifestPath: manifestPath,
		Manifest:     *manifest,
		SystemPrompt: string(systemBytes),
		SeedRecipes:  seeds,
	}, nil
}

// DiscoverByTag scans candidate directories in priority order—supporting both
// direct Cartridge directories containing cartridge.yaml and parent directories
// containing */cartridge.yaml subdirectories—and returns the first Cartridge
// whose metadata.capability_tag matches capabilityTag.
func DiscoverByTag(searchDirs []string, capabilityTag string) (*Cartridge, error) {
	return DiscoverByTagWithOptions(searchDirs, capabilityTag, LoadOptions{})
}

// DiscoverByTagWithOptions behaves like DiscoverByTag while honoring opts.AllowPrereleaseFloor.
func DiscoverByTagWithOptions(searchDirs []string, capabilityTag string, opts LoadOptions) (*Cartridge, error) {
	tag := strings.TrimSpace(capabilityTag)
	if tag == "" {
		return nil, errors.New("cartridge: capability_tag is required")
	}

	seen := make(map[string]struct{})
	var matchedFloorErr error
	for _, rawDir := range searchDirs {
		trimmed := strings.TrimSpace(rawDir)
		if trimmed == "" {
			continue
		}
		fi, err := os.Stat(trimmed)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("stat cartridge search dir %q: %w", trimmed, err)
		}
		if !fi.IsDir() {
			if IsEncryptedBundlePath(trimmed) {
				cart, matched, err := checkCandidateCartridge(trimmed, tag, seen, opts)
				if err != nil {
					var minErr *MinVersionError
					if matchedFloorErr == nil && errors.As(err, &minErr) && minErr.CapabilityTag == tag {
						matchedFloorErr = minErr
					}
					if matchedFloorErr == nil && isActionableEncryptedLoadError(err) {
						matchedFloorErr = err
					}
					continue
				}
				if matched {
					return cart, nil
				}
			}
			continue
		}

		// Case 1: trimmed is itself a Cartridge directory containing cartridge.yaml.
		if hasManifestFile(trimmed) {
			cart, matched, err := checkCandidateCartridge(trimmed, tag, seen, opts)
			if err != nil {
				return nil, err
			}
			if matched {
				return cart, nil
			}
			continue
		}

		// Case 2: trimmed is a parent directory (e.g. ./cartridges) containing */cartridge.yaml or *.cartridge.enc.
		entries, err := os.ReadDir(trimmed)
		if err != nil {
			return nil, fmt.Errorf("read cartridge search dir %q: %w", trimmed, err)
		}
		for _, entry := range entries {
			subPath := filepath.Join(trimmed, entry.Name())
			isEncFile := !entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), EncryptedBundleExt)
			if !isEncFile && !hasManifestFile(subPath) {
				continue
			}
			cart, matched, err := checkCandidateCartridge(subPath, tag, seen, opts)
			if err != nil {
				var minErr *MinVersionError
				if matchedFloorErr == nil && errors.As(err, &minErr) && minErr.CapabilityTag == tag {
					matchedFloorErr = minErr
				}
				if matchedFloorErr == nil && isEncFile && isActionableEncryptedLoadError(err) {
					if m, _, vErr := VerifyEncryptedBundle(subPath, opts); vErr == nil && m != nil && m.Metadata.CapabilityTag == tag {
						matchedFloorErr = err
					}
				}
				// Isolate broken/incompatible sibling bundles in a shared parent directory
				// so they cannot block discovery of a valid sibling matching capabilityTag.
				continue
			}
			if matched {
				return cart, nil
			}
		}
	}

	if matchedFloorErr != nil {
		return nil, matchedFloorErr
	}
	return nil, fmt.Errorf("%w: %q", ErrCartridgeNotFound, tag)
}

// DiscoverAll scans searchDirs in priority order and returns all valid
// Cartridges deduplicated by capability_tag (first occurrence wins) and sorted
// lexicographically by capability_tag.
func DiscoverAll(searchDirs []string) ([]*Cartridge, error) {
	return DiscoverAllWithOptions(searchDirs, LoadOptions{})
}

// DiscoverAllWithOptions behaves like DiscoverAll while honoring opts.AllowPrereleaseFloor.
func DiscoverAllWithOptions(searchDirs []string, opts LoadOptions) ([]*Cartridge, error) {
	seenDirs := make(map[string]struct{})
	byTag := make(map[string]*Cartridge)

	addDir := func(dir string) {
		absDir, err := filepath.Abs(dir)
		if err != nil {
			return
		}
		realDir := absDir
		if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
			realDir = resolved
		}
		if _, dup := seenDirs[realDir]; dup {
			return
		}
		seenDirs[realDir] = struct{}{}
		cart, err := LoadWithOptions(dir, opts)
		if err != nil {
			return
		}
		tag := cart.CapabilityTag()
		if _, exists := byTag[tag]; !exists {
			byTag[tag] = cart
		}
	}

	for _, rawDir := range searchDirs {
		trimmed := strings.TrimSpace(rawDir)
		if trimmed == "" {
			continue
		}
		fi, err := os.Stat(trimmed)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			if IsEncryptedBundlePath(trimmed) {
				addDir(trimmed)
			}
			continue
		}
		if hasManifestFile(trimmed) {
			addDir(trimmed)
			continue
		}
		entries, err := os.ReadDir(trimmed)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			subPath := filepath.Join(trimmed, entry.Name())
			if (!entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), EncryptedBundleExt)) || hasManifestFile(subPath) {
				addDir(subPath)
			}
		}
	}

	out := make([]*Cartridge, 0, len(byTag))
	for _, c := range byTag {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CapabilityTag() < out[j].CapabilityTag() })
	return out, nil
}

func hasManifestFile(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, ManifestFileName))
	return err == nil && !fi.IsDir()
}

func isActionableEncryptedLoadError(err error) bool {
	return errors.Is(err, ErrCustomerKeyRequired) ||
		errors.Is(err, ErrCustomerKeyMismatch) ||
		errors.Is(err, ErrEntitlementManifestRequired) ||
		errors.Is(err, ErrInvalidEntitlementSignature) ||
		errors.Is(err, ErrInvalidEntitlementManifest) ||
		errors.Is(err, ErrCartridgeNotEntitled) ||
		errors.Is(err, ErrCartridgeSubscriptionExpired) ||
		errors.Is(err, ErrCommercialModeDisallowed)
}

func checkCandidateCartridge(dir, wantTag string, seen map[string]struct{}, opts LoadOptions) (*Cartridge, bool, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, false, fmt.Errorf("resolve candidate cartridge %q: %w", dir, err)
	}
	realDir := absDir
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		realDir = resolved
	}
	if _, dup := seen[realDir]; dup {
		return nil, false, nil
	}
	seen[realDir] = struct{}{}

	if IsEncryptedBundlePath(dir) {
		// Authenticate Section 4 Ed25519 signature + Section 2 manifest first so we never
		// waste CPU or require customer keys for unrelated sibling .cartridge.enc tags.
		m, _, err := VerifyEncryptedBundle(dir, opts)
		if err != nil {
			return nil, false, fmt.Errorf("verify candidate encrypted cartridge %q: %w", dir, err)
		}
		if m.Metadata.CapabilityTag != wantTag {
			return nil, false, nil
		}
	}

	cart, err := LoadWithOptions(dir, opts)
	if err != nil {
		return nil, false, fmt.Errorf("load candidate cartridge %q: %w", dir, err)
	}
	if cart.Manifest.Metadata.CapabilityTag == wantTag {
		return cart, true, nil
	}
	return nil, false, nil
}

func loadSeedRecipesFile(path string, manifest *Manifest) ([]SeedRecipe, error) {
	return loadSeedRecipesFileWithOptions(path, manifest, false)
}

func loadSeedRecipesFileWithOptions(path string, manifest *Manifest, allowAuthoringIntentVariants bool) ([]SeedRecipe, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open seed file: %w", err)
	}
	defer f.Close()
	return parseSeedRecipesReader(f, manifest, allowAuthoringIntentVariants)
}

func parseSeedRecipesReader(r io.Reader, manifest *Manifest, allowAuthoringIntentVariants bool) ([]SeedRecipe, error) {
	scanner := bufio.NewScanner(r)
	// Allow up to 4 MiB per JSONL line so rich multi-function code patterns do not trip Scanner limits.
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var seeds []SeedRecipe
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		rawLine := strings.TrimSpace(scanner.Text())
		if rawLine == "" {
			continue
		}

		dec := json.NewDecoder(strings.NewReader(rawLine))
		dec.DisallowUnknownFields()

		var sr SeedRecipe
		if err := dec.Decode(&sr); err != nil {
			return nil, fmt.Errorf("line %d: decode seed recipe json: %w", lineNum, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("line %d: unexpected trailing JSON data", lineNum)
		}

		sr.Title = strings.TrimSpace(sr.Title)
		sr.Intent = strings.TrimSpace(sr.Intent)
		sr.CapabilityTag = strings.TrimSpace(sr.CapabilityTag)
		sr.LangStack = strings.TrimSpace(sr.LangStack)
		sr.SolutionPattern = strings.TrimSpace(sr.SolutionPattern)
		sr.SourceLicense = strings.TrimSpace(sr.SourceLicense)

		if sr.Title == "" {
			return nil, fmt.Errorf("line %d: seed recipe title is required", lineNum)
		}
		if sr.Intent == "" {
			return nil, fmt.Errorf("line %d (%q): seed recipe intent is required", lineNum, sr.Title)
		}
		if sr.CapabilityTag == "" {
			return nil, fmt.Errorf("line %d (%q): seed recipe capability_tag is required", lineNum, sr.Title)
		}
		if sr.CapabilityTag != manifest.Metadata.CapabilityTag {
			return nil, fmt.Errorf(
				"line %d (%q): seed recipe capability_tag %q must match cartridge capability_tag %q",
				lineNum, sr.Title, sr.CapabilityTag, manifest.Metadata.CapabilityTag,
			)
		}
		if sr.SolutionPattern == "" {
			return nil, fmt.Errorf("line %d (%q): seed recipe solution_pattern is required", lineNum, sr.Title)
		}
		if sr.SourceLicense == "" {
			return nil, fmt.Errorf("line %d (%q): seed recipe source_license is required", lineNum, sr.Title)
		}

		if manifest.Provenance.CleanRoom && !provenance.IsPermissiveOpenLicense(sr.SourceLicense) {
			return nil, fmt.Errorf(
				"line %d (%q): clean-room cartridge %q cannot include seed recipe with non-permissive license %q",
				lineNum, sr.Title, manifest.Metadata.Name, sr.SourceLicense,
			)
		}
		if sr.Trainable && !provenance.IsPermissiveOpenLicense(sr.SourceLicense) {
			return nil, fmt.Errorf(
				"line %d (%q): trainable seed recipe requires a permissive open license, got %q",
				lineNum, sr.Title, sr.SourceLicense,
			)
		}
		if len(sr.IntentVariants) > 0 && !allowAuthoringIntentVariants {
			return nil, fmt.Errorf(
				"line %d (%q): intent_variants is an authoring-only watermarking field and cannot appear in runtime recipes.jsonl",
				lineNum, sr.Title,
			)
		}

		seeds = append(seeds, sr)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan seed file: %w", err)
	}
	return seeds, nil
}

// resolveContainedFile verifies relPath is relative, neither traverses above
// rootDir via ".." nor escapes rootDir via symlinks, and points to an existing
// non-directory file inside rootDir.
func resolveContainedFile(rootDir, relPath string) (string, error) {
	return resolveContainedPath(rootDir, relPath, true, false)
}

func resolveContainedPath(rootDir, relPath string, mustExist bool, allowDir bool) (string, error) {
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		return "", errors.New("cartridge: empty asset path")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("%w: NUL byte in path %q", ErrPathEscapesCartridge, relPath)
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: absolute path %q is not allowed", ErrPathEscapesCartridge, relPath)
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("resolve cartridge root %q: %w", rootDir, err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("eval symlinks for cartridge root %q: %w", rootDir, err)
	}

	// Step 1: Lexical containment check prior to touching the target path.
	candidate := filepath.Join(absRoot, trimmed)
	if !isStrictSubpath(absRoot, candidate) {
		return "", fmt.Errorf("%w: %q escapes cartridge directory", ErrPathEscapesCartridge, relPath)
	}

	// Step 2: Handle optional Phase 2 paths that may not exist on disk yet,
	// while still catching symlink escapes on any existing ancestor directory
	// or dangling symlinks at candidate itself.
	lfi, lstatErr := os.Lstat(candidate)
	if !mustExist && errors.Is(lstatErr, os.ErrNotExist) {
		cur := filepath.Dir(candidate)
		for {
			if _, err := os.Lstat(cur); err == nil {
				realAncestor, err := filepath.EvalSymlinks(cur)
				if err != nil {
					return "", fmt.Errorf("%w: resolve ancestor for %q: %w", ErrPathEscapesCartridge, relPath, err)
				}
				if realAncestor != realRoot && !isStrictSubpath(realRoot, realAncestor) {
					return "", fmt.Errorf("%w: %q ancestor resolves outside cartridge directory", ErrPathEscapesCartridge, relPath)
				}
				return candidate, nil
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		return candidate, nil
	}

	// Step 3: Canonical symlink resolution on the target path.
	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if lstatErr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: broken or escaping symlink %q: %w", ErrPathEscapesCartridge, relPath, err)
		}
		return "", fmt.Errorf("resolve asset %q: %w", relPath, err)
	}
	if !isStrictSubpath(realRoot, realTarget) {
		return "", fmt.Errorf("%w: %q resolves outside cartridge directory", ErrPathEscapesCartridge, relPath)
	}

	fi, err := os.Stat(realTarget)
	if err != nil {
		return "", fmt.Errorf("stat asset %q: %w", relPath, err)
	}
	if !allowDir && fi.IsDir() {
		return "", fmt.Errorf("cartridge asset %q is a directory, expected regular file", relPath)
	}
	return realTarget, nil
}

// isStrictSubpath reports whether child is strictly inside parent (never equal
// to parent and never traversing "../" outside parent). Using filepath.Rel
// avoids naive prefix bugs such as "/tmp/cart" matching "/tmp/cart-evil".
func isStrictSubpath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}
