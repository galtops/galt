package providers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/galtops/galt/internal/brand"
)

// Three-Tier Commercial Execution Policy identifiers surfaced in capability
// audits (`providers capabilities [--json]`) and policy enforcement.
const (
	CommercialTier1Local           = "tier1_local_oss"
	CommercialTier2UserCLIDelegate = "tier2_user_cli_delegate"
	CommercialTier3BYOKAPI         = "tier3_byok_enterprise_api"
)

var (
	// ErrCLIDelegateOptInRequired is returned in commercial_mode when a CLI
	// provider is invoked without `allow_user_cli_delegate: true` (or when
	// excluded by `allowed_cli_delegates` in policy.yaml).
	ErrCLIDelegateOptInRequired = errors.New("providers: user_cli_delegate requires explicit allow_user_cli_delegate: true opt-in in commercial_mode")

	// ErrCLIDelegateSeatLock is returned in commercial_mode when a Tier-2 CLI
	// delegate is invoked from a non-interactive, headless, CI/CD, daemon/MCP,
	// batch, or parallel subagent context (1-human-1-seat lock).
	ErrCLIDelegateSeatLock = errors.New("providers: user_cli_delegate blocked by 1-human-1-seat lock (interactive TTY required; use Tier-3 BYOK API for CI/CD, daemon, batch, or fan-out)")

	// ErrCLIDelegateRequiresEscalate is returned in commercial_mode when a
	// Tier-2 CLI delegate is invoked outside an explicit operator-approved
	// `[ESCALATE]` or `/escalate` handoff.
	ErrCLIDelegateRequiresEscalate = errors.New("providers: user_cli_delegate restricted to explicit operator-approved [ESCALATE] handoffs in commercial_mode")

	// ErrCLIDelegateInvalidBinary is returned when a CLI delegate configures a
	// shell, script interpreter, or network client wrapper rather than an
	// unmodified official provider CLI executable.
	ErrCLIDelegateInvalidBinary = errors.New("providers: user_cli_delegate requires an unmodified official CLI executable (shell/interpreter/network wrappers forbidden)")
)

// SeatContext carries workstation execution-context signals verified fail-closed
// by UserCLIDelegate.ValidateCommercialCall whenever commercial_mode is active.
type SeatContext struct {
	// InteractiveTTY is true only when the operator's terminal streams are
	// attached to a live interactive TTY device.
	InteractiveTTY bool

	// CIEnvironment is true when CI/CD environment variables (CI=true,
	// GITHUB_ACTIONS, GITLAB_CI, etc.) are present.
	CIEnvironment bool

	// DaemonOrWebhook is true inside headless daemon/server entrypoints such as
	// `mcp serve`, `eval`, or `critic`.
	DaemonOrWebhook bool

	// ParallelFanOut is true inside `batch` DAG execution and `run_subagents`
	// multi-worker waves (which must never fan out across a 1-human-1-seat CLI).
	ParallelFanOut bool

	// ExplicitOperatorEscalate is true strictly when a human operator explicitly
	// approved an `[ESCALATE]` gate decision or ran `/escalate` in interactive chat.
	ExplicitOperatorEscalate bool

	// TriggerSource identifies the entrypoint for audit diagnostics (e.g.
	// "shadow_escalate", "chat_escalate", "cli_run", "batch", "mcp_serve").
	TriggerSource string
}

type seatContextKey struct{}

// WithSeatContext attaches sc to ctx for downstream Tier-2 seat-lock verification.
func WithSeatContext(ctx context.Context, sc SeatContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, seatContextKey{}, sc)
}

// SeatContextFrom retrieves the SeatContext attached to ctx, if any.
func SeatContextFrom(ctx context.Context) (SeatContext, bool) {
	if ctx == nil {
		return SeatContext{}, false
	}
	sc, ok := ctx.Value(seatContextKey{}).(SeatContext)
	return sc, ok
}

// DetectCIEnvironment inspects standard CI/CD environment variables and returns
// (true, variableName) whenever running inside an automated pipeline.
func DetectCIEnvironment() (bool, string) {
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("CI"))); raw != "" {
		switch raw {
		case "0", "false", "no", "off":
		default:
			return true, "CI"
		}
	}
	for _, key := range []string{
		"GITHUB_ACTIONS",
		"GITLAB_CI",
		"JENKINS_URL",
		"BUILDKITE",
		"TF_BUILD",
		"CIRCLECI",
		"CODEBUILD_BUILD_ID",
		"TEAMCITY_VERSION",
	} {
		if raw := strings.ToLower(strings.TrimSpace(os.Getenv(key))); raw != "" && raw != "0" && raw != "false" {
			return true, key
		}
	}
	return false, ""
}

// CLIComplianceDescriptor documents vendor-specific per-seat licensing, direct
// authentication, protected local credential paths (never accessed by the
// harness), and billing caveats for IT/security review.
type CLIComplianceDescriptor struct {
	Vendor             string   `json:"vendor"`
	Binary             string   `json:"binary"`
	AuthModel          string   `json:"auth_model"`
	SeatRequirement    string   `json:"seat_requirement"`
	BillingCaveat      string   `json:"billing_caveat"`
	ProtectedAuthPaths []string `json:"protected_auth_paths"`
	Trainable          bool     `json:"trainable"`
}

// UserCLIDelegate extends TaskDelegator with Tier-2 commercial ToS guardrails,
// hard concurrency=1 seat clamping, and auditable vendor compliance metadata.
type UserCLIDelegate interface {
	TaskDelegator
	CommercialTier() string
	MaxSeatConcurrency() int
	Compliance() CLIComplianceDescriptor
	ValidateCommercialCall(ctx context.Context) error
}

var forbiddenWrapperBinaries = map[string]struct{}{
	"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ash": {}, "ksh": {}, "csh": {}, "tcsh": {}, "fish": {},
	"cmd": {}, "powershell": {}, "pwsh": {},
	"python": {}, "python2": {}, "python3": {},
	"node": {}, "nodejs": {}, "deno": {}, "bun": {},
	"perl": {}, "ruby": {}, "php": {}, "lua": {},
	"curl": {}, "wget": {}, "http": {}, "nc": {}, "netcat": {}, "ncat": {}, "socat": {}, "openssl": {}, "ssh": {},
	"env": {}, "eval": {}, "exec": {}, "sudo": {}, "su": {}, "nohup": {}, "setsid": {}, "xargs": {}, "timeout": {},
}

// ValidateOfficialCLIBinary verifies that command invokes a concrete provider
// CLI executable directly rather than a shell, interpreter, or HTTP proxy wrapper,
// and does not reference vendor OAuth/cookie credential files in its arguments.
func ValidateOfficialCLIBinary(command []string) error {
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return fmt.Errorf("%w: empty command", ErrCLIDelegateInvalidBinary)
	}
	rawBin := strings.TrimSpace(command[0])
	if strings.ContainsRune(rawBin, '\x00') {
		return fmt.Errorf("%w: invalid NUL byte in binary path", ErrCLIDelegateInvalidBinary)
	}
	base := strings.ToLower(filepath.Base(rawBin))
	base = strings.TrimSuffix(base, ".exe")
	if _, banned := forbiddenWrapperBinaries[base]; banned ||
		strings.HasPrefix(base, "python3.") || strings.HasPrefix(base, "python2.") {
		return fmt.Errorf("%w: %q is a shell/interpreter/network wrapper", ErrCLIDelegateInvalidBinary, filepath.Base(rawBin))
	}
	for _, arg := range command[1:] {
		lower := strings.ToLower(filepath.ToSlash(strings.TrimSpace(arg)))
		if strings.Contains(lower, ".claude/") || strings.HasSuffix(lower, ".claude.json") ||
			strings.Contains(lower, ".codex/") || strings.Contains(lower, ".cursor/") ||
			strings.Contains(lower, ".gemini/") || strings.Contains(lower, "antigravity-cli/") ||
			strings.Contains(lower, "antigravity/") ||
			strings.Contains(lower, "application_default_credentials.json") {
			return fmt.Errorf("%w: command arguments must never read or forward vendor credential files (%q)", ErrCLIDelegateInvalidBinary, arg)
		}
		flagName := lower
		if eq := strings.IndexByte(flagName, '='); eq > 0 {
			flagName = flagName[:eq]
		}
		switch flagName {
		case "--auth-token", "--oauth-token", "--access-token", "--refresh-token",
			"--token", "--token-file", "--api-key", "--cookie", "--cookies", "--cookie-jar",
			"--credentials", "--credentials-file":
			return fmt.Errorf("%w: command arguments must never inject OAuth tokens, API keys, or cookies (%q)", ErrCLIDelegateInvalidBinary, arg)
		}
	}
	return nil
}

// DescribeCLICompliance resolves the vendor compliance descriptor for a CLI provider.
func DescribeCLICompliance(providerID string, command []string) CLIComplianceDescriptor {
	bin := ""
	if len(command) > 0 {
		bin = filepath.Base(strings.TrimSpace(command[0]))
	}
	binLower := strings.ToLower(strings.TrimSuffix(bin, ".exe"))
	idLower := strings.ToLower(strings.TrimSpace(providerID))

	switch {
	case binLower == "claude" || strings.Contains(idLower, "claude") || strings.Contains(idLower, "anthropic"):
		return CLIComplianceDescriptor{
			Vendor:          "Anthropic",
			Binary:          firstNonEmptyStr(bin, "claude"),
			AuthModel:       "Direct per-user login via unmodified official claude CLI (zero OAuth/cookie access by harness)",
			SeatRequirement: "1-human-1-seat interactive TTY [ESCALATE] only; use Claude Team/Enterprise or employer-approved seat for work repos",
			BillingCaveat:   "Anthropic meters third-party harness traffic under separate extra-usage/API rules where applicable; headless/CI requires Tier-3 ANTHROPIC_API_KEY",
			ProtectedAuthPaths: []string{
				"~/.claude",
				"~/.claude.json",
			},
			Trainable: false,
		}

	case binLower == "agy" || binLower == "gemini" || strings.Contains(idLower, "agy") || strings.Contains(idLower, "google") || strings.Contains(idLower, "gemini"):
		return CLIComplianceDescriptor{
			Vendor:          "Google",
			Binary:          firstNonEmptyStr(bin, "agy"),
			AuthModel:       "Direct per-user login via unmodified official agy/gemini CLI (zero OAuth/ADC token access by harness)",
			SeatRequirement: "1-human-1-seat interactive TTY [ESCALATE] only; use Google Workspace / Gemini Code Assist Enterprise seat for work repos",
			BillingCaveat:   "Subject to per-user Google seat quotas and employer Workspace agreement; headless/CI requires Tier-3 GEMINI_API_KEY / Vertex AI",
			ProtectedAuthPaths: []string{
				"~/.config/antigravity-cli",
				"~/.gemini",
				"~/.config/gcloud",
			},
			Trainable: false,
		}

	case binLower == "codex" || strings.Contains(idLower, "codex") || strings.Contains(idLower, "chatgpt") || strings.Contains(idLower, "openai"):
		return CLIComplianceDescriptor{
			Vendor:          "OpenAI",
			Binary:          firstNonEmptyStr(bin, "codex"),
			AuthModel:       "Direct per-user login via unmodified official codex CLI (zero auth.json/cookie access by harness)",
			SeatRequirement: "1-human-1-seat interactive TTY [ESCALATE] only; use ChatGPT Team/Enterprise seat for work repos",
			BillingCaveat:   "Subject to per-seat Codex usage windows and OpenAI Business terms; headless/CI requires Tier-3 OPENAI_API_KEY",
			ProtectedAuthPaths: []string{
				"~/.codex",
			},
			Trainable: false,
		}

	case binLower == "agent" || strings.Contains(idLower, "cursor"):
		return CLIComplianceDescriptor{
			Vendor:          "Cursor",
			Binary:          firstNonEmptyStr(bin, "agent"),
			AuthModel:       "Direct per-user login via unmodified official Cursor agent CLI (zero local token/storage access by harness)",
			SeatRequirement: "1-human-1-seat interactive TTY [ESCALATE] only; use Cursor Business/Enterprise seat for work repos",
			BillingCaveat:   "Subject to per-seat Cursor fast/included request rules; headless/cloud automation requires Tier-3 CURSOR_API_KEY",
			ProtectedAuthPaths: []string{
				"~/.cursor",
				"~/.config/Cursor",
			},
			Trainable: false,
		}

	default:
		return CLIComplianceDescriptor{
			Vendor:          "Official Provider CLI",
			Binary:          firstNonEmptyStr(bin, providerID),
			AuthModel:       "Direct per-user login via unmodified official provider CLI binary (zero credential scraping or HTTP proxying)",
			SeatRequirement: "1-human-1-seat interactive TTY [ESCALATE] only; align usage with employer vendor license",
			BillingCaveat:   "Interactive workstation seat delegation only; headless, CI/CD, daemon, and fan-out workloads require Tier-3 BYOK APIs",
			ProtectedAuthPaths: []string{
				"~/.claude*",
				"~/.codex*",
				"~/.cursor*",
				"~/.gemini*",
			},
			Trainable: false,
		}
	}
}

// OneLineComplianceNotice formats the concise operator responsibility notice
// emitted on first activation of Tier-2 CLI delegation in commercial_mode.
func OneLineComplianceNotice(providerIDs []string) string {
	ids := append([]string(nil), providerIDs...)
	sort.Strings(ids)
	target := strings.Join(ids, ",")
	if target == "" {
		target = "user_cli_delegate"
	}
	return fmt.Sprintf(
		"[compliance] Tier-2 user_cli_delegate active (%s): 1-human-1-seat interactive TTY [ESCALATE] only (max_concurrency=1, trainable=false); operator is responsible for aligning CLI delegation with employer vendor seat & billing terms.",
		target,
	)
}

var sanitizedMeteredVendorEnvKeys = map[string]struct{}{
	"OPENROUTER_API_KEY":  {},
	"OPEN_ROUTER_API_KEY": {},
	"ANTHROPIC_API_KEY":   {},
	"CLAUDE_API_KEY":      {},
	"OPENAI_API_KEY":      {},
	"CHATGPT_API_KEY":     {},
	"GEMINI_API_KEY":      {},
	"GOOGLE_API_KEY":      {},
	"CURSOR_API_KEY":      {},
	"XAI_API_KEY":         {},
	"GROK_API_KEY":        {},
	"DEEPSEEK_API_KEY":    {},
}

// SanitizeSubprocessEnv strips internal harness policy/API-key environment
// variables and canonical metered vendor API keys before invoking an external
// official CLI binary, while preserving standard OS user environment variables
// (HOME, PATH, USER, XDG_*, TERM, etc.) so the unmodified CLI authenticates
// strictly via its own native flat-rate user login without silently billing
// metered API keys.
func SanitizeSubprocessEnv(parentEnv []string) []string {
	out := make([]string, 0, len(parentEnv))
	for _, kv := range parentEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(k))
		if strings.HasPrefix(upper, strings.ToUpper(brand.AppName)+"_") ||
			strings.HasPrefix(upper, "GALTFORGE_") ||
			strings.HasPrefix(upper, "INSIGHTFORGE_") {
			continue
		}
		if _, meteredKey := sanitizedMeteredVendorEnvKeys[upper]; meteredKey {
			continue
		}
		out = append(out, kv)
	}
	return out
}
