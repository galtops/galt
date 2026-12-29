package providers

import (
	"context"
	"fmt"
	"strings"
)

type byokContextKey struct{}

// WithBYOKKeys returns a derived context carrying caller-supplied Bring-Your-Own-Key
// (BYOK) credentials strictly in memory (zero disk or SQLite persistence).
//
// Map keys may be either provider IDs (e.g. "chatgpt_api", "anthropic_api",
// "google_gemini_api", "cursor_cloud_api") or canonical environment variable
// names (e.g. "OPENAI_API_KEY", "CHATGPT_API_KEY", "ANTHROPIC_API_KEY",
// "GEMINI_API_KEY", "CURSOR_API_KEY", "XAI_API_KEY", "OPENROUTER_API_KEY").
func WithBYOKKeys(ctx context.Context, keys map[string]string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	merged := make(map[string]string)
	if prev, ok := ctx.Value(byokContextKey{}).(map[string]string); ok {
		for k, v := range prev {
			merged[k] = v
		}
	}
	for k, v := range keys {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm == "" {
			continue
		}
		trimmedVal := strings.TrimSpace(v)
		if trimmedVal == "" {
			delete(merged, norm)
		} else {
			merged[norm] = trimmedVal
		}
	}
	return context.WithValue(ctx, byokContextKey{}, merged)
}

// ResolveBYOKKey resolves the effective API key for a provider turn, checking
// context-scoped in-memory BYOK credentials first (by providerID, apiKeyEnv,
// and vendor-standard env aliases) before falling back to staticFallback.
func ResolveBYOKKey(
	ctx context.Context,
	providerID string,
	apiKeyEnv string,
	apiFormat string,
	baseURL string,
	staticFallback string,
) string {
	if ctx != nil {
		if m, ok := ctx.Value(byokContextKey{}).(map[string]string); ok && len(m) > 0 {
			for _, cand := range candidateBYOKLookupKeys(providerID, apiKeyEnv, apiFormat, baseURL) {
				if val, exists := m[strings.ToLower(strings.TrimSpace(cand))]; exists && strings.TrimSpace(val) != "" {
					return strings.TrimSpace(val)
				}
			}
		}
	}
	return strings.TrimSpace(staticFallback)
}

// CanonicalVendorEnvVars returns the ordered environment variable names checked
// for a given ProviderSpec (explicit APIKeyEnv first, followed by standard
// vendor BYOK aliases such as OPENAI_API_KEY / CHATGPT_API_KEY).
func CanonicalVendorEnvVars(spec ProviderSpec) []string {
	raw := candidateBYOKLookupKeys(spec.ID, spec.APIKeyEnv, spec.EffectiveAPIFormat(), spec.BaseURL)
	var out []string
	seen := make(map[string]struct{}, len(raw))
	for _, k := range raw {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" || !strings.Contains(trimmed, "_") || strings.ToUpper(trimmed) != trimmed {
			continue
		}
		if _, dup := seen[trimmed]; !dup {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}

func candidateBYOKLookupKeys(providerID, apiKeyEnv, apiFormat, baseURL string) []string {
	var keys []string
	if id := strings.TrimSpace(providerID); id != "" {
		keys = append(keys, id)
	}
	if env := strings.TrimSpace(apiKeyEnv); env != "" {
		keys = append(keys, env)
	}
	lowerID := strings.ToLower(strings.TrimSpace(providerID))
	lowerURL := strings.ToLower(strings.TrimSpace(baseURL))

	switch strings.ToLower(strings.TrimSpace(apiFormat)) {
	case APIFormatAnthropicMessages:
		keys = append(keys, "ANTHROPIC_API_KEY", "CLAUDE_API_KEY")
	case APIFormatGoogleGemini:
		keys = append(keys, "GEMINI_API_KEY", "GOOGLE_API_KEY")
	case APIFormatCursorCloudAgents:
		keys = append(keys, "CURSOR_API_KEY")
	default:
		if strings.Contains(lowerURL, "api.openai.com") || strings.Contains(lowerID, "openai") || strings.Contains(lowerID, "chatgpt") {
			keys = append(keys, "OPENAI_API_KEY", "CHATGPT_API_KEY")
		}
		if strings.Contains(lowerURL, "openrouter.ai") || strings.EqualFold(lowerID, "openrouter") {
			keys = append(keys, "OPENROUTER_API_KEY", "OPEN_ROUTER_API_KEY")
		}
		if strings.Contains(lowerURL, "api.x.ai") || strings.Contains(lowerID, "grok") || strings.Contains(lowerID, "xai") {
			keys = append(keys, "XAI_API_KEY", "GROK_API_KEY")
		}
		if strings.Contains(lowerURL, "api.deepseek.com") || strings.Contains(lowerID, "deepseek") {
			keys = append(keys, "DEEPSEEK_API_KEY")
		}
		if strings.Contains(lowerURL, "galtforge") || strings.Contains(lowerID, "galtforge") {
			keys = append(keys, "GALTFORGE_API_KEY")
		}
		if strings.Contains(lowerURL, "insightforge") || strings.Contains(lowerID, "insightforge") {
			keys = append(keys, "INSIGHTFORGE_API_KEY")
		}
	}
	return keys
}

// MaskSecretKey returns a non-reversible masked preview of a secret API key
// safe for terminal status tables (never exposing full credentials).
func MaskSecretKey(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return "(not set)"
	}
	if len(s) <= 10 {
		return fmt.Sprintf("(set, %d chars)", len(s))
	}
	return s[:4] + "..." + s[len(s)-4:]
}
