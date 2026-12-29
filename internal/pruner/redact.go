package pruner

import (
	"path/filepath"
	"regexp"
	"strings"
)

var (
	rePEMPrivateKey  = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reGaltPrivateKey = regexp.MustCompile(`\bgalt-(?:x25519|ed25519)-priv:[A-Za-z0-9_.:+/=-]{16,}`)
	reStripeKey      = regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`)
	reVendorSKKey    = regexp.MustCompile(`\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}\b`)
	reAWSAccessKey   = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGoogleAPIKey   = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`)
	reVCSAndSaaSTok  = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|hf_[A-Za-z0-9]{20,}|(?:gf|fb|if)_(?:live|test)_[A-Za-z0-9_-]{12,}|galt_(?:seat|ci|ami|sub)_[A-Za-z0-9_-]{12,})\b`)
	reJWT            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	reBearerToken    = regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._~+/-]{16,}=*)`)
	reConnURI        = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|amqps|mongodb(?:\+srv)?)://[^/\s:@]*:)([^@\s/]{6,})(@)`)
	reSecretKV       = regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|secret[_-]?key|db[_-]?secret|jwt[_-]?secret)|[A-Za-z0-9_.-]+[_-]pwd)(\s*[:=]\s*)(["']?)([^\s"',;\r\n]{8,})(["']?)`)
	reUnixHomePath   = regexp.MustCompile(`/(?:home|Users)/([A-Za-z0-9._-]+)(/|$)`)
)

// Guest VM, Linux distro default, and container service accounts whose `/home/<acct>`
// paths represent target deployment artifacts (Vagrantfile, Ansible, Dockerfile)
// rather than the operator's personal workstation username.
var guestOrServiceHomeUsers = map[string]bool{
	"vagrant":   true,
	"ubuntu":    true,
	"rocky":     true,
	"fedora":    true,
	"debian":    true,
	"arch":      true,
	"centos":    true,
	"almalinux": true,
	"alpine":    true,
	"ec2-user":  true,
	"app":       true,
	"appuser":   true,
	"nonroot":   true,
	"nobody":    true,
	"postgres":  true,
	"redis":     true,
	"node":      true,
	"python":    true,
	"go":        true,
	"rust":      true,
	"runner":    true,
	"ansible":   true,
	"git":       true,
}

// IsSensitiveCredentialPath reports whether relPath names a secret/credential file
// (.env, SSH/TLS private keys, kubeconfig, cloud/CLI auth files) that must never be
// read directly into model prompts, review briefs, or temporary staging directories.
func IsSensitiveCredentialPath(relPath string) bool {
	norm := strings.ToLower(filepath.ToSlash(strings.TrimSpace(relPath)))
	if norm == "" {
		return false
	}
	base := filepath.Base(norm)
	if base == ".env.example" || base == ".env.sample" || base == ".env.template" || base == ".env.dist" {
		return false
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	if base == "id_rsa" || base == "id_ed25519" || base == "id_ecdsa" || base == "id_dsa" ||
		base == ".netrc" || base == ".npmrc" || base == ".pypirc" ||
		base == ".claude.json" || base == ".claude" || base == ".codex" || base == ".cursor" || base == ".gemini" ||
		base == "application_default_credentials.json" ||
		base == "credentials.json" || base == "kubeconfig" ||
		(strings.HasPrefix(base, "service-account") && strings.HasSuffix(base, ".json")) ||
		strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") ||
		strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") ||
		strings.HasSuffix(base, ".kubeconfig") {
		return true
	}
	if strings.Contains(norm, ".aws/credentials") || strings.Contains(norm, ".kube/config") ||
		strings.HasPrefix(norm, ".claude/") || strings.Contains(norm, "/.claude/") ||
		strings.HasPrefix(norm, ".codex/") || strings.Contains(norm, "/.codex/") ||
		strings.HasPrefix(norm, ".cursor/") || strings.Contains(norm, "/.cursor/") ||
		strings.HasPrefix(norm, ".gemini/") || strings.Contains(norm, "/.gemini/") ||
		strings.HasPrefix(norm, ".vagrant/machines/") || strings.Contains(norm, "/.vagrant/machines/") ||
		strings.Contains(norm, "antigravity-cli/") || strings.Contains(norm, "gcloud/credentials") ||
		strings.Contains(norm, "gcloud/access_tokens") {
		return true
	}
	return false
}

// RedactSecrets deterministically scrubs raw credentials, bearer tokens, JWTs,
// PEM private keys, connection-URI passwords, and literal key/password assignments
// from text before it enters an LLM context window, terminal demo log, or cloud
// escalation payload. It returns the sanitized text and exact redaction count.
func RedactSecrets(text string) (string, int) {
	if text == "" {
		return "", 0
	}
	count := 0
	out := text

	replaceAll := func(re *regexp.Regexp, placeholder string) {
		out = re.ReplaceAllStringFunc(out, func(m string) string {
			if strings.Contains(m, "[REDACTED") {
				return m
			}
			count++
			return placeholder
		})
	}

	replaceAll(rePEMPrivateKey, "[REDACTED_PRIVATE_KEY]")
	replaceAll(reGaltPrivateKey, "[REDACTED_PRIVATE_KEY]")
	replaceAll(reStripeKey, "[REDACTED_API_KEY]")
	replaceAll(reVendorSKKey, "[REDACTED_API_KEY]")
	replaceAll(reAWSAccessKey, "[REDACTED_AWS_KEY]")
	replaceAll(reGoogleAPIKey, "[REDACTED_GCP_KEY]")
	replaceAll(reVCSAndSaaSTok, "[REDACTED_TOKEN]")
	replaceAll(reJWT, "[REDACTED_JWT]")

	out = reConnURI.ReplaceAllStringFunc(out, func(m string) string {
		sub := reConnURI.FindStringSubmatch(m)
		if len(sub) < 4 || isNonSecretPlaceholder(sub[2]) {
			return m
		}
		count++
		return sub[1] + "[REDACTED_URI_SECRET]" + sub[3]
	})

	out = reBearerToken.ReplaceAllStringFunc(out, func(m string) string {
		sub := reBearerToken.FindStringSubmatch(m)
		if len(sub) < 3 || isNonSecretPlaceholder(sub[2]) {
			return m
		}
		count++
		return sub[1] + "[REDACTED_BEARER]"
	})

	out = reSecretKV.ReplaceAllStringFunc(out, func(m string) string {
		sub := reSecretKV.FindStringSubmatch(m)
		if len(sub) < 6 || isNonSecretPlaceholder(sub[4]) {
			return m
		}
		lowerKey := strings.ToLower(sub[1])
		if strings.HasSuffix(lowerKey, "pwd") &&
			(strings.HasPrefix(sub[4], "/") || strings.HasPrefix(sub[4], "./") || strings.HasPrefix(sub[4], "~/")) {
			return m
		}
		if (strings.HasSuffix(lowerKey, "dbsecret") ||
			strings.HasSuffix(lowerKey, "db_secret") ||
			strings.HasSuffix(lowerKey, "db-secret") ||
			strings.HasSuffix(lowerKey, "dbsecretkey") ||
			strings.HasSuffix(lowerKey, "db_secret_key") ||
			strings.HasSuffix(lowerKey, "db-secret-key") ||
			strings.HasSuffix(lowerKey, "secretkeyref") ||
			strings.HasSuffix(lowerKey, "secret_key_ref")) &&
			isK8sResourceIdentifier(sub[4]) {
			return m
		}
		count++
		return sub[1] + sub[2] + sub[3] + "[REDACTED_SECRET]" + sub[5]
	})

	return out, count
}

// MaskHomePaths replaces literal `/home/<user>/` and `/Users/<user>/` prefixes
// with `~/` for personal workstation usernames while preserving guest VM and
// container role accounts (`/home/vagrant`, `/home/appuser`, `/home/postgres`, etc.).
func MaskHomePaths(text string) string {
	if text == "" {
		return ""
	}
	return reUnixHomePath.ReplaceAllStringFunc(text, func(m string) string {
		sub := reUnixHomePath.FindStringSubmatch(m)
		if len(sub) >= 2 && guestOrServiceHomeUsers[strings.ToLower(sub[1])] {
			return m
		}
		if strings.HasSuffix(m, "/") {
			return "~/"
		}
		return "~"
	})
}

// SanitizeContextText runs both RedactSecrets and MaskHomePaths in sequence.
func SanitizeContextText(text string) (sanitized string, secretsRedacted int) {
	red, n := RedactSecrets(text)
	return MaskHomePaths(red), n
}

// CountLeakedSecrets verifies post-redaction text and returns the count of any
// remaining raw credential matches (expected to be 0).
func CountLeakedSecrets(text string) int {
	_, remaining := RedactSecrets(text)
	return remaining
}

func isNonSecretPlaceholder(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return true
	}
	lower := strings.ToLower(v)
	if strings.Contains(v, "[REDACTED") ||
		strings.HasPrefix(v, "$") ||
		strings.HasPrefix(v, "<") ||
		strings.HasPrefix(v, "{") ||
		strings.Contains(lower, "os.getenv") ||
		strings.Contains(lower, "process.env") ||
		strings.Contains(lower, "example") ||
		strings.Contains(lower, "placeholder") ||
		strings.Contains(lower, "changeme") ||
		strings.HasSuffix(lower, "_env") {
		return true
	}
	switch lower {
	case "true", "false", "null", "nil", "none", "undefined", "required", "optional", "string":
		return true
	}
	// Go/Python identifier references like `cfg.APIKey` or `req.AccessToken` without spaces/digits
	// that look like code variable access rather than raw secret literals.
	if strings.Contains(v, ".") && !strings.ContainsAny(v, "0123456789/+=") {
		return true
	}
	if strings.HasSuffix(v, ")") && strings.Contains(v, "(") {
		return true
	}
	return false
}

// isK8sResourceIdentifier detects Kubernetes Secret/ConfigMap DNS-1123 object
// names (e.g. "tasks-db-app", "postgres-db-secret", "openbao-tls") assigned to
// manifest config fields like `dbSecret` so Jsonnet/Ansible resource references
// are not mistaken for literal passwords, while actual mixed-case/high-entropy
// credentials continue to be redacted.
func isK8sResourceIdentifier(val string) bool {
	v := strings.TrimSpace(val)
	if len(v) < 4 || len(v) > 63 {
		return false
	}
	hasHyphen := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		case c == '-' && i > 0 && i < len(v)-1:
			hasHyphen = true
		default:
			return false
		}
	}
	if !hasHyphen {
		return false
	}
	for _, suffix := range []string{
		"-app", "-secret", "-secrets", "-creds", "-credentials",
		"-config", "-tls", "-cert", "-certs", "-ca", "-db", "-rw", "-ro",
		"-uri", "-dsn", "-url", "-key",
	} {
		if strings.HasSuffix(v, suffix) {
			return true
		}
	}
	return false
}
