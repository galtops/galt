package agent

import (
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/galtops/galt/internal/pruner"
)

// EvaluateReadOnlyShellPolicy enforces non-mutating live infrastructure discovery
// and auditing rules for `--shell readonly` (`ShellModeReadOnly`).
//
// Invariants:
//  1. Hard workstation guardrails (`EvaluateShellGuardrailsWithPolicy`) ALWAYS run first.
//  2. Output redirections (`>`, `>>`, `tee`), pipes into shells/interpreters, mutating
//     orchestrator/cloud verbs, and secret-value dump commands (`kubectl get secret -o yaml`,
//     `aws secretsmanager get-secret-value`, `ssm get-parameter --with-decryption`,
//     `gcloud secrets versions access`, `az keyvault secret show`, `tofu state pull`)
//     are deterministically blocked.
func EvaluateReadOnlyShellPolicy(argv []string) error {
	return evaluateReadOnlyDepth(argv, 0)
}

func evaluateReadOnlyDepth(argv []string, depth int) error {
	if depth > 5 {
		return fmt.Errorf("%w: readonly shell mode forbids excessive command nesting", ErrShellBlockedByGuardrail)
	}
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return fmt.Errorf("%w: readonly shell mode requires a non-empty command", ErrShellBlockedByGuardrail)
	}

	// Strip pure leading KEY=VAL env assignments or harmless read-only wrappers (env, timeout).
	cur := stripReadOnlyWrappers(argv)
	if len(cur) == 0 {
		return fmt.Errorf("%w: readonly shell mode requires a target binary", ErrShellBlockedByGuardrail)
	}

	// Reject any literal redirection operators passed as standalone tokens.
	for _, tok := range cur {
		t := strings.TrimSpace(tok)
		if t == ">" || t == ">>" || t == ">|" || t == "&>" || t == "&>>" || t == "2>" || t == "2>>" ||
			strings.HasPrefix(t, ">") || strings.HasPrefix(t, "1>") || strings.HasPrefix(t, "2>") {
			return fmt.Errorf("%w: readonly shell mode forbids output redirection (%q)", ErrShellBlockedByGuardrail, tok)
		}
	}

	bin := strings.ToLower(filepath.Base(strings.TrimSpace(cur[0])))
	args := cur[1:]

	// Shell interpreter `-c`: reject raw redirection characters outside quotes and
	// validate every sub-segment in pipelines / chains.
	if isShellInterpreter(bin) {
		var script string
		foundC := false
		for i := 0; i < len(args); i++ {
			ft := strings.TrimSpace(args[i])
			if (ft == "-c" || (strings.HasPrefix(ft, "-") && !strings.HasPrefix(ft, "--") && strings.Contains(ft, "c"))) && i+1 < len(args) {
				script = args[i+1]
				foundC = true
				break
			}
		}
		if !foundC {
			return fmt.Errorf("%w: readonly shell mode forbids interactive/file shell execution (%q)", ErrShellBlockedByGuardrail, bin)
		}
		if hasUnquotedRedirectionOrSubshellWrite(script) {
			return fmt.Errorf("%w: readonly shell mode forbids shell output redirection or command substitution writes", ErrShellBlockedByGuardrail)
		}
		segs := splitShellScriptSegments(script)
		if len(segs) == 0 {
			return fmt.Errorf("%w: readonly shell mode forbids empty shell script", ErrShellBlockedByGuardrail)
		}
		for _, seg := range segs {
			if len(seg) == 1 && (seg[0] == "(" || seg[0] == ")") {
				continue
			}
			if err := evaluateReadOnlyDepth(seg, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	// Double-check every path-like argument against sensitive credential files.
	for _, a := range args {
		trimmed := strings.TrimSpace(a)
		if trimmed == "" || strings.HasPrefix(trimmed, "-") {
			if eq := strings.IndexByte(trimmed, '='); eq > 0 {
				trimmed = strings.TrimSpace(trimmed[eq+1:])
			} else {
				continue
			}
		}
		if pruner.IsSensitiveCredentialPath(trimmed) {
			return fmt.Errorf("%w: readonly shell mode blocks reading sensitive credential path %q", ErrShellBlockedByGuardrail, a)
		}
	}

	switch bin {
	case "kubectl":
		return validateReadOnlyKubectl(args)
	case "helm":
		return validateReadOnlyHelm(args)
	case "tk":
		return validateReadOnlyTanka(args)
	case "jsonnet":
		if hasAnyFlagPrefixCI(args, "-o", "--output-file", "-m", "--multi", "--create-output-dirs") {
			return fmt.Errorf("%w: readonly shell mode forbids jsonnet file output flags", ErrShellBlockedByGuardrail)
		}
		return nil
	case "tofu", "terraform", "terragrunt":
		return validateReadOnlyIaC(bin, args)
	case "aws":
		return validateReadOnlyAWS(args)
	case "gcloud":
		return validateReadOnlyGCloud(args)
	case "az":
		return validateReadOnlyAzure(args)
	case "doctl":
		return validateReadOnlyDoctl(args)
	case "docker", "podman":
		return validateReadOnlyContainerCLI(bin, args)
	case "ansible-inventory":
		if hasAnyFlagPrefixCI(args, "--output") {
			return fmt.Errorf("%w: readonly shell mode forbids ansible-inventory --output file writes", ErrShellBlockedByGuardrail)
		}
		return nil
	case "ansible-playbook":
		if !hasAnyTokenCI(args, "--syntax-check") {
			return fmt.Errorf("%w: readonly shell mode permits ansible-playbook strictly with --syntax-check", ErrShellBlockedByGuardrail)
		}
		return nil
	case "git":
		return validateReadOnlyGit(args)
	case "systemctl":
		sub := firstNonFlagToken(args)
		switch strings.ToLower(sub) {
		case "status", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files", "list-timers", "list-sockets", "show", "--version":
			return nil
		default:
			return fmt.Errorf("%w: readonly shell mode forbids systemctl %q", ErrShellBlockedByGuardrail, sub)
		}
	case "sysctl":
		if hasAnyTokenCI(args, "-w", "--write", "--system", "-p", "--load") || hasEqualsArg(args) {
			return fmt.Errorf("%w: readonly shell mode forbids sysctl writes", ErrShellBlockedByGuardrail)
		}
		return nil
	case "journalctl":
		if hasAnyFlagPrefixCI(args, "-f", "--follow", "--rotate", "--flush", "--sync", "--vacuum", "--relinquish", "--update-catalog") {
			return fmt.Errorf("%w: readonly shell mode forbids follow/mutating journalctl flags", ErrShellBlockedByGuardrail)
		}
		return nil
	case "ip":
		return validateReadOnlyIP(args)
	case "ping":
		if !hasBoundedPingCount(args) {
			return fmt.Errorf("%w: readonly shell mode requires bounded `ping -c <1..10>`", ErrShellBlockedByGuardrail)
		}
		return nil
	case "tail":
		if hasAnyFlagPrefixCI(args, "-f", "-F", "--follow") {
			return fmt.Errorf("%w: readonly shell mode forbids unbounded `tail -f`", ErrShellBlockedByGuardrail)
		}
		return nil
	case "yq", "jq":
		if hasAnyFlagPrefixCI(args, "-i", "--inplace") {
			return fmt.Errorf("%w: readonly shell mode forbids in-place %s edits", ErrShellBlockedByGuardrail, bin)
		}
		return nil
	case "uname", "uptime", "hostname", "whoami", "id", "date", "df", "du", "free",
		"lscpu", "lsblk", "lspci", "ls", "stat", "file", "wc", "head", "cat",
		"ps", "pgrep", "ss", "dig", "nslookup", "host", "getent", "traceroute",
		"grep", "rg", "true", "echo", "printf":
		return nil
	default:
		return fmt.Errorf(
			"%w: readonly shell mode blocks non-allowlisted or mutating command %q (allowed: read-only kubectl/helm/tk/tofu/aws/gcloud/az/doctl/docker/git/network/linux inspection)",
			ErrShellBlockedByGuardrail, bin,
		)
	}
}

func stripReadOnlyWrappers(argv []string) []string {
	cur := argv
	for len(cur) > 0 {
		tok := strings.TrimSpace(cur[0])
		if _, _, isAssign := isShellEnvAssignment(tok); isAssign {
			cur = cur[1:]
			continue
		}
		base := strings.ToLower(filepath.Base(tok))
		switch base {
		case "env":
			cur = cur[1:]
			for len(cur) > 0 {
				if _, _, ok := isShellEnvAssignment(cur[0]); ok || cur[0] == "--" {
					cur = cur[1:]
					continue
				}
				break
			}
			continue
		case "timeout", "nice":
			cur = cur[1:]
			for len(cur) > 0 && strings.HasPrefix(cur[0], "-") {
				cur = cur[1:]
			}
			if base == "timeout" && len(cur) > 0 {
				cur = cur[1:]
			}
			continue
		}
		break
	}
	return cur
}

func hasUnquotedRedirectionOrSubshellWrite(script string) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(script); i++ {
		ch := script[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		if ch == '>' || ch == '`' {
			return true
		}
		if ch == '$' && i+1 < len(script) && script[i+1] == '(' {
			return true
		}
	}
	return false
}

func firstNonFlagToken(args []string) string {
	list := nonFlagTokensWithKnownValFlags(args, nil)
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

func nonFlagTokensWithKnownValFlags(args []string, valueFlags map[string]bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		t := strings.TrimSpace(args[i])
		if t == "" {
			continue
		}
		if t == "--" {
			for _, rem := range args[i+1:] {
				if strings.TrimSpace(rem) != "" {
					out = append(out, strings.TrimSpace(rem))
				}
			}
			break
		}
		if strings.HasPrefix(t, "-") {
			lower := strings.ToLower(t)
			if !strings.Contains(lower, "=") && valueFlags[lower] && i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, t)
	}
	return out
}

func hasAnyFlagPrefixCI(args []string, prefixes ...string) bool {
	for _, raw := range args {
		lower := strings.ToLower(strings.TrimSpace(raw))
		for _, p := range prefixes {
			lp := strings.ToLower(p)
			if lower == lp || strings.HasPrefix(lower, lp+"=") {
				return true
			}
		}
	}
	return false
}

var kubectlValFlags = map[string]bool{
	"-n": true, "--namespace": true, "-o": true, "--output": true,
	"-l": true, "--selector": true, "--field-selector": true,
	"--context": true, "--kubeconfig": true, "--cluster": true, "--user": true,
	"-c": true, "--container": true, "--tail": true, "--since": true,
	"-f": true, "--filename": true, "-k": true, "--kustomize": true,
}

func validateReadOnlyKubectl(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, kubectlValFlags)
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version", "-h", "--help") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires an explicit kubectl read subcommand", ErrShellBlockedByGuardrail)
	}
	sub := strings.ToLower(pos[0])
	switch sub {
	case "get":
		if kubectlTargetsSecrets(pos[1:]) && kubectlEmitsRawStructuredPayload(args) {
			return fmt.Errorf("%w: readonly shell mode blocks dumping raw Kubernetes Secret payloads (`kubectl get secret -o yaml|json`)", ErrShellBlockedByGuardrail)
		}
		return nil
	case "describe", "diff", "logs", "top", "events", "api-resources", "api-versions", "version", "cluster-info", "explain":
		if sub == "logs" && hasAnyFlagPrefixCI(args, "-f", "--follow") {
			return fmt.Errorf("%w: readonly shell mode forbids unbounded `kubectl logs -f`", ErrShellBlockedByGuardrail)
		}
		return nil
	case "auth":
		if len(pos) >= 2 && (strings.EqualFold(pos[1], "can-i") || strings.EqualFold(pos[1], "whoami")) {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode permits only `kubectl auth can-i|whoami`", ErrShellBlockedByGuardrail)
	case "config":
		if len(pos) >= 2 {
			cSub := strings.ToLower(pos[1])
			if (cSub == "view" && !hasAnyFlagPrefixCI(args, "--raw")) || cSub == "current-context" || cSub == "get-contexts" || cSub == "get-clusters" {
				return nil
			}
		}
		return fmt.Errorf("%w: readonly shell mode forbids `kubectl config` secret/mutation subcommands", ErrShellBlockedByGuardrail)
	case "rollout":
		if len(pos) >= 2 && (strings.EqualFold(pos[1], "status") || strings.EqualFold(pos[1], "history")) {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode permits only `kubectl rollout status|history`", ErrShellBlockedByGuardrail)
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating/interactive `kubectl %s`", ErrShellBlockedByGuardrail, sub)
	}
}

func kubectlTargetsSecrets(resources []string) bool {
	if len(resources) == 0 {
		return false
	}
	for _, r := range resources {
		for _, item := range strings.Split(strings.ToLower(r), ",") {
			base := item
			if slash := strings.IndexByte(base, '/'); slash >= 0 {
				base = base[:slash]
			}
			if dot := strings.IndexByte(base, '.'); dot >= 0 {
				base = base[:dot]
			}
			if base == "secret" || base == "secrets" || base == "sec" || base == "all" {
				return true
			}
		}
	}
	return false
}

func kubectlEmitsRawStructuredPayload(args []string) bool {
	for i := 0; i < len(args); i++ {
		t := strings.ToLower(strings.TrimSpace(args[i]))
		var val string
		switch {
		case t == "-o" || t == "--output":
			if i+1 < len(args) {
				val = strings.ToLower(strings.TrimSpace(args[i+1]))
			}
		case strings.HasPrefix(t, "-o="):
			val = strings.TrimPrefix(t, "-o=")
		case strings.HasPrefix(t, "--output="):
			val = strings.TrimPrefix(t, "--output=")
		case strings.HasPrefix(t, "-oyaml") || strings.HasPrefix(t, "-ojson") || strings.HasPrefix(t, "-ogo-template") || strings.HasPrefix(t, "-ocustom-columns"):
			return true
		}
		if val != "" && val != "name" && val != "wide" {
			return true
		}
	}
	return false
}

func validateReadOnlyHelm(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{
		"-n": true, "--namespace": true, "-o": true, "--output": true,
		"--kube-context": true, "--kubeconfig": true, "-f": true, "--values": true,
	})
	if len(pos) == 0 {
		return fmt.Errorf("%w: readonly shell mode requires an explicit helm read subcommand", ErrShellBlockedByGuardrail)
	}
	sub := strings.ToLower(pos[0])
	switch sub {
	case "list", "ls", "status", "history", "show", "inspect", "search", "version", "env", "template", "lint", "verify":
		if sub == "template" && hasAnyFlagPrefixCI(args, "--output-dir") {
			return fmt.Errorf("%w: readonly shell mode forbids `helm template --output-dir`", ErrShellBlockedByGuardrail)
		}
		return nil
	case "get":
		if len(pos) >= 2 {
			switch strings.ToLower(pos[1]) {
			case "manifest", "notes", "hooks", "metadata":
				return nil
			}
		}
		return fmt.Errorf("%w: readonly shell mode permits only `helm get manifest|notes|hooks|metadata` (values/secrets excluded)", ErrShellBlockedByGuardrail)
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating `helm %s`", ErrShellBlockedByGuardrail, sub)
	}
}

func validateReadOnlyTanka(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{"-e": true, "--ext-str": true, "--tla-str": true, "--name": true})
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version", "-h", "--help") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires a tk read subcommand", ErrShellBlockedByGuardrail)
	}
	sub := strings.ToLower(pos[0])
	switch sub {
	case "show", "diff", "eval", "status", "version":
		return nil
	case "env":
		if len(pos) >= 2 && strings.EqualFold(pos[1], "list") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode permits only `tk env list`", ErrShellBlockedByGuardrail)
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating `tk %s`", ErrShellBlockedByGuardrail, sub)
	}
}

func validateReadOnlyIaC(bin string, args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{"-chdir": true, "-var": true, "-var-file": true, "-target": true})
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "-version", "--version", "-help", "--help") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires a %s read subcommand", ErrShellBlockedByGuardrail, bin)
	}
	sub := strings.ToLower(pos[0])
	switch sub {
	case "version", "validate", "providers", "graph":
		return nil
	case "fmt":
		if !hasAnyFlagPrefixCI(args, "-check", "--check") {
			return fmt.Errorf("%w: readonly shell mode requires `%s fmt -check`", ErrShellBlockedByGuardrail, bin)
		}
		return nil
	case "plan":
		if hasAnyFlagPrefixCI(args, "-out", "--out") {
			return fmt.Errorf("%w: readonly shell mode forbids `%s plan -out` file writes", ErrShellBlockedByGuardrail, bin)
		}
		return nil
	case "workspace":
		if len(pos) >= 2 && (strings.EqualFold(pos[1], "list") || strings.EqualFold(pos[1], "show")) {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode permits only `%s workspace list|show`", ErrShellBlockedByGuardrail, bin)
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating or state-dumping `%s %s`", ErrShellBlockedByGuardrail, bin, sub)
	}
}

var awsValFlags = map[string]bool{
	"--region": true, "--profile": true, "--output": true, "--query": true,
	"--endpoint-url": true, "--max-items": true, "--page-size": true,
}

func validateReadOnlyAWS(args []string) error {
	if hasAnyFlagPrefixCI(args, "--with-decryption") {
		return fmt.Errorf("%w: readonly shell mode blocks AWS `--with-decryption` secret reads", ErrShellBlockedByGuardrail)
	}
	pos := nonFlagTokensWithKnownValFlags(args, awsValFlags)
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version", "help") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires `aws <service> <read-operation>`", ErrShellBlockedByGuardrail)
	}
	svc := strings.ToLower(pos[0])
	if svc == "configure" && len(pos) >= 2 && strings.EqualFold(pos[1], "list") {
		return nil
	}
	if len(pos) < 2 {
		return fmt.Errorf("%w: readonly shell mode requires an explicit AWS read operation for %q", ErrShellBlockedByGuardrail, svc)
	}
	op := strings.ToLower(pos[1])

	// Block all secret/credential/blob retrieval APIs even when prefixed with get-*.
	switch {
	case svc == "secretsmanager" && op == "get-secret-value":
		return fmt.Errorf("%w: readonly shell mode blocks `aws secretsmanager get-secret-value`", ErrShellBlockedByGuardrail)
	case svc == "kms" && strings.Contains(op, "decrypt"):
		return fmt.Errorf("%w: readonly shell mode blocks `aws kms %s`", ErrShellBlockedByGuardrail, op)
	case svc == "sts" && op != "get-caller-identity":
		return fmt.Errorf("%w: readonly shell mode permits only `aws sts get-caller-identity`", ErrShellBlockedByGuardrail)
	case svc == "ecr" && strings.Contains(op, "login"):
		return fmt.Errorf("%w: readonly shell mode blocks `aws ecr %s`", ErrShellBlockedByGuardrail, op)
	case svc == "s3":
		if op == "ls" {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode permits only `aws s3 ls`", ErrShellBlockedByGuardrail)
	case svc == "s3api" && op == "get-object":
		return fmt.Errorf("%w: readonly shell mode blocks `aws s3api get-object` payload downloads", ErrShellBlockedByGuardrail)
	}

	if strings.HasPrefix(op, "describe-") || strings.HasPrefix(op, "list-") || strings.HasPrefix(op, "get-") || strings.HasPrefix(op, "head-") {
		return nil
	}
	return fmt.Errorf("%w: readonly shell mode forbids mutating `aws %s %s`", ErrShellBlockedByGuardrail, svc, op)
}

func validateReadOnlyGCloud(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{
		"--project": true, "--region": true, "--zone": true, "--format": true, "--filter": true, "--limit": true,
	})
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version", "-v") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires a gcloud read command", ErrShellBlockedByGuardrail)
	}
	joined := strings.ToLower(strings.Join(pos, " "))
	if strings.Contains(joined, "secrets versions access") ||
		strings.Contains(joined, "print-access-token") ||
		strings.Contains(joined, "print-identity-token") ||
		strings.Contains(joined, "keys create") {
		return fmt.Errorf("%w: readonly shell mode blocks gcloud secret/token extraction (%q)", ErrShellBlockedByGuardrail, joined)
	}
	verb := strings.ToLower(pos[len(pos)-1])
	switch verb {
	case "list", "describe", "version", "info", "get-iam-policy":
		return nil
	default:
		// `gcloud <group> describe <NAME>` places resource name after describe.
		if len(pos) >= 2 {
			prev := strings.ToLower(pos[len(pos)-2])
			if prev == "describe" || prev == "get-iam-policy" {
				return nil
			}
		}
		return fmt.Errorf("%w: readonly shell mode forbids mutating `gcloud %s`", ErrShellBlockedByGuardrail, joined)
	}
}

func validateReadOnlyAzure(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{
		"-g": true, "--resource-group": true, "--subscription": true, "-o": true, "--output": true,
		"--query": true, "-n": true, "--name": true, "--id": true, "--vault-name": true,
	})
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version", "-v") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires an az read command", ErrShellBlockedByGuardrail)
	}
	joined := strings.ToLower(strings.Join(pos, " "))
	if strings.HasPrefix(joined, "keyvault secret show") ||
		strings.Contains(joined, "get-access-token") ||
		strings.Contains(joined, "get-credentials") ||
		strings.Contains(joined, "keys list") {
		return fmt.Errorf("%w: readonly shell mode blocks Azure secret/credential extraction (%q)", ErrShellBlockedByGuardrail, joined)
	}
	verb := strings.ToLower(pos[len(pos)-1])
	switch verb {
	case "list", "show", "version":
		return nil
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating `az %s`", ErrShellBlockedByGuardrail, joined)
	}
}

func validateReadOnlyDoctl(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{"--context": true, "-o": true, "--output": true, "--format": true})
	if len(pos) == 0 {
		return fmt.Errorf("%w: readonly shell mode requires a doctl read command", ErrShellBlockedByGuardrail)
	}
	joined := strings.ToLower(strings.Join(pos, " "))
	if strings.Contains(joined, "kubeconfig") || strings.Contains(joined, "auth token") || strings.Contains(joined, "registry login") {
		return fmt.Errorf("%w: readonly shell mode blocks doctl credential extraction (%q)", ErrShellBlockedByGuardrail, joined)
	}
	for _, tok := range pos {
		switch strings.ToLower(tok) {
		case "list", "get", "version":
			return nil
		}
	}
	return fmt.Errorf("%w: readonly shell mode forbids mutating `doctl %s`", ErrShellBlockedByGuardrail, joined)
}

func validateReadOnlyContainerCLI(bin string, args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{"-f": true, "--filter": true, "--format": true, "--tail": true, "--since": true})
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version", "-v") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires a %s read subcommand", ErrShellBlockedByGuardrail, bin)
	}
	sub := strings.ToLower(pos[0])
	switch sub {
	case "ps", "images", "info", "version", "inspect":
		return nil
	case "logs":
		if hasAnyFlagPrefixCI(args, "-f", "--follow") {
			return fmt.Errorf("%w: readonly shell mode forbids unbounded `%s logs -f`", ErrShellBlockedByGuardrail, bin)
		}
		return nil
	case "stats":
		if !hasAnyFlagPrefixCI(args, "--no-stream") {
			return fmt.Errorf("%w: readonly shell mode requires `%s stats --no-stream`", ErrShellBlockedByGuardrail, bin)
		}
		return nil
	case "container", "image", "network", "volume":
		if len(pos) >= 2 {
			switch strings.ToLower(pos[1]) {
			case "ls", "list", "ps", "inspect":
				return nil
			}
		}
		return fmt.Errorf("%w: readonly shell mode forbids `%s %s` mutation", ErrShellBlockedByGuardrail, bin, strings.Join(pos, " "))
	case "compose":
		if len(pos) >= 2 {
			switch strings.ToLower(pos[1]) {
			case "ps", "ls", "config", "images", "version":
				return nil
			case "logs":
				if hasAnyFlagPrefixCI(args, "-f", "--follow") {
					return fmt.Errorf("%w: readonly shell mode forbids unbounded `%s compose logs -f`", ErrShellBlockedByGuardrail, bin)
				}
				return nil
			}
		}
		return fmt.Errorf("%w: readonly shell mode forbids mutating `%s compose` subcommands", ErrShellBlockedByGuardrail, bin)
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating `%s %s`", ErrShellBlockedByGuardrail, bin, sub)
	}
}

func validateReadOnlyGit(args []string) error {
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{"-C": true, "--git-dir": true, "--work-tree": true})
	if len(pos) == 0 {
		if hasAnyFlagPrefixCI(args, "--version") {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode requires a git read subcommand", ErrShellBlockedByGuardrail)
	}
	sub := strings.ToLower(pos[0])
	switch sub {
	case "status", "diff", "log", "show", "rev-parse", "ls-files", "describe", "version":
		return nil
	case "branch":
		if hasAnyFlagPrefixCI(args, "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy") {
			return fmt.Errorf("%w: readonly shell mode forbids mutating `git branch` flags", ErrShellBlockedByGuardrail)
		}
		return nil
	case "tag":
		if hasAnyFlagPrefixCI(args, "-d", "--delete", "-a", "-s", "-f") || len(pos) > 1 {
			if !hasAnyFlagPrefixCI(args, "-l", "--list") {
				return fmt.Errorf("%w: readonly shell mode permits only `git tag -l`", ErrShellBlockedByGuardrail)
			}
		}
		return nil
	case "remote":
		if len(pos) == 1 || (len(pos) == 2 && strings.EqualFold(pos[1], "show")) {
			return nil
		}
		return fmt.Errorf("%w: readonly shell mode permits only `git remote -v`", ErrShellBlockedByGuardrail)
	default:
		return fmt.Errorf("%w: readonly shell mode forbids mutating `git %s`", ErrShellBlockedByGuardrail, sub)
	}
}

func validateReadOnlyIP(args []string) error {
	if hasAnyTokenCI(args, "add", "del", "delete", "set", "change", "replace", "flush", "exec") {
		return fmt.Errorf("%w: readonly shell mode forbids mutating `ip` subcommands", ErrShellBlockedByGuardrail)
	}
	pos := nonFlagTokensWithKnownValFlags(args, map[string]bool{"-n": true, "-netns": true, "-f": true, "-family": true})
	if len(pos) == 0 {
		return fmt.Errorf("%w: readonly shell mode requires `ip addr|route|link|neigh|rule show`", ErrShellBlockedByGuardrail)
	}
	switch strings.ToLower(pos[0]) {
	case "a", "addr", "address", "r", "route", "l", "link", "n", "neigh", "neighbor", "rule":
		if len(pos) == 1 || strings.EqualFold(pos[1], "show") || strings.EqualFold(pos[1], "list") || strings.EqualFold(pos[1], "ls") {
			return nil
		}
	}
	return fmt.Errorf("%w: readonly shell mode permits only `ip addr|route|link|neigh|rule [show|list]`", ErrShellBlockedByGuardrail)
}

func hasBoundedPingCount(args []string) bool {
	for i := 0; i < len(args); i++ {
		t := strings.TrimSpace(args[i])
		var val string
		if t == "-c" && i+1 < len(args) {
			val = strings.TrimSpace(args[i+1])
		} else if strings.HasPrefix(t, "-c") && len(t) > 2 {
			val = strings.TrimPrefix(t, "-c")
		}
		if val != "" {
			n, err := strconv.Atoi(val)
			return err == nil && n >= 1 && n <= 10 && n < math.MaxInt
		}
	}
	return false
}
