package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
)

// Structured CI/CD process exit codes (`v0.3.0+`):
//
//   - 0  = Clean / Verified Pass
//   - 1  = Unexpected internal or unclassified error
//   - 2  = CLI usage / flag / config / schema validation error
//   - 3  = Drift or policy violation detected (audit finding or Shadow Mode rejection)
//   - 4  = Deterministic verification gate failed (proposed fix rejected / auto-reverted)
//   - 10 = Paused awaiting human approval checkpoint (`galt resume <id>`)
//   - 20 = Transient provider / quota / entitlement / network failure (safe for CI retry)
const (
	ExitOK                = 0
	ExitGeneric           = 1
	ExitUsage             = 2
	ExitDriftOrPolicy     = 3
	ExitVerifyFailed      = 4
	ExitHumanCheckpoint   = 10
	ExitProviderTransient = 20
)

// ExitError carries an explicit process exit code and optional stderr suppression
// when structured output (`--output json|sarif|junit`) already serialized the failure.
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// WrapExitCode wraps err with an explicit CI exit code.
func WrapExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &ExitError{Code: code, Err: err}
}

// WrapSilentExitCode wraps err with an explicit exit code and suppresses duplicate main() stderr printing.
func WrapSilentExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &ExitError{Code: code, Err: err, Silent: true}
}

// IsSilentExitError reports whether main() should skip printing err to os.Stderr.
func IsSilentExitError(err error) bool {
	var ee *ExitError
	return errors.As(err, &ee) && ee.Silent
}

// ResolveExitCode maps any returned CLI error to Galt's deterministic CI exit-code taxonomy.
func ResolveExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code != 0 {
		return ee.Code
	}

	var paused *router.HumanEscalationPausedError
	if errors.As(err, &paused) {
		return ExitHumanCheckpoint
	}

	if errors.Is(err, providers.ErrCommercialModeBlocksCLI) ||
		errors.Is(err, providers.ErrCLIDelegateOptInRequired) ||
		errors.Is(err, providers.ErrCLIDelegateSeatLock) ||
		errors.Is(err, providers.ErrCLIDelegateRequiresEscalate) ||
		errors.Is(err, router.ErrEscalationDisallowed) ||
		errors.Is(err, cartridge.ErrCartridgeNotEntitled) ||
		errors.Is(err, cartridge.ErrEntitlementManifestRequired) {
		return ExitDriftOrPolicy
	}

	if errors.Is(err, router.ErrNoEligibleProvider) ||
		errors.Is(err, router.ErrProviderIneligible) ||
		errors.Is(err, providers.ErrBudgetCapReached) ||
		errors.Is(err, providers.ErrProviderExpired) ||
		errors.Is(err, cartridge.ErrCartridgeSubscriptionExpired) ||
		errors.Is(err, context.DeadlineExceeded) {
		return ExitProviderTransient
	}

	msg := strings.ToLower(strings.TrimSpace(err.Error()))
	switch {
	case strings.HasPrefix(msg, "usage:") ||
		strings.HasPrefix(msg, "flag provided but not defined") ||
		strings.HasPrefix(msg, "unknown subcommand") ||
		msg == "subcommand required" ||
		strings.Contains(msg, "unexpected positional argument") ||
		strings.HasPrefix(msg, "unsupported --") ||
		strings.HasPrefix(msg, "policy config:") ||
		strings.HasPrefix(msg, "facts:") ||
		strings.HasPrefix(msg, "constraints:"):
		return ExitUsage
	case strings.Contains(msg, "verification failed") ||
		strings.Contains(msg, "earned-autonomy verification failed"):
		return ExitVerifyFailed
	case strings.Contains(msg, "drift detected") ||
		strings.Contains(msg, "shadow proposal rejected"):
		return ExitDriftOrPolicy
	case strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "rate limit") ||
		strings.Contains(msg, "status 429") ||
		strings.Contains(msg, "status 502") ||
		strings.Contains(msg, "status 503") ||
		strings.Contains(msg, "status 504") ||
		strings.Contains(msg, "i/o timeout"):
		return ExitProviderTransient
	default:
		return ExitGeneric
	}
}
