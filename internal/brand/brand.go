// Package brand isolates the GaltOps CLI application name (`galt`), config
// directory conventions, environment variables, and Cartridge manifest
// apiVersion in one leaf package.
package brand

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// AppName is the CLI binary and default config subdirectory name (`~/.config/galt`).
	AppName = "galt"

	// TrainSubcommand is the QLoRA adapter training subcommand nested under `galt cartridge train`.
	TrainSubcommand = "train"

	// HomeEnvVar overrides the default configuration and SQLite directory when set.
	HomeEnvVar = "GALT_HOME"

	// CommercialModeEnvVar enables the 3-tier commercial ToS policy (Tier 1 Local/OSS,
	// Tier 2 opt-in 1-human-1-seat interactive [ESCALATE] user_cli_delegate, Tier 3 BYOK APIs)
	// when set to "1" or "true".
	CommercialModeEnvVar = "GALT_COMMERCIAL_MODE"

	// AllowUserCLIDelegateEnvVar explicitly opts in ("1"/"true") or out ("0"/"false")
	// of Tier-2 per-user official CLI delegation on interactive workstation [ESCALATE]
	// handoffs when commercial_mode is active.
	AllowUserCLIDelegateEnvVar = "GALT_ALLOW_USER_CLI_DELEGATE"

	// AllowOpenRouterTrainingEnvVar is the brand-scoped kill switch / opt-in env var
	// governing whether an explicitly configured OpenRouter open-weight training lane
	// may produce training-eligible records (default: false / local-only).
	AllowOpenRouterTrainingEnvVar = "GALT_ALLOW_OPENROUTER_TRAINING"

	// RawAllowOpenRouterTrainingEnvVar is the vendor-neutral kill switch alias
	// (`ALLOW_OPENROUTER_TRAINING=false` forces local-only training eligibility).
	RawAllowOpenRouterTrainingEnvVar = "ALLOW_OPENROUTER_TRAINING"

	// CLIDelegateNoticeAckFileName records that the one-line operator CLI delegation
	// compliance notice has been displayed for the active config directory.
	CLIDelegateNoticeAckFileName = ".user_cli_delegate_notice_ack"

	// MiseShimsEnvVar overrides the mise shims lookup directory during host verification.
	MiseShimsEnvVar = "GALT_MISE_SHIMS_DIR"

	// VerifyAllowedImagesEnvVar extends the container verification image allowlist.
	VerifyAllowedImagesEnvVar = "GALT_VERIFY_ALLOWED_IMAGES"

	// TrainAllowedImagesEnvVar extends the QLoRA training container image allowlist.
	TrainAllowedImagesEnvVar = "GALT_TRAIN_ALLOWED_IMAGES"

	// CartridgeKeyEnvVar supplies an inline X25519 customer private key for commercial `.cartridge.enc` bundles.
	CartridgeKeyEnvVar = "GALT_CARTRIDGE_KEY"

	// CartridgeKeyFileEnvVar overrides the default `~/.config/galt/cartridge.key` path.
	CartridgeKeyFileEnvVar = "GALT_CARTRIDGE_KEY_FILE"

	// CartridgeSigningPubKeysEnvVar optionally supplies extra trusted Ed25519 signing
	// public keys (`galt-ed25519-pub:<key_id>:<base64>`, comma/newline separated) for
	// enterprise self-signed or partner-preview `.cartridge.enc` verification.
	CartridgeSigningPubKeysEnvVar = "GALT_CARTRIDGE_SIGNING_PUBKEYS"

	// DefaultCartridgeKeyFileName is the default 0600 customer X25519 keyring file inside ~/.config/galt.
	DefaultCartridgeKeyFileName = "cartridge.key"

	// DefaultCartridgeKeysSubdir is the optional directory for rotated `*.key` files inside ~/.config/galt/keys.
	DefaultCartridgeKeysSubdir = "keys"

	// LicenseKeyEnvVar supplies the scoped GaltOps commercial entitlement token
	// (`galt_seat_...`, `galt_ci_...`, or `galt_ami_...`) for `galt cartridge sync`.
	LicenseKeyEnvVar = "GALT_LICENSE_KEY"

	// RegistryURLEnvVar overrides the default GaltOps cartridge sync base URL (`https://api.galtops.com`).
	RegistryURLEnvVar = "GALT_REGISTRY_URL"

	// CACertFileEnvVar supplies an optional PEM root CA bundle for enterprise HTTPS proxy TLS verification.
	CACertFileEnvVar = "GALT_CA_CERT_FILE"

	// DefaultRegistryBaseURL is the production GaltOps entitlement & cartridge sync endpoint root.
	DefaultRegistryBaseURL = "https://api.galtops.com"

	// DefaultEntitlementsFileName stores the Ed25519-signed EntitlementManifest inside ~/.config/galt.
	DefaultEntitlementsFileName = "entitlements.json"

	// DefaultEntitlementStateFileName tracks highest verified manifest_seq per (org_id, customer_key_id).
	DefaultEntitlementStateFileName = "entitlements.state.json"

	// DefaultSyncLockFileName coordinates concurrent `galt cartridge sync` invocations.
	DefaultSyncLockFileName = ".sync.lock"

	// DefaultDeviceIDFileName persists a local random 0600 UUID fallback when /etc/machine-id is absent/cloned.
	DefaultDeviceIDFileName = "device_id"

	// DefaultTriageStateFileName tracks per-trigger dedup cooldowns and auto-attempt ceilings.
	DefaultTriageStateFileName = "triage.state.json"

	// EntitlementEnvelopeV1 identifies the outer verify-before-parse signed EntitlementManifest envelope.
	EntitlementEnvelopeV1 = "galtops.entitlement/v1"

	// CartridgeAPIGroup is the Kubernetes-style domain API group for GaltOps manifests.
	CartridgeAPIGroup = "galtops.com"

	// CartridgeAPIVersion is the Kubernetes-style v1alpha1 manifest apiVersion string.
	CartridgeAPIVersion = "galtops.com/v1alpha1"

	// CartridgeKind is the required manifest kind value.
	CartridgeKind = "Cartridge"

	// DefaultDBFileName is the SQLite store filename inside the config directory.
	DefaultDBFileName = "store.db"

	// DBPathEnvVar overrides the active SQLite database path for the current process/shell.
	DBPathEnvVar = "GALT_DB_PATH"

	// ActiveDBPointerFileName persists an operator-selected custom/experimental DB path inside ~/.config/galt.
	ActiveDBPointerFileName = "active_db"

	// DefaultDBProfilesSubdir stores named experimental database clones (`galt db clone <name>`).
	DefaultDBProfilesSubdir = "dbs"

	// DefaultDBBackupsSubdir stores WAL-consistent timestamped backups (`galt db backup` / pre-restore snapshots).
	DefaultDBBackupsSubdir = "backups"

	// DefaultProvidersFileName is the provider registry filename inside the config directory.
	DefaultProvidersFileName = "providers.yaml"

	// DefaultPolicyFileName is the user workstation safety, compaction, and provenance policy filename inside the config directory (~/.config/galt/policy.yaml).
	DefaultPolicyFileName = "policy.yaml"

	// DefaultEnvFileName is the global user secrets filename inside the config directory (~/.config/galt/.env).
	DefaultEnvFileName = ".env"

	// DefaultCartridgesSubdir is the user Cartridge install subdirectory inside the config directory (~/.config/galt/cartridges).
	DefaultCartridgesSubdir = "cartridges"

	// DefaultCheckpointsSubdir stores pre-image rollback snapshots created on Shadow Mode APPROVE.
	DefaultCheckpointsSubdir = "checkpoints"

	// DefaultEscalationsSubdir stores paused Human-in-the-Loop escalation checkpoints for `galt resume`.
	DefaultEscalationsSubdir = "escalations"

	// TelemetryDisabledEnvVar hard-disables opt-in telemetry queueing and network egress when set to 1/true.
	TelemetryDisabledEnvVar = "GALT_TELEMETRY_DISABLED"

	// DoNotTrackEnvVar honors the standard DO_NOT_TRACK=1 console privacy convention.
	DoNotTrackEnvVar = "DO_NOT_TRACK"

	// FeedbackURLEnvVar overrides the default POST /api/v1/feedback intake URL.
	FeedbackURLEnvVar = "GALT_FEEDBACK_URL"

	// TelemetryURLEnvVar overrides the default POST /api/v1/telemetry/batch intake URL.
	TelemetryURLEnvVar = "GALT_TELEMETRY_URL"

	// DefaultFeedbackURL is the production GaltOps user-approved feedback intake endpoint.
	DefaultFeedbackURL = "https://galtops.com/api/v1/feedback"

	// DefaultTelemetryBatchURL is the production GaltOps opt-in telemetry batch endpoint.
	DefaultTelemetryBatchURL = "https://galtops.com/api/v1/telemetry/batch"

	// DefaultCohortInstallIDFileName stores a rotatable 0600 random UUID for opt-in anonymized telemetry.
	DefaultCohortInstallIDFileName = "cohort_install_id"
)

// DefaultConfigDir resolves the user configuration directory in priority order:
//  1. $GALT_HOME (when non-empty)
//  2. $XDG_CONFIG_HOME/galt (when $XDG_CONFIG_HOME is set)
//  3. $HOME/.config/galt
func DefaultConfigDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv(HomeEnvVar)); override != "" {
		return filepath.Clean(override), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, AppName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".config", AppName), nil
}
