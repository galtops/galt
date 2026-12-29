package cartridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/brand"
)

const (
	// EntitlementPayloadSchemaV1 identifies version 1 of the signed inner EntitlementManifest payload.
	EntitlementPayloadSchemaV1 = 1

	// maxEntitlementFileBytes caps `entitlements.json` reads at 256 KiB prior to signature verification.
	maxEntitlementFileBytes = 256 * 1024

	// Commercial runtime execution modes checked against EntitlementManifest.AllowedModes.
	CommercialModeInspect = ""
	CommercialModeRun     = "run"
	CommercialModeBatch   = "batch"
	CommercialModeChat    = "chat"
	CommercialModeMCP     = "mcp"

	// Scoped GaltOps entitlement principal kinds & token prefixes.
	PrincipalSeat = "seat"
	PrincipalCI   = "ci"
	PrincipalAMI  = "ami"

	TokenPrefixSeat = "galt_seat_"
	TokenPrefixCI   = "galt_ci_"
	TokenPrefixAMI  = "galt_ami_"

	entitlementSigDomain = "galtops-entitlement-v1"
)

var (
	// ErrInvalidEntitlementSignature is returned when `entitlements.json` fails raw-byte Ed25519 verification.
	ErrInvalidEntitlementSignature = errors.New("cartridge entitlement: Ed25519 signature verification failed")

	// ErrInvalidEntitlementManifest is returned when `entitlements.json` is malformed or violates v1 schema rules.
	ErrInvalidEntitlementManifest = errors.New("cartridge entitlement: invalid EntitlementManifest")

	// ErrEntitlementManifestRequired is returned when a `.cartridge.enc` bundle sets
	// `requires_entitlement_manifest: true` and no verified `entitlements.json` is present.
	ErrEntitlementManifestRequired = errors.New("cartridge entitlement: verified entitlements.json required (run `galt cartridge sync`)")

	// ErrEntitlementManifestRollback is returned when an incoming `EntitlementManifest` has
	// `manifest_seq` lower than the highest previously verified sequence for `(org_id, customer_key_id)`.
	ErrEntitlementManifestRollback = errors.New("cartridge entitlement: manifest_seq rollback detected (pass --allow-downgrade to override)")

	// ErrCartridgeNotEntitled is returned when `entitlements.json` does not authorize the
	// exact `(customer_key_id, capability_tag, sha256, bundle_serial)` tuple of a `.cartridge.enc` bundle.
	ErrCartridgeNotEntitled = errors.New("cartridge entitlement: bundle is not authorized in active entitlements.json")

	// ErrCartridgeSubscriptionExpired is returned when `now` exceeds `grace_until` in `entitlements.json`.
	ErrCartridgeSubscriptionExpired = errors.New("cartridge entitlement: commercial cartridge subscription has expired (run `galt cartridge sync` to renew)")

	// ErrCommercialModeDisallowed is returned when the active CLI mode (`chat`, `mcp`, `run`, `batch`)
	// is outside `EntitlementManifest.AllowedModes` (e.g. using a `galt_ci_...` token in interactive `galt chat`).
	ErrCommercialModeDisallowed = errors.New("cartridge entitlement: active execution mode is not permitted by this token's allowed_modes")
)

// SignedEntitlementEnvelope is the outer verify-before-parse container stored at `~/.config/galt/entitlements.json`.
// Ed25519 verification executes over `"galtops-entitlement-v1\n" + signing_key_id + "\n" + raw_payload_bytes`
// decoded via strict `base64.RawURLEncoding` BEFORE inner JSON decoding runs.
type SignedEntitlementEnvelope struct {
	Envelope         string `json:"envelope"`
	SigningKeyID     string `json:"signing_key_id"`
	PayloadBase64    string `json:"payload_base64"`
	SignatureEd25519 string `json:"signature_ed25519"`
}

// EntitledCartridgeEntry authorizes one exact immutable `.cartridge.enc` artifact.
type EntitledCartridgeEntry struct {
	CapabilityTag string `json:"capability_tag"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	BundleSerial  string `json:"bundle_serial"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes,omitempty"`
	DownloadURL   string `json:"download_url,omitempty"`
}

// EntitlementManifest is the signed inner payload of `entitlements.json`.
type EntitlementManifest struct {
	SchemaVersion      int                      `json:"schema_version"`
	ManifestSeq        uint64                   `json:"manifest_seq"`
	OrgID              string                   `json:"org_id"`
	PrincipalKind      string                   `json:"principal_kind"`
	DeviceID           string                   `json:"device_id,omitempty"`
	CustomerKeyID      string                   `json:"customer_key_id"`
	IssuedAt           string                   `json:"issued_at"`
	ExpiresAt          string                   `json:"expires_at"`
	GraceUntil         string                   `json:"grace_until"`
	AllowedModes       []string                 `json:"allowed_modes"`
	BillingWarning     string                   `json:"billing_warning,omitempty"`
	EntitledCartridges []EntitledCartridgeEntry `json:"entitled_cartridges"`
	RemovedTags        []string                 `json:"removed_tags,omitempty"`

	// Parsed timestamps populated during Validate().
	issuedAtTime   time.Time
	expiresAtTime  time.Time
	graceUntilTime time.Time
}

// EntitlementLeaseInfo summarizes verified lease state attached to a loaded commercial Cartridge.
type EntitlementLeaseInfo struct {
	OrgID         string    `json:"org_id"`
	PrincipalKind string    `json:"principal_kind"`
	ManifestSeq   uint64    `json:"manifest_seq"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	GraceUntil    time.Time `json:"grace_until"`
	AllowedModes  []string  `json:"allowed_modes"`
	InGracePeriod bool      `json:"in_grace_period"`
}

// PrincipalKindFromLicenseToken classifies a scoped GaltOps license token by prefix.
func PrincipalKindFromLicenseToken(token string) (string, error) {
	t := strings.TrimSpace(token)
	switch {
	case strings.HasPrefix(t, TokenPrefixSeat) && len(t) > len(TokenPrefixSeat)+8:
		return PrincipalSeat, nil
	case strings.HasPrefix(t, TokenPrefixCI) && len(t) > len(TokenPrefixCI)+8:
		return PrincipalCI, nil
	case strings.HasPrefix(t, TokenPrefixAMI) && len(t) > len(TokenPrefixAMI)+8:
		return PrincipalAMI, nil
	default:
		return "", errors.New("invalid GALT_LICENSE_KEY token format (expected galt_seat_..., galt_ci_..., or galt_ami_...)")
	}
}

// DefaultAllowedModesForPrincipal returns the canonical allowed_modes list for a principal kind.
func DefaultAllowedModesForPrincipal(principalKind string) []string {
	switch strings.ToLower(strings.TrimSpace(principalKind)) {
	case PrincipalCI:
		return []string{CommercialModeRun, CommercialModeBatch}
	case PrincipalAMI:
		return []string{CommercialModeRun, CommercialModeBatch, CommercialModeMCP}
	default:
		return []string{CommercialModeRun, CommercialModeBatch, CommercialModeChat, CommercialModeMCP}
	}
}

func buildEntitlementSigningTranscript(signingKeyID string, rawPayload []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(entitlementSigDomain) + 1 + len(signingKeyID) + 1 + len(rawPayload))
	buf.WriteString(entitlementSigDomain)
	buf.WriteByte('\n')
	buf.WriteString(signingKeyID)
	buf.WriteByte('\n')
	buf.Write(rawPayload)
	return buf.Bytes()
}

// SignEntitlementManifest validates m, serializes it canonically, and produces a
// verify-before-parse SignedEntitlementEnvelope encoded with strict base64.RawURLEncoding.
func SignEntitlementManifest(m EntitlementManifest, signingKeyID string, priv ed25519.PrivateKey) ([]byte, SignedEntitlementEnvelope, error) {
	keyID := strings.TrimSpace(signingKeyID)
	if keyID == "" || len(priv) != ed25519.PrivateKeySize {
		return nil, SignedEntitlementEnvelope{}, errors.New("sign entitlement manifest: valid Ed25519 private key and signing_key_id are required")
	}
	if err := m.Validate(); err != nil {
		return nil, SignedEntitlementEnvelope{}, err
	}
	rawPayload, err := json.Marshal(m)
	if err != nil {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("marshal entitlement payload: %w", err)
	}
	transcript := buildEntitlementSigningTranscript(keyID, rawPayload)
	sig := ed25519.Sign(priv, transcript)

	rawB64 := base64.RawURLEncoding.Strict()
	env := SignedEntitlementEnvelope{
		Envelope:         brand.EntitlementEnvelopeV1,
		SigningKeyID:     keyID,
		PayloadBase64:    rawB64.EncodeToString(rawPayload),
		SignatureEd25519: rawB64.EncodeToString(sig),
	}
	envBytes, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, SignedEntitlementEnvelope{}, err
	}
	envBytes = append(envBytes, '\n')
	if len(envBytes) > maxEntitlementFileBytes {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("signed entitlement envelope (%d bytes) exceeds %d-byte limit", len(envBytes), maxEntitlementFileBytes)
	}
	return envBytes, env, nil
}

// VerifyEntitlementManifestReader enforces the 256 KiB cap via io.LimitReader,
// decodes strict base64.RawURLEncoding fields, verifies Ed25519 over the raw
// payload bytes BEFORE JSON-parsing EntitlementManifest, and validates all fields.
func VerifyEntitlementManifestReader(r io.Reader, extraSigningPubKeys map[string]ed25519.PublicKey) (*EntitlementManifest, SignedEntitlementEnvelope, error) {
	if r == nil {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: nil reader", ErrInvalidEntitlementManifest)
	}
	limited := io.LimitReader(r, maxEntitlementFileBytes+1)
	rawOuter, err := io.ReadAll(limited)
	if err != nil {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("read entitlement envelope: %w", err)
	}
	if len(rawOuter) == 0 {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: empty entitlement file", ErrInvalidEntitlementManifest)
	}
	if len(rawOuter) > maxEntitlementFileBytes {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: file exceeds %d-byte limit", ErrInvalidEntitlementManifest, maxEntitlementFileBytes)
	}

	var env SignedEntitlementEnvelope
	outerDec := json.NewDecoder(bytes.NewReader(rawOuter))
	outerDec.DisallowUnknownFields()
	if err := outerDec.Decode(&env); err != nil {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: decode outer envelope: %v", ErrInvalidEntitlementManifest, err)
	}
	var trailingOuter any
	if err := outerDec.Decode(&trailingOuter); !errors.Is(err, io.EOF) {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: trailing outer data", ErrInvalidEntitlementManifest)
	}
	if env.Envelope != brand.EntitlementEnvelopeV1 {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: unsupported envelope %q (expected %q)", ErrInvalidEntitlementManifest, env.Envelope, brand.EntitlementEnvelopeV1)
	}
	keyID := strings.TrimSpace(env.SigningKeyID)
	if keyID == "" {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: signing_key_id is required", ErrInvalidEntitlementManifest)
	}

	strictB64 := base64.RawURLEncoding.Strict()
	rawPayload, err := strictB64.DecodeString(env.PayloadBase64)
	if err != nil || len(rawPayload) == 0 {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: payload_base64 must be non-empty strict base64url (no padding)", ErrInvalidEntitlementManifest)
	}
	sigBytes, err := strictB64.DecodeString(env.SignatureEd25519)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: signature_ed25519 must be 64-byte strict base64url (no padding)", ErrInvalidEntitlementManifest)
	}

	trustedKeys, err := brand.EffectiveSigningPublicKeys(extraSigningPubKeys)
	if err != nil {
		return nil, SignedEntitlementEnvelope{}, err
	}
	pub, ok := trustedKeys[keyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: untrusted signing_key_id %q", ErrInvalidEntitlementSignature, keyID)
	}

	transcript := buildEntitlementSigningTranscript(keyID, rawPayload)
	if !ed25519.Verify(pub, transcript, sigBytes) {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: signature mismatch for key %q", ErrInvalidEntitlementSignature, keyID)
	}

	// Inner JSON parsing runs ONLY after Ed25519 verification succeeds.
	var m EntitlementManifest
	innerDec := json.NewDecoder(bytes.NewReader(rawPayload))
	innerDec.DisallowUnknownFields()
	if err := innerDec.Decode(&m); err != nil {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: decode inner payload: %v", ErrInvalidEntitlementManifest, err)
	}
	var trailingInner any
	if err := innerDec.Decode(&trailingInner); !errors.Is(err, io.EOF) {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: trailing inner payload bytes", ErrInvalidEntitlementManifest)
	}
	if err := m.Validate(); err != nil {
		return nil, SignedEntitlementEnvelope{}, err
	}
	return &m, env, nil
}

// VerifyEntitlementManifestFile opens path safely with O_NOFOLLOW and verifies it via VerifyEntitlementManifestReader.
func VerifyEntitlementManifestFile(path string, extraSigningPubKeys map[string]ed25519.PublicKey) (*EntitlementManifest, SignedEntitlementEnvelope, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: empty path", ErrEntitlementManifestRequired)
	}
	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, SignedEntitlementEnvelope{}, ErrEntitlementManifestRequired
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: %q must not be a symlink", ErrInvalidEntitlementManifest, trimmed)
		}
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("open entitlements file %q: %w", trimmed, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, SignedEntitlementEnvelope{}, err
	}
	if !fi.Mode().IsRegular() {
		return nil, SignedEntitlementEnvelope{}, fmt.Errorf("%w: %q is not a regular file", ErrInvalidEntitlementManifest, trimmed)
	}
	return VerifyEntitlementManifestReader(f, extraSigningPubKeys)
}

// Validate checks structural, principal, mode, and timestamp invariants on EntitlementManifest.
func (m *EntitlementManifest) Validate() error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", ErrInvalidEntitlementManifest)
	}
	if m.SchemaVersion != EntitlementPayloadSchemaV1 {
		return fmt.Errorf("%w: unsupported schema_version %d (expected %d)", ErrInvalidEntitlementManifest, m.SchemaVersion, EntitlementPayloadSchemaV1)
	}
	if m.ManifestSeq == 0 {
		return fmt.Errorf("%w: manifest_seq must be >= 1", ErrInvalidEntitlementManifest)
	}
	m.OrgID = strings.TrimSpace(m.OrgID)
	if m.OrgID == "" {
		return fmt.Errorf("%w: org_id is required", ErrInvalidEntitlementManifest)
	}
	m.PrincipalKind = strings.ToLower(strings.TrimSpace(m.PrincipalKind))
	switch m.PrincipalKind {
	case PrincipalSeat, PrincipalCI, PrincipalAMI:
	default:
		return fmt.Errorf("%w: unsupported principal_kind %q (expected seat, ci, or ami)", ErrInvalidEntitlementManifest, m.PrincipalKind)
	}

	m.DeviceID = strings.TrimSpace(m.DeviceID)
	if m.PrincipalKind != PrincipalAMI && m.DeviceID == "" {
		return fmt.Errorf("%w: device_id is required for principal_kind=%q", ErrInvalidEntitlementManifest, m.PrincipalKind)
	}
	// Guardrail #5: omit/allow "fleet" (or "fleet:<id>") device_id for principal_kind="ami" / --from-file fleet manifests.

	m.CustomerKeyID = strings.ToLower(strings.TrimSpace(m.CustomerKeyID))
	if !isHexLen(m.CustomerKeyID, 16) {
		return fmt.Errorf("%w: customer_key_id %q must be 16 lowercase hex characters", ErrInvalidEntitlementManifest, m.CustomerKeyID)
	}

	issued, err := time.Parse(time.RFC3339, strings.TrimSpace(m.IssuedAt))
	if err != nil {
		return fmt.Errorf("%w: invalid issued_at %q: %v", ErrInvalidEntitlementManifest, m.IssuedAt, err)
	}
	expires, err := time.Parse(time.RFC3339, strings.TrimSpace(m.ExpiresAt))
	if err != nil {
		return fmt.Errorf("%w: invalid expires_at %q: %v", ErrInvalidEntitlementManifest, m.ExpiresAt, err)
	}
	grace, err := time.Parse(time.RFC3339, strings.TrimSpace(m.GraceUntil))
	if err != nil {
		return fmt.Errorf("%w: invalid grace_until %q: %v", ErrInvalidEntitlementManifest, m.GraceUntil, err)
	}
	if expires.Before(issued) {
		return fmt.Errorf("%w: expires_at (%s) precedes issued_at (%s)", ErrInvalidEntitlementManifest, m.ExpiresAt, m.IssuedAt)
	}
	if grace.Before(expires) {
		return fmt.Errorf("%w: grace_until (%s) precedes expires_at (%s)", ErrInvalidEntitlementManifest, m.GraceUntil, m.ExpiresAt)
	}
	m.issuedAtTime = issued.UTC()
	m.expiresAtTime = expires.UTC()
	m.graceUntilTime = grace.UTC()

	if len(m.AllowedModes) == 0 {
		return fmt.Errorf("%w: allowed_modes cannot be empty", ErrInvalidEntitlementManifest)
	}
	normModes := make([]string, 0, len(m.AllowedModes))
	seenModes := make(map[string]bool, len(m.AllowedModes))
	for _, rawMode := range m.AllowedModes {
		mode := strings.ToLower(strings.TrimSpace(rawMode))
		switch mode {
		case CommercialModeRun, CommercialModeBatch, CommercialModeChat, CommercialModeMCP:
			if !seenModes[mode] {
				seenModes[mode] = true
				normModes = append(normModes, mode)
			}
		default:
			return fmt.Errorf("%w: unsupported allowed_modes entry %q", ErrInvalidEntitlementManifest, rawMode)
		}
	}
	// Hard principal invariant: `ci` tokens must NEVER permit interactive `chat` or `mcp`,
	// and `ami` tokens must NEVER permit interactive `chat`.
	if m.PrincipalKind == PrincipalCI && (seenModes[CommercialModeChat] || seenModes[CommercialModeMCP]) {
		return fmt.Errorf("%w: principal_kind=%q cannot grant chat or mcp in allowed_modes", ErrInvalidEntitlementManifest, PrincipalCI)
	}
	if m.PrincipalKind == PrincipalAMI && seenModes[CommercialModeChat] {
		return fmt.Errorf("%w: principal_kind=%q cannot grant interactive chat in allowed_modes", ErrInvalidEntitlementManifest, PrincipalAMI)
	}
	m.AllowedModes = normModes

	seenTags := make(map[string]bool, len(m.EntitledCartridges))
	for i := range m.EntitledCartridges {
		e := &m.EntitledCartridges[i]
		e.CapabilityTag = strings.TrimSpace(e.CapabilityTag)
		e.Name = strings.TrimSpace(e.Name)
		e.Version = strings.TrimSpace(e.Version)
		e.BundleSerial = strings.TrimSpace(e.BundleSerial)
		e.SHA256 = strings.ToLower(strings.TrimSpace(e.SHA256))
		if e.CapabilityTag == "" || e.Name == "" || e.Version == "" || e.BundleSerial == "" {
			return fmt.Errorf("%w: entitled_cartridges[%d] requires capability_tag, name, version, and bundle_serial", ErrInvalidEntitlementManifest, i)
		}
		if !isHexLen(e.SHA256, 64) {
			return fmt.Errorf("%w: entitled_cartridges[%d] (%s) sha256 must be 64 hex characters", ErrInvalidEntitlementManifest, i, e.CapabilityTag)
		}
		if seenTags[e.CapabilityTag] {
			return fmt.Errorf("%w: duplicate capability_tag %q in entitled_cartridges", ErrInvalidEntitlementManifest, e.CapabilityTag)
		}
		seenTags[e.CapabilityTag] = true
	}
	return nil
}

// AllowsMode reports whether runtimeMode ("run", "batch", "chat", "mcp", or "" inspect) is permitted.
func (m *EntitlementManifest) AllowsMode(runtimeMode string) bool {
	mode := strings.ToLower(strings.TrimSpace(runtimeMode))
	if mode == "" {
		return true
	}
	if m == nil {
		return false
	}
	for _, allowed := range m.AllowedModes {
		if strings.EqualFold(allowed, mode) {
			return true
		}
	}
	return false
}

// MatchBundle enforces Guardrail #1 strict per-bundle load binding:
// `manifest.customer_key_id == customerKeyID` AND an `entitled_cartridges` entry
// matches `capabilityTag`, exact file `archiveSHA256`, AND `bundleSerial`.
func (m *EntitlementManifest) MatchBundle(customerKeyID, capabilityTag, archiveSHA256, bundleSerial string) (EntitledCartridgeEntry, error) {
	if m == nil {
		return EntitledCartridgeEntry{}, ErrEntitlementManifestRequired
	}
	if !strings.EqualFold(strings.TrimSpace(m.CustomerKeyID), strings.TrimSpace(customerKeyID)) {
		return EntitledCartridgeEntry{}, fmt.Errorf(
			"%w: entitlements.json customer_key_id=%s does not match bundle customer_key_id=%s",
			ErrCartridgeNotEntitled, m.CustomerKeyID, customerKeyID,
		)
	}
	wantTag := strings.TrimSpace(capabilityTag)
	wantSHA := strings.ToLower(strings.TrimSpace(archiveSHA256))
	wantSerial := strings.TrimSpace(bundleSerial)

	for _, entry := range m.EntitledCartridges {
		if entry.CapabilityTag != wantTag {
			continue
		}
		if !strings.EqualFold(entry.SHA256, wantSHA) {
			return EntitledCartridgeEntry{}, fmt.Errorf(
				"%w: %s bundle sha256 mismatch against entitlements.json (got %s, entitled %s)",
				ErrCartridgeNotEntitled, wantTag, wantSHA, entry.SHA256,
			)
		}
		if entry.BundleSerial != wantSerial {
			return EntitledCartridgeEntry{}, fmt.Errorf(
				"%w: %s bundle_serial mismatch against entitlements.json (got %q, entitled %q)",
				ErrCartridgeNotEntitled, wantTag, wantSerial, entry.BundleSerial,
			)
		}
		return entry, nil
	}
	return EntitledCartridgeEntry{}, fmt.Errorf("%w: %q is not listed in entitlements.json", ErrCartridgeNotEntitled, wantTag)
}

func resolveEntitlementFilePath(opts LoadOptions) string {
	if explicit := strings.TrimSpace(opts.EntitlementFile); explicit != "" {
		return filepath.Clean(explicit)
	}
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		if resolved, err := brand.DefaultConfigDir(); err == nil {
			cfgDir = resolved
		}
	}
	if cfgDir == "" {
		return ""
	}
	return filepath.Join(cfgDir, brand.DefaultEntitlementsFileName)
}

func enforceEncryptedBundleEntitlement(parsed *authenticatedEncryptedFrame, opts LoadOptions) (*EntitlementLeaseInfo, error) {
	if parsed == nil || opts.SkipEntitlementCheck {
		return nil, nil
	}

	var em *EntitlementManifest
	if opts.VerifiedEntitlement != nil {
		cp := *opts.VerifiedEntitlement
		if err := cp.Validate(); err != nil {
			return nil, err
		}
		em = &cp
	} else {
		entPath := resolveEntitlementFilePath(opts)
		loaded, _, err := VerifyEntitlementManifestFile(entPath, opts.ExtraSigningPublicKeys)
		if err != nil {
			if errors.Is(err, ErrEntitlementManifestRequired) && !parsed.header.RequiresEntitlementManifest {
				// Standalone M1/M2 bundle without requires_entitlement_manifest and no entitlements.json on disk.
				return nil, nil
			}
			return nil, fmt.Errorf("cartridge %q (%s): %w", parsed.manifest.Metadata.Name, parsed.manifest.Metadata.CapabilityTag, err)
		}
		if !parsed.header.RequiresEntitlementManifest && !strings.EqualFold(loaded.CustomerKeyID, parsed.header.CustomerKeyID) {
			// Unmanaged partner bundle wrapped to a different key in the keyring while an unrelated org entitlement exists.
			return nil, nil
		}
		em = loaded
	}

	if _, err := em.MatchBundle(
		parsed.header.CustomerKeyID,
		parsed.manifest.Metadata.CapabilityTag,
		parsed.report.ArchiveSHA256,
		parsed.header.BundleSerial,
	); err != nil {
		return nil, fmt.Errorf("cartridge %q (%s): %w", parsed.manifest.Metadata.Name, parsed.manifest.Metadata.CapabilityTag, err)
	}

	if mode := strings.ToLower(strings.TrimSpace(opts.RuntimeMode)); mode != "" && !em.AllowsMode(mode) {
		return nil, fmt.Errorf(
			"cartridge %q (%s): %w: mode %q blocked for principal_kind=%q (allowed_modes=%v)",
			parsed.manifest.Metadata.Name,
			parsed.manifest.Metadata.CapabilityTag,
			ErrCommercialModeDisallowed,
			mode,
			em.PrincipalKind,
			em.AllowedModes,
		)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	// Pre-NTP cold-boot clock tolerance: warn without hard-failing when system clock precedes issued_at by >24h.
	if now.Before(em.issuedAtTime.Add(-24 * time.Hour)) {
		if opts.OnWarning != nil {
			opts.OnWarning(fmt.Sprintf(
				"[entitlement] WARNING: system clock (%s) precedes %s issued_at (%s) by >24h (pre-NTP boot?); continuing",
				now.Format(time.RFC3339),
				parsed.manifest.Metadata.CapabilityTag,
				em.issuedAtTime.Format(time.RFC3339),
			))
		}
	}

	if now.After(em.graceUntilTime) {
		return nil, fmt.Errorf(
			"cartridge %q (%s): %w (expired=%s, grace_until=%s)",
			parsed.manifest.Metadata.Name,
			parsed.manifest.Metadata.CapabilityTag,
			ErrCartridgeSubscriptionExpired,
			em.expiresAtTime.Format(time.RFC3339),
			em.graceUntilTime.Format(time.RFC3339),
		)
	}

	inGrace := now.After(em.expiresAtTime)
	if inGrace {
		if opts.OnWarning != nil {
			opts.OnWarning(fmt.Sprintf(
				"[SUBSCRIPTION GRACE PERIOD] %s expired at %s (grace window ends %s) — run `%s cartridge sync` to renew",
				parsed.manifest.Metadata.CapabilityTag,
				em.expiresAtTime.Format(time.RFC3339),
				em.graceUntilTime.Format(time.RFC3339),
				brand.AppName,
			))
		}
	} else if rem := em.expiresAtTime.Sub(now); rem > 0 && rem <= 7*24*time.Hour {
		if opts.OnWarning != nil {
			days := int((rem + 24*time.Hour - 1) / (24 * time.Hour))
			opts.OnWarning(fmt.Sprintf(
				"note: %s lease renews within %dd (%s) — run `%s cartridge sync` after renewal",
				parsed.manifest.Metadata.CapabilityTag,
				days,
				em.expiresAtTime.Format("2006-01-02"),
				brand.AppName,
			))
		}
	}

	return &EntitlementLeaseInfo{
		OrgID:         em.OrgID,
		PrincipalKind: em.PrincipalKind,
		ManifestSeq:   em.ManifestSeq,
		IssuedAt:      em.issuedAtTime,
		ExpiresAt:     em.expiresAtTime,
		GraceUntil:    em.graceUntilTime,
		AllowedModes:  append([]string(nil), em.AllowedModes...),
		InGracePeriod: inGrace,
	}, nil
}

// ResolveOrCreateDeviceID computes a privacy-preserving SHA-256 device identifier
// backed by a persistent `0600` `~/.config/galt/device_id` fallback (created via
// `O_CREATE|O_EXCL`) so cloned VM templates or empty `/etc/machine-id` containers
// never collide on the same device hash. For `principalKind == "ci"`, an ephemeral
// per-invocation random hash is returned without touching disk.
func ResolveOrCreateDeviceID(configDir string, principalKind string) (string, error) {
	if strings.EqualFold(strings.TrimSpace(principalKind), PrincipalCI) {
		var rnd [16]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		sum := sha256.Sum256(append([]byte("galt-ci-ephemeral-v1:"), rnd[:]...))
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}

	cfg := strings.TrimSpace(configDir)
	if cfg == "" {
		var err error
		cfg, err = brand.DefaultConfigDir()
		if err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		return "", fmt.Errorf("create config dir for device_id: %w", err)
	}

	devPath := filepath.Join(cfg, brand.DefaultDeviceIDFileName)
	uuidVal, err := readOrCreateAtomicUUIDFile(devPath)
	if err != nil {
		return "", err
	}
	machineID := readOSMachineIDBestEffort()
	h := sha256.New()
	h.Write([]byte("galt-device-v1:"))
	h.Write([]byte(uuidVal))
	h.Write([]byte(":"))
	h.Write([]byte(machineID))
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func readOrCreateAtomicUUIDFile(path string) (string, error) {
	if raw, err := os.ReadFile(path); err == nil {
		if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 16 {
			return trimmed, nil
		}
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(rnd[:])
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return "", rErr
			}
			if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 16 {
				return trimmed, nil
			}
			return "", fmt.Errorf("device_id file %q is empty or truncated", path)
		}
		return "", fmt.Errorf("create device_id %q: %w", path, err)
	}
	if _, err := f.WriteString(token + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return token, nil
}

func readOSMachineIDBestEffort() string {
	for _, candidate := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		raw, err := os.ReadFile(candidate)
		if err == nil {
			if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
				return trimmed
			}
		}
	}
	return "no-os-machine-id"
}

func isHexLen(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
