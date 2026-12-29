package cartridge

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/brand"
)

const (
	maxOfflineSyncArchiveBytes int64 = 256 << 20 // 256 MiB total uncompressed .galt-sync.tar.gz ceiling
	maxOfflineSyncEntryBytes   int64 = 64 << 20  // 64 MiB single tar entry ceiling
	maxOfflineSyncEntries      int   = 64        // Maximum tar headers inside .galt-sync.tar.gz
	maxSyncRedirects           int   = 3
	defaultSyncLockTimeout           = 5 * time.Second
	defaultSyncHTTPTimeout           = 45 * time.Second
)

var (
	// ErrSyncSSRFSBlocked is returned when a sync target URL or direct-dial resolved IP
	// points to loopback, RFC1918, RFC4193, link-local, or cloud IMDS address space.
	ErrSyncSSRFBlocked = errors.New("cartridge sync: target host/IP blocked by SSRF security policy")

	// ErrSyncInsecureScheme is returned when an online sync or download URL is not https://.
	ErrSyncInsecureScheme = errors.New("cartridge sync: https:// scheme is required")
)

// SyncInstalledInventoryItem reports one currently installed commercial bundle during online sync.
type SyncInstalledInventoryItem struct {
	CapabilityTag string `json:"capability_tag"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	BundleSerial  string `json:"bundle_serial"`
	SHA256        string `json:"sha256"`
}

// OnlineSyncRequest is POSTed to `<RegistryURL>/v1/cartridges/sync`.
type OnlineSyncRequest struct {
	CustomerX25519Pub string                       `json:"customer_x25519_pub"`
	CustomerKeyID     string                       `json:"customer_key_id"`
	DeviceID          string                       `json:"device_id"`
	GaltVersion       string                       `json:"galt_version"`
	Installed         []SyncInstalledInventoryItem `json:"installed,omitempty"`
}

// OnlineSyncResponse is returned by `POST /v1/cartridges/sync`.
// InlineBundles optionally carries base64/raw bundles keyed by sha256 when small,
// or clients fetch each missing bundle via `EntitledCartridgeEntry.DownloadURL`.
type OnlineSyncResponse struct {
	SignedEntitlement SignedEntitlementEnvelope `json:"signed_entitlement"`
}

// SyncOptions configures `galt cartridge sync` (online HTTPS or air-gapped `--from-file`).
type SyncOptions struct {
	ConfigDir              string
	DestCartridgesDir      string
	CustomerKeyFile        string
	FromFile               string // Offline `.galt-sync.tar.gz` archive path; mutually exclusive with online sync
	RegistryBaseURL        string // Defaults to $GALT_REGISTRY_URL or https://api.galtops.com
	LicenseKey             string // Scoped token: galt_seat_..., galt_ci_..., or galt_ami_...
	AllowDowngrade         bool   // Permits manifest_seq < last_manifest_seq with explicit warning
	NoPrune                bool   // Retains local unsubscribed bundles on disk (still blocked from loading by entitlements.json)
	AllowPrereleaseFloor   bool
	ExtraSigningPublicKeys map[string]ed25519.PublicKey
	Now                    time.Time
	OnWarning              func(string)

	// Optional transport hooks for corporate HTTPS_PROXY & deterministic TLS unit tests.
	ProxyFunc       func(*http.Request) (*url.URL, error)
	LookupIPFunc    func(ctx context.Context, host string) ([]netip.Addr, error)
	TLSClientConfig *tls.Config
	DialOverride    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SyncCartridgeOutcome describes the action taken for one Cartridge during sync.
type SyncCartridgeOutcome struct {
	CapabilityTag string `json:"capability_tag"`
	Name          string `json:"name,omitempty"`
	Version       string `json:"version,omitempty"`
	BundleSerial  string `json:"bundle_serial,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Action        string `json:"action"` // "installed", "updated", "up_to_date", "pruned"
	Path          string `json:"path,omitempty"`
}

// SyncReport summarizes a completed `galt cartridge sync` transaction.
type SyncReport struct {
	Source         string                 `json:"source"` // "https" or "offline_file"
	OrgID          string                 `json:"org_id"`
	PrincipalKind  string                 `json:"principal_kind"`
	ManifestSeq    uint64                 `json:"manifest_seq"`
	CustomerKeyID  string                 `json:"customer_key_id"`
	AutoKeyCreated bool                   `json:"auto_key_created"`
	IssuedAt       string                 `json:"issued_at"`
	ExpiresAt      string                 `json:"expires_at"`
	GraceUntil     string                 `json:"grace_until"`
	AllowedModes   []string               `json:"allowed_modes"`
	BillingWarning string                 `json:"billing_warning,omitempty"`
	Outcomes       []SyncCartridgeOutcome `json:"outcomes"`
}

type entitlementSeqState struct {
	HighestSeqByScope map[string]uint64 `json:"highest_seq_by_scope"`
}

// SyncCartridges executes an atomic, flock-serialized Cartridge entitlement sync
// from either an air-gapped `.galt-sync.tar.gz` (`opts.FromFile`) or the HTTPS
// GaltOps Entitlement API (`POST /v1/cartridges/sync`).
func SyncCartridges(ctx context.Context, opts SyncOptions) (SyncReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	if cfgDir == "" {
		var err error
		cfgDir, err = brand.DefaultConfigDir()
		if err != nil {
			return SyncReport{}, err
		}
	}
	absCfgDir, err := filepath.Abs(cfgDir)
	if err != nil {
		return SyncReport{}, err
	}
	if err := os.MkdirAll(absCfgDir, 0o700); err != nil {
		return SyncReport{}, fmt.Errorf("create config dir %q: %w", absCfgDir, err)
	}

	destDir := strings.TrimSpace(opts.DestCartridgesDir)
	if destDir == "" {
		destDir = filepath.Join(absCfgDir, brand.DefaultCartridgesSubdir)
	}
	absDestDir, err := filepath.Abs(destDir)
	if err != nil {
		return SyncReport{}, err
	}
	if err := os.MkdirAll(absDestDir, 0o700); err != nil {
		return SyncReport{}, fmt.Errorf("create cartridges dir %q: %w", absDestDir, err)
	}

	lockPath := filepath.Join(absCfgDir, brand.DefaultSyncLockFileName)
	unlock, err := acquireExclusiveFileLock(lockPath, defaultSyncLockTimeout)
	if err != nil {
		return SyncReport{}, err
	}
	defer unlock()

	if strings.TrimSpace(opts.FromFile) != "" {
		return syncFromOfflineArchiveLocked(ctx, absCfgDir, absDestDir, opts)
	}
	return syncFromHTTPSLocked(ctx, absCfgDir, absDestDir, opts)
}

func syncFromOfflineArchiveLocked(ctx context.Context, absCfgDir, absDestDir string, opts SyncOptions) (SyncReport, error) {
	if err := ctx.Err(); err != nil {
		return SyncReport{}, err
	}
	rawEntBytes, archiveBundlesBySHA, err := readVerifiedOfflineSyncArchive(opts.FromFile)
	if err != nil {
		return SyncReport{}, err
	}

	em, _, err := VerifyEntitlementManifestReader(bytes.NewReader(rawEntBytes), opts.ExtraSigningPublicKeys)
	if err != nil {
		return SyncReport{}, err
	}

	// Air-gapped `--from-file` supports shared fleet/org X25519 keys pre-provisioned in
	// cartridge.key, keys/*.key, or $GALT_CARTRIDGE_KEY (auto-keygen is NEVER run here
	// because a freshly generated random key could never decrypt a pre-packed tarball).
	kr, err := LoadCustomerKeyring(absCfgDir, opts.CustomerKeyFile)
	if err != nil {
		return SyncReport{}, err
	}
	if kr.Len() == 0 {
		return SyncReport{}, fmt.Errorf("cartridge sync --from-file: %w (pre-provision fleet/org X25519 key in cartridge.key, keys/*.key, or $%s)", ErrCustomerKeyRequired, brand.CartridgeKeyEnvVar)
	}
	if _, ok := kr.Lookup(em.CustomerKeyID); !ok {
		return SyncReport{}, fmt.Errorf(
			"cartridge sync --from-file: %w: archive requires customer_key_id=%s, local keyring has [%s]",
			ErrCustomerKeyMismatch, em.CustomerKeyID, strings.Join(kr.KeyIDs(), ", "),
		)
	}

	if err := checkEntitlementSequenceAntiRollback(absCfgDir, em, opts); err != nil {
		return SyncReport{}, err
	}

	existingBySHA, existingByTag := scanInstalledEncryptedBundles(absDestDir, opts)

	fetchBlob := func(_ context.Context, entry EntitledCartridgeEntry) ([]byte, error) {
		raw, ok := archiveBundlesBySHA[strings.ToLower(entry.SHA256)]
		if !ok {
			return nil, fmt.Errorf("%w: offline sync archive is missing bundle %s (sha256=%s)", ErrInvalidBundle, entry.CapabilityTag, entry.SHA256)
		}
		return raw, nil
	}

	outcomes, err := commitSyncedBundlesAndManifestLocked(ctx, absCfgDir, absDestDir, kr, em, rawEntBytes, existingBySHA, existingByTag, fetchBlob, opts)
	if err != nil {
		return SyncReport{}, err
	}

	if strings.TrimSpace(em.BillingWarning) != "" && opts.OnWarning != nil {
		opts.OnWarning("[billing] " + strings.TrimSpace(em.BillingWarning))
	}

	return SyncReport{
		Source:         "offline_file",
		OrgID:          em.OrgID,
		PrincipalKind:  em.PrincipalKind,
		ManifestSeq:    em.ManifestSeq,
		CustomerKeyID:  em.CustomerKeyID,
		AutoKeyCreated: false,
		IssuedAt:       em.IssuedAt,
		ExpiresAt:      em.ExpiresAt,
		GraceUntil:     em.GraceUntil,
		AllowedModes:   append([]string(nil), em.AllowedModes...),
		BillingWarning: em.BillingWarning,
		Outcomes:       outcomes,
	}, nil
}

func syncFromHTTPSLocked(ctx context.Context, absCfgDir, absDestDir string, opts SyncOptions) (SyncReport, error) {
	licKey := strings.TrimSpace(opts.LicenseKey)
	if licKey == "" {
		licKey = strings.TrimSpace(os.Getenv(brand.LicenseKeyEnvVar))
	}
	if licKey == "" {
		return SyncReport{}, fmt.Errorf("cartridge sync: %s is required (run `%s auth set galt_license <galt_seat_...|galt_ci_...|galt_ami_...>`)", brand.LicenseKeyEnvVar, brand.AppName)
	}
	principalKind, err := PrincipalKindFromLicenseToken(licKey)
	if err != nil {
		return SyncReport{}, fmt.Errorf("cartridge sync: %w", err)
	}

	kr, activeKP, autoCreated, err := resolveOrAutoCreateSyncKeyring(absCfgDir, opts.CustomerKeyFile, principalKind)
	if err != nil {
		return SyncReport{}, err
	}

	deviceID, err := ResolveOrCreateDeviceID(absCfgDir, principalKind)
	if err != nil {
		return SyncReport{}, err
	}

	baseURL := strings.TrimSpace(opts.RegistryBaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(os.Getenv(brand.RegistryURLEnvVar))
	}
	if baseURL == "" {
		baseURL = brand.DefaultRegistryBaseURL
	}
	syncEndpoint := strings.TrimRight(baseURL, "/") + "/v1/cartridges/sync"
	if err := validateHTTPSAndTargetHost(syncEndpoint); err != nil {
		return SyncReport{}, err
	}

	existingBySHA, existingByTag := scanInstalledEncryptedBundles(absDestDir, opts)
	inv := make([]SyncInstalledInventoryItem, 0, len(existingByTag))
	for _, b := range existingByTag {
		inv = append(inv, SyncInstalledInventoryItem{
			CapabilityTag: b.tag,
			Name:          b.name,
			Version:       b.version,
			BundleSerial:  b.serial,
			SHA256:        b.sha256,
		})
	}
	sort.Slice(inv, func(i, j int) bool { return inv[i].CapabilityTag < inv[j].CapabilityTag })

	reqPayload, err := json.Marshal(OnlineSyncRequest{
		CustomerX25519Pub: activeKP.PublicToken(),
		CustomerKeyID:     activeKP.KeyID,
		DeviceID:          deviceID,
		GaltVersion:       brand.EffectiveVersion(),
		Installed:         inv,
	})
	if err != nil {
		return SyncReport{}, err
	}

	client := buildHardenedSyncHTTPClient(opts)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, syncEndpoint, bytes.NewReader(reqPayload))
	if err != nil {
		return SyncReport{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+licKey)
	httpReq.Header.Set("User-Agent", brand.AppName+"/"+brand.EffectiveVersion())

	resp, err := client.Do(httpReq)
	if err != nil {
		return SyncReport{}, fmt.Errorf("cartridge sync POST %s: %w", syncEndpoint, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxEntitlementFileBytes*2))
	if err != nil {
		return SyncReport{}, fmt.Errorf("read sync response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return SyncReport{}, fmt.Errorf("cartridge sync HTTP %d: %s", resp.StatusCode, msg)
	}

	// Accept either a direct SignedEntitlementEnvelope or an OnlineSyncResponse wrapper.
	rawEntBytes := respBytes
	var wrapped OnlineSyncResponse
	if json.Unmarshal(respBytes, &wrapped) == nil && wrapped.SignedEntitlement.Envelope != "" {
		rawEntBytes, err = json.MarshalIndent(wrapped.SignedEntitlement, "", "  ")
		if err != nil {
			return SyncReport{}, err
		}
		rawEntBytes = append(rawEntBytes, '\n')
	}

	em, _, err := VerifyEntitlementManifestReader(bytes.NewReader(rawEntBytes), opts.ExtraSigningPublicKeys)
	if err != nil {
		return SyncReport{}, err
	}
	if !strings.EqualFold(em.CustomerKeyID, activeKP.KeyID) {
		if _, ok := kr.Lookup(em.CustomerKeyID); !ok {
			return SyncReport{}, fmt.Errorf("%w: server returned manifest for customer_key_id=%s, local key is %s", ErrCustomerKeyMismatch, em.CustomerKeyID, activeKP.KeyID)
		}
	}
	if em.PrincipalKind != principalKind {
		return SyncReport{}, fmt.Errorf("%w: token principal_kind=%q mismatch against manifest principal_kind=%q", ErrInvalidEntitlementManifest, principalKind, em.PrincipalKind)
	}

	if err := checkEntitlementSequenceAntiRollback(absCfgDir, em, opts); err != nil {
		return SyncReport{}, err
	}

	fetchBlob := func(c context.Context, entry EntitledCartridgeEntry) ([]byte, error) {
		dlURL := strings.TrimSpace(entry.DownloadURL)
		if dlURL == "" {
			dlURL = strings.TrimRight(baseURL, "/") + "/v1/cartridges/blobs/" + entry.SHA256
		}
		if err := validateHTTPSAndTargetHost(dlURL); err != nil {
			return nil, fmt.Errorf("download %s: %w", entry.CapabilityTag, err)
		}
		dlReq, err := http.NewRequestWithContext(c, http.MethodGet, dlURL, nil)
		if err != nil {
			return nil, err
		}
		dlReq.Header.Set("User-Agent", brand.AppName+"/"+brand.EffectiveVersion())
		if sameOriginStrings(syncEndpoint, dlURL) {
			dlReq.Header.Set("Authorization", "Bearer "+licKey)
		}
		dlResp, err := client.Do(dlReq)
		if err != nil {
			return nil, fmt.Errorf("download %s: %w", entry.CapabilityTag, err)
		}
		defer dlResp.Body.Close()
		if dlResp.StatusCode != http.StatusOK {
			errSnippet, _ := io.ReadAll(io.LimitReader(dlResp.Body, 512))
			return nil, fmt.Errorf("download %s HTTP %d: %s", entry.CapabilityTag, dlResp.StatusCode, strings.TrimSpace(string(errSnippet)))
		}
		rawBlob, err := io.ReadAll(io.LimitReader(dlResp.Body, maxEncryptedBundleBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read %s blob: %w", entry.CapabilityTag, err)
		}
		if int64(len(rawBlob)) > maxEncryptedBundleBytes {
			return nil, fmt.Errorf("download %s exceeds %d-byte limit", entry.CapabilityTag, maxEncryptedBundleBytes)
		}
		return rawBlob, nil
	}

	outcomes, err := commitSyncedBundlesAndManifestLocked(ctx, absCfgDir, absDestDir, kr, em, rawEntBytes, existingBySHA, existingByTag, fetchBlob, opts)
	if err != nil {
		return SyncReport{}, err
	}

	if strings.TrimSpace(em.BillingWarning) != "" && opts.OnWarning != nil {
		opts.OnWarning("[billing] " + strings.TrimSpace(em.BillingWarning))
	}

	return SyncReport{
		Source:         "https",
		OrgID:          em.OrgID,
		PrincipalKind:  em.PrincipalKind,
		ManifestSeq:    em.ManifestSeq,
		CustomerKeyID:  em.CustomerKeyID,
		AutoKeyCreated: autoCreated,
		IssuedAt:       em.IssuedAt,
		ExpiresAt:      em.ExpiresAt,
		GraceUntil:     em.GraceUntil,
		AllowedModes:   append([]string(nil), em.AllowedModes...),
		BillingWarning: em.BillingWarning,
		Outcomes:       outcomes,
	}, nil
}

type installedEncSummary struct {
	path        string
	tag         string
	name        string
	version     string
	serial      string
	sha256      string
	custKeyID   string
	requiresEnt bool
}

func scanInstalledEncryptedBundles(absDestDir string, opts SyncOptions) (bySHA map[string]installedEncSummary, byTag map[string]installedEncSummary) {
	bySHA = make(map[string]installedEncSummary)
	byTag = make(map[string]installedEncSummary)
	entries, err := os.ReadDir(absDestDir)
	if err != nil {
		return bySHA, byTag
	}
	vOpts := LoadOptions{
		AllowPrereleaseFloor:   opts.AllowPrereleaseFloor,
		ExtraSigningPublicKeys: opts.ExtraSigningPublicKeys,
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), EncryptedBundleExt) {
			continue
		}
		full := filepath.Join(absDestDir, e.Name())
		m, rep, err := VerifyEncryptedBundle(full, vOpts)
		if err != nil || m == nil {
			continue
		}
		sum := installedEncSummary{
			path:        full,
			tag:         m.Metadata.CapabilityTag,
			name:        m.Metadata.Name,
			version:     m.Metadata.Version,
			serial:      rep.BundleSerial,
			sha256:      strings.ToLower(rep.ArchiveSHA256),
			custKeyID:   strings.ToLower(rep.CustomerKeyID),
			requiresEnt: rep.RequiresEntitlementManifest,
		}
		bySHA[sum.sha256] = sum
		byTag[sum.tag] = sum
	}
	return bySHA, byTag
}

func checkEntitlementSequenceAntiRollback(absCfgDir string, incoming *EntitlementManifest, opts SyncOptions) error {
	scopeKey := incoming.OrgID + "|" + incoming.CustomerKeyID
	statePath := filepath.Join(absCfgDir, brand.DefaultEntitlementStateFileName)
	var maxSeen uint64

	if rawState, err := os.ReadFile(statePath); err == nil {
		var st entitlementSeqState
		if json.Unmarshal(rawState, &st) == nil && st.HighestSeqByScope != nil {
			if prev := st.HighestSeqByScope[scopeKey]; prev > maxSeen {
				maxSeen = prev
			}
		}
	}

	entPath := filepath.Join(absCfgDir, brand.DefaultEntitlementsFileName)
	if existing, _, err := VerifyEntitlementManifestFile(entPath, opts.ExtraSigningPublicKeys); err == nil && existing != nil {
		if existing.OrgID == incoming.OrgID && strings.EqualFold(existing.CustomerKeyID, incoming.CustomerKeyID) && existing.ManifestSeq > maxSeen {
			maxSeen = existing.ManifestSeq
		}
	}

	if incoming.ManifestSeq < maxSeen {
		if !opts.AllowDowngrade {
			return fmt.Errorf(
				"%w: incoming manifest_seq=%d < highest verified manifest_seq=%d for (%s)",
				ErrEntitlementManifestRollback, incoming.ManifestSeq, maxSeen, scopeKey,
			)
		}
		if opts.OnWarning != nil {
			opts.OnWarning(fmt.Sprintf(
				"[entitlement] WARNING: --allow-downgrade permitted manifest_seq rollback (%d -> %d) for %s",
				maxSeen, incoming.ManifestSeq, scopeKey,
			))
		}
	}
	return nil
}

func persistEntitlementSequenceStateAtomic(absCfgDir string, em *EntitlementManifest) error {
	statePath := filepath.Join(absCfgDir, brand.DefaultEntitlementStateFileName)
	var st entitlementSeqState
	if rawState, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(rawState, &st)
	}
	if st.HighestSeqByScope == nil {
		st.HighestSeqByScope = make(map[string]uint64)
	}
	scopeKey := em.OrgID + "|" + em.CustomerKeyID
	st.HighestSeqByScope[scopeKey] = em.ManifestSeq
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeFileFsyncAtomic(absCfgDir, statePath, raw, 0o600)
}

func commitSyncedBundlesAndManifestLocked(
	ctx context.Context,
	absCfgDir string,
	absDestDir string,
	kr *CustomerKeyring,
	em *EntitlementManifest,
	rawEntBytes []byte,
	existingBySHA map[string]installedEncSummary,
	existingByTag map[string]installedEncSummary,
	fetchBlob func(context.Context, EntitledCartridgeEntry) ([]byte, error),
	opts SyncOptions,
) ([]SyncCartridgeOutcome, error) {
	entitledTagSet := make(map[string]EntitledCartridgeEntry, len(em.EntitledCartridges))
	var outcomes []SyncCartridgeOutcome

	type stagedCommit struct {
		tmpPath   string
		finalPath string
		oldPath   string
		entry     EntitledCartridgeEntry
		action    string
	}
	var staged []stagedCommit
	cleanupStaged := func() {
		for _, sc := range staged {
			if sc.tmpPath != "" {
				_ = os.Remove(sc.tmpPath)
			}
		}
	}
	defer cleanupStaged()

	// Phase 1: Stage & verify every added/updated bundle into 0600 temp files inside absDestDir.
	for _, entry := range em.EntitledCartridges {
		entitledTagSet[entry.CapabilityTag] = entry
		wantSHA := strings.ToLower(entry.SHA256)
		if cur, ok := existingBySHA[wantSHA]; ok && cur.tag == entry.CapabilityTag && cur.serial == entry.BundleSerial {
			outcomes = append(outcomes, SyncCartridgeOutcome{
				CapabilityTag: entry.CapabilityTag,
				Name:          entry.Name,
				Version:       entry.Version,
				BundleSerial:  entry.BundleSerial,
				SHA256:        entry.SHA256,
				Action:        "up_to_date",
				Path:          cur.path,
			})
			continue
		}

		rawBlob, err := fetchBlob(ctx, entry)
		if err != nil {
			return nil, err
		}
		if entry.SizeBytes > 0 && int64(len(rawBlob)) != entry.SizeBytes {
			return nil, fmt.Errorf("%w: %s size mismatch (got %d, manifest expects %d)", ErrInvalidBundle, entry.CapabilityTag, len(rawBlob), entry.SizeBytes)
		}
		sum := sha256.Sum256(rawBlob)
		gotSHA := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotSHA, wantSHA) {
			return nil, fmt.Errorf("%w: %s sha256 mismatch (got %s, manifest expects %s)", ErrInvalidBundle, entry.CapabilityTag, gotSHA, wantSHA)
		}

		tmpFile, err := os.CreateTemp(absDestDir, ".galt-sync-stage-*"+EncryptedBundleExt)
		if err != nil {
			return nil, fmt.Errorf("create sync stage file: %w", err)
		}
		tmpPath := tmpFile.Name()
		if err := tmpFile.Chmod(0o600); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if _, err := tmpFile.Write(rawBlob); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := tmpFile.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}

		// Full Verify-Before-Parse Ed25519 + Entitlement binding + X25519/AES-GCM in-RAM test decryption!
		loaded, err := LoadEncryptedBundle(tmpPath, LoadOptions{
			ConfigDir:              absCfgDir,
			CustomerKeyring:        kr,
			VerifiedEntitlement:    em,
			AllowPrereleaseFloor:   opts.AllowPrereleaseFloor,
			ExtraSigningPublicKeys: opts.ExtraSigningPublicKeys,
			Now:                    opts.Now,
			OnWarning:              opts.OnWarning,
		})
		if err != nil {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("verify synced bundle %s: %w", entry.CapabilityTag, err)
		}
		if loaded.CapabilityTag() != entry.CapabilityTag || loaded.Name() != entry.Name || loaded.Manifest.Metadata.Version != entry.Version {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("%w: %s metadata mismatch against entitlements.json", ErrInvalidBundle, entry.CapabilityTag)
		}

		safeFileBase := filepath.Base(entry.Name) + EncryptedBundleExt
		if safeFileBase == "" || safeFileBase == "."+EncryptedBundleExt || strings.ContainsAny(entry.Name, `/\`) || strings.Contains(entry.Name, "..") {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("%w: unsafe cartridge name %q", ErrInvalidBundle, entry.Name)
		}
		finalPath := filepath.Join(absDestDir, safeFileBase)
		if lfi, lErr := os.Lstat(finalPath); lErr == nil && (lfi.Mode()&os.ModeSymlink != 0 || lfi.IsDir()) {
			_ = os.Remove(tmpPath)
			return nil, fmt.Errorf("%w: destination %q is a symlink or directory", ErrInvalidBundle, finalPath)
		}

		action := "installed"
		oldPath := ""
		if prev, existed := existingByTag[entry.CapabilityTag]; existed {
			action = "updated"
			if prev.path != finalPath {
				oldPath = prev.path
			}
		}
		staged = append(staged, stagedCommit{
			tmpPath:   tmpPath,
			finalPath: finalPath,
			oldPath:   oldPath,
			entry:     entry,
			action:    action,
		})
	}

	// Phase 2: Atomically rename all verified staged bundles into absDestDir.
	for i := range staged {
		sc := &staged[i]
		if err := os.Rename(sc.tmpPath, sc.finalPath); err != nil {
			return nil, fmt.Errorf("commit synced bundle %s: %w", sc.entry.CapabilityTag, err)
		}
		sc.tmpPath = ""
		if sc.oldPath != "" {
			_ = os.Remove(sc.oldPath)
		}
		outcomes = append(outcomes, SyncCartridgeOutcome{
			CapabilityTag: sc.entry.CapabilityTag,
			Name:          sc.entry.Name,
			Version:       sc.entry.Version,
			BundleSerial:  sc.entry.BundleSerial,
			SHA256:        sc.entry.SHA256,
			Action:        sc.action,
			Path:          sc.finalPath,
		})
	}
	syncDirectoryBestEffort(absDestDir)

	// Phase 3: Atomically commit `entitlements.json` and `entitlements.state.json`.
	entPath := filepath.Join(absCfgDir, brand.DefaultEntitlementsFileName)
	if err := writeFileFsyncAtomic(absCfgDir, entPath, rawEntBytes, 0o600); err != nil {
		return nil, err
	}
	if err := persistEntitlementSequenceStateAtomic(absCfgDir, em); err != nil {
		return nil, err
	}
	syncDirectoryBestEffort(absCfgDir)

	// Phase 4 (PRUNE LAST): Remove unsubscribed / explicitly removed `.cartridge.enc` bundles.
	if !opts.NoPrune {
		removedSet := make(map[string]bool, len(em.RemovedTags))
		for _, rt := range em.RemovedTags {
			if t := strings.TrimSpace(rt); t != "" {
				removedSet[t] = true
			}
		}
		for tag, prev := range existingByTag {
			if _, stillEntitled := entitledTagSet[tag]; stillEntitled {
				continue
			}
			if removedSet[tag] || (prev.requiresEnt && strings.EqualFold(prev.custKeyID, em.CustomerKeyID)) {
				if err := os.Remove(prev.path); err == nil || errors.Is(err, os.ErrNotExist) {
					outcomes = append(outcomes, SyncCartridgeOutcome{
						CapabilityTag: tag,
						Name:          prev.name,
						Version:       prev.version,
						BundleSerial:  prev.serial,
						SHA256:        prev.sha256,
						Action:        "pruned",
						Path:          prev.path,
					})
				}
			}
		}
		syncDirectoryBestEffort(absDestDir)
	}

	sort.Slice(outcomes, func(i, j int) bool { return outcomes[i].CapabilityTag < outcomes[j].CapabilityTag })
	return outcomes, nil
}

func resolveOrAutoCreateSyncKeyring(absCfgDir, explicitKeyFile, principalKind string) (*CustomerKeyring, CustomerX25519KeyPair, bool, error) {
	if strings.EqualFold(principalKind, PrincipalCI) && strings.TrimSpace(explicitKeyFile) == "" && strings.TrimSpace(os.Getenv(brand.CartridgeKeyEnvVar)) == "" && strings.TrimSpace(os.Getenv(brand.CartridgeKeyFileEnvVar)) == "" {
		// Check if a key already exists in absCfgDir; if not, generate an atomic 0600 key in absCfgDir (which in CI is ephemeral).
	}
	kr, err := LoadCustomerKeyring(absCfgDir, explicitKeyFile)
	if err != nil {
		return nil, CustomerX25519KeyPair{}, false, err
	}
	if kr.Len() > 0 {
		ids := kr.KeyIDs()
		kp, _ := kr.Lookup(ids[len(ids)-1])
		return kr, kp, false, nil
	}

	// Online sync atomic O_CREATE|O_EXCL 0600 auto-keygen (private key never leaves host).
	keyPath := strings.TrimSpace(explicitKeyFile)
	if keyPath == "" {
		keyPath = strings.TrimSpace(os.Getenv(brand.CartridgeKeyFileEnvVar))
	}
	if keyPath == "" {
		keyPath = filepath.Join(absCfgDir, brand.DefaultCartridgeKeyFileName)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, CustomerX25519KeyPair{}, false, err
	}

	kp, err := GenerateCustomerX25519Key()
	if err != nil {
		return nil, CustomerX25519KeyPair{}, false, err
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			krReloaded, rErr := LoadCustomerKeyring(absCfgDir, explicitKeyFile)
			if rErr != nil || krReloaded.Len() == 0 {
				return nil, CustomerX25519KeyPair{}, false, fmt.Errorf("reload raced customer key %q: %w", keyPath, rErr)
			}
			ids := krReloaded.KeyIDs()
			existingKP, _ := krReloaded.Lookup(ids[len(ids)-1])
			return krReloaded, existingKP, false, nil
		}
		return nil, CustomerX25519KeyPair{}, false, fmt.Errorf("atomic create %q: %w", keyPath, err)
	}
	body := fmt.Sprintf("# GaltOps customer X25519 decryption key (auto-created by galt cartridge sync; key_id=%s)\n# Public token: %s\n%s\n", kp.KeyID, kp.PublicToken(), kp.PrivateToken())
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, CustomerX25519KeyPair{}, false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, CustomerX25519KeyPair{}, false, err
	}
	if err := f.Close(); err != nil {
		return nil, CustomerX25519KeyPair{}, false, err
	}

	krOut := &CustomerKeyring{}
	krOut.add(kp)
	return krOut, kp, true, nil
}

// buildHardenedSyncHTTPClient constructs an *http.Client that:
//  1. Honors corporate `HTTPS_PROXY` (`http.ProxyFromEnvironment` or `opts.ProxyFunc`),
//     applying the loopback/RFC1918/RFC4193/link-local/IMDS IP block ONLY to direct
//     (non-proxied) dials AND to all initial/redirect target URLs (Guardrail #2).
//  2. Strips `Authorization` headers on any cross-origin redirect and caps redirects at 3 HTTPS hops.
func buildHardenedSyncHTTPClient(opts SyncOptions) *http.Client {
	proxyFn := opts.ProxyFunc
	if proxyFn == nil {
		proxyFn = http.ProxyFromEnvironment
	}
	lookupFn := opts.LookupIPFunc
	if lookupFn == nil {
		lookupFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			return ips, err
		}
	}
	baseDial := opts.DialOverride
	if baseDial == nil {
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = dialer.DialContext
	}

	tr := &http.Transport{
		Proxy:             proxyFn,
		TLSClientConfig:   opts.TLSClientConfig,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("split host:port %q: %w", addr, err)
			}
			// Guardrail #2: Check whether this dial is going through an enterprise HTTPS_PROXY.
			// When net/http dials a configured proxy, `addr` is the proxy's host:port (which may
			// legitimately reside on corporate RFC1918 space like 10.x.x.x:3128), while the target
			// origin URL was ALREADY validated by validateHTTPSAndTargetHost / CheckRedirect!
			if isConfiguredProxyEndpoint(proxyFn, host, port) {
				return baseDial(ctx, network, addr)
			}

			// Direct (non-proxied) dial: resolve and block loopback, RFC1918, RFC4193, link-local, and IMDS IPs.
			if isBlockedTargetHostname(host) {
				return nil, fmt.Errorf("%w: blocked hostname %q", ErrSyncSSRFBlocked, host)
			}
			if ip, parseErr := netip.ParseAddr(strings.Trim(host, "[]")); parseErr == nil {
				if isBlockedSSRFAddr(ip) {
					return nil, fmt.Errorf("%w: blocked IP %s", ErrSyncSSRFBlocked, ip)
				}
				return baseDial(ctx, network, net.JoinHostPort(ip.String(), port))
			}

			addrs, err := lookupFn(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ip := range addrs {
				if isBlockedSSRFAddr(ip) {
					return nil, fmt.Errorf("%w: %q resolved to blocked address %s", ErrSyncSSRFBlocked, host, ip)
				}
			}
			// Dial the validated IP literal directly to eliminate DNS-rebinding TOCTOU.
			return baseDial(ctx, network, net.JoinHostPort(addrs[0].String(), port))
		},
	}

	return &http.Client{
		Transport: tr,
		Timeout:   defaultSyncHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxSyncRedirects {
				return fmt.Errorf("cartridge sync: stopped after %d redirects", maxSyncRedirects)
			}
			if err := validateHTTPSAndTargetHost(req.URL.String()); err != nil {
				return err
			}
			if len(via) > 0 && !sameOriginURLs(via[0].URL, req.URL) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

func isConfiguredProxyEndpoint(proxyFn func(*http.Request) (*url.URL, error), dialHost, dialPort string) bool {
	if proxyFn == nil {
		return false
	}
	probeReq, err := http.NewRequest(http.MethodGet, "https://api.galtops.com/v1/cartridges/sync", nil)
	if err != nil {
		return false
	}
	pURL, err := proxyFn(probeReq)
	if err != nil || pURL == nil {
		return false
	}
	pHost := pURL.Hostname()
	pPort := pURL.Port()
	if pPort == "" {
		if strings.EqualFold(pURL.Scheme, "https") {
			pPort = "443"
		} else {
			pPort = "80"
		}
	}
	return strings.EqualFold(pHost, dialHost) && pPort == dialPort
}

func validateHTTPSAndTargetHost(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: got %q", ErrSyncInsecureScheme, u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("invalid URL %q: empty host", rawURL)
	}
	if isBlockedTargetHostname(host) {
		return fmt.Errorf("%w: target host %q is internal/restricted", ErrSyncSSRFBlocked, host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if isBlockedSSRFAddr(ip) {
			return fmt.Errorf("%w: target IP %s is internal/restricted", ErrSyncSSRFBlocked, ip)
		}
	}
	return nil
}

func isBlockedTargetHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "metadata.google.internal" || h == "metadata" || h == "instance-data" {
		return true
	}
	return false
}

func isBlockedSSRFAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() ||
		ip.IsLoopback() ||
		ip.IsUnspecified() ||
		ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() {
		return true
	}
	// Explicitly block AWS IPv6 IMDS (`fd00:ec2::254`, already covered by IsPrivate RFC4193 fc00::/7)
	// and carrier-grade NAT `100.64.0.0/10`.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return true
		}
	}
	return false
}

func sameOriginStrings(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil {
		return false
	}
	return sameOriginURLs(ua, ub)
}

func sameOriginURLs(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectiveURLPort(a) == effectiveURLPort(b)
}

func effectiveURLPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}

// PackOfflineSyncBundle packages a signed `entitlements.json` and 0..N `.cartridge.enc`
// files into a flat, deterministic `.galt-sync.tar.gz` archive for air-gapped `--from-file` AMIs.
func PackOfflineSyncBundle(outTarGzPath string, rawSignedEntitlementsJSON []byte, encryptedBundlePaths []string) error {
	trimmedOut := strings.TrimSpace(outTarGzPath)
	if trimmedOut == "" {
		return errors.New("pack offline sync bundle: output path is required")
	}
	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return err
	}

	var buf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	gzw.ModTime = time.Unix(0, 0).UTC()
	tw := tar.NewWriter(gzw)

	writeEntry := func(name string, payload []byte) error {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Size:     int64(len(payload)),
			Mode:     0o600,
			ModTime:  time.Unix(0, 0).UTC(),
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(payload)
		return err
	}

	if err := writeEntry(brand.DefaultEntitlementsFileName, rawSignedEntitlementsJSON); err != nil {
		return err
	}
	seenNames := map[string]bool{brand.DefaultEntitlementsFileName: true}
	sortedPaths := append([]string(nil), encryptedBundlePaths...)
	sort.Strings(sortedPaths)
	for _, p := range sortedPaths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read %q: %w", p, err)
		}
		base := filepath.Base(p)
		if !strings.HasSuffix(strings.ToLower(base), EncryptedBundleExt) {
			return fmt.Errorf("offline sync bundle entry %q must end with %s", base, EncryptedBundleExt)
		}
		if seenNames[base] {
			return fmt.Errorf("duplicate entry name %q in offline sync bundle", base)
		}
		seenNames[base] = true
		if err := writeEntry(base, raw); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gzw.Close(); err != nil {
		return err
	}
	return writeFileFsyncAtomic(filepath.Dir(absOut), absOut, buf.Bytes(), 0o600)
}

func readVerifiedOfflineSyncArchive(archivePath string) (rawEntitlements []byte, bundlesBySHA map[string][]byte, err error) {
	trimmed := strings.TrimSpace(archivePath)
	if trimmed == "" {
		return nil, nil, fmt.Errorf("%w: offline sync archive path is required", ErrInvalidBundle)
	}
	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, fmt.Errorf("%w: %q must not be a symlink", ErrInvalidBundle, trimmed)
		}
		return nil, nil, fmt.Errorf("open offline sync archive %q: %w", trimmed, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidBundle, trimmed)
	}
	if fi.Size() > maxOfflineSyncArchiveBytes {
		return nil, nil, fmt.Errorf("%w: offline sync archive exceeds %d-byte limit", ErrInvalidBundle, maxOfflineSyncArchiveBytes)
	}

	gzr, err := gzip.NewReader(io.LimitReader(f, maxOfflineSyncArchiveBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: open gzip stream: %v", ErrInvalidBundle, err)
	}
	defer gzr.Close()
	gzr.Multistream(false)

	tr := tar.NewReader(gzr)
	bundlesBySHA = make(map[string][]byte)
	var totalBytes int64
	entryCount := 0
	seenNames := make(map[string]bool)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: read tar header: %v", ErrInvalidBundle, err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		entryCount++
		if entryCount > maxOfflineSyncEntries {
			return nil, nil, fmt.Errorf("%w: offline sync archive exceeds %d-entry cap", ErrInvalidBundle, maxOfflineSyncEntries)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, nil, fmt.Errorf("%w: disallowed non-regular tar entry %q (type=%v; symlinks/dirs forbidden)", ErrInvalidBundle, hdr.Name, hdr.Typeflag)
		}

		rawName := strings.TrimSpace(hdr.Name)
		cleanName := path.Clean(strings.TrimPrefix(rawName, "./"))
		if rawName == "" || strings.Contains(rawName, "\\") || strings.Contains(cleanName, "/") || cleanName == "." || cleanName == ".." {
			return nil, nil, fmt.Errorf("%w: disallowed non-flat tar entry path %q (tar-slip rejected)", ErrInvalidBundle, hdr.Name)
		}
		if seenNames[cleanName] {
			return nil, nil, fmt.Errorf("%w: duplicate tar entry %q", ErrInvalidBundle, cleanName)
		}
		seenNames[cleanName] = true

		if hdr.Size < 0 || hdr.Size > maxOfflineSyncEntryBytes {
			return nil, nil, fmt.Errorf("%w: entry %q size %d exceeds %d-byte cap", ErrInvalidBundle, cleanName, hdr.Size, maxOfflineSyncEntryBytes)
		}
		totalBytes += hdr.Size
		if totalBytes > maxOfflineSyncArchiveBytes {
			return nil, nil, fmt.Errorf("%w: offline sync archive cumulative uncompressed size exceeds %d-byte cap", ErrInvalidBundle, maxOfflineSyncArchiveBytes)
		}

		payload, err := io.ReadAll(io.LimitReader(tr, maxOfflineSyncEntryBytes+1))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: read entry %q: %v", ErrInvalidBundle, cleanName, err)
		}
		if int64(len(payload)) != hdr.Size {
			return nil, nil, fmt.Errorf("%w: entry %q truncated or exceeded declared size", ErrInvalidBundle, cleanName)
		}

		switch {
		case cleanName == brand.DefaultEntitlementsFileName:
			if int64(len(payload)) > maxEntitlementFileBytes {
				return nil, nil, fmt.Errorf("%w: %s exceeds %d-byte limit", ErrInvalidEntitlementManifest, cleanName, maxEntitlementFileBytes)
			}
			rawEntitlements = payload
		case strings.HasSuffix(strings.ToLower(cleanName), EncryptedBundleExt):
			sum := sha256.Sum256(payload)
			bundlesBySHA[hex.EncodeToString(sum[:])] = payload
		default:
			return nil, nil, fmt.Errorf("%w: unexpected file %q in offline sync archive", ErrInvalidBundle, cleanName)
		}
	}

	// Drain trailing gzip stream to enforce RFC 1952 CRC32 + ISIZE verification.
	if _, err := io.Copy(io.Discard, io.LimitReader(gzr, 64)); err != nil {
		return nil, nil, fmt.Errorf("%w: gzip trailer CRC32 check failed: %v", ErrInvalidBundle, err)
	}
	if len(rawEntitlements) == 0 {
		return nil, nil, fmt.Errorf("%w: offline sync archive is missing %s", ErrInvalidEntitlementManifest, brand.DefaultEntitlementsFileName)
	}
	return rawEntitlements, bundlesBySHA, nil
}

func writeFileFsyncAtomic(dir, finalPath string, payload []byte, perm os.FileMode) error {
	if lfi, err := os.Lstat(finalPath); err == nil && (lfi.Mode()&os.ModeSymlink != 0 || lfi.IsDir()) {
		return fmt.Errorf("refusing to overwrite symlink or directory %q", finalPath)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(finalPath)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return err
	}
	committed = true
	return nil
}

func syncDirectoryBestEffort(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
