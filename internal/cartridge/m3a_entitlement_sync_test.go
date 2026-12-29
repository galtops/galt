package cartridge

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/galtops/galt/internal/brand"
)

func writeM3ACommercialSource(t *testing.T, dir, name, tag string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	yamlBody := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: " + name + "\n" +
		"  version: 1.0.0\n" +
		"  capability_tag: " + tag + "\n" +
		"  description: Commercial pack " + name + "\n" +
		"  license: GaltOps-Commercial\n" +
		"runtime:\n" +
		"  mode: soft\n" +
		"  base_socket: qwen3.5-9b-apache2\n" +
		"provenance:\n" +
		"  clean_room: false\n" +
		"  source_license: GaltOps-Commercial\n" +
		"  trainable: false\n" +
		"prompt:\n" +
		"  system_file: system.md\n" +
		"recipes:\n" +
		"  seed_file: recipes.jsonl\n"
	if err := os.WriteFile(filepath.Join(dir, "cartridge.yaml"), []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "system.md"), []byte("# "+name+"\n- Enforced commercial rule.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := `{"title":"` + name + ` Recipe","intent":"Run ` + tag + `","capability_tag":"` + tag + `","lang_stack":"kubernetes","solution_pattern":"Apply deterministic ` + name + ` pattern.","source_license":"GaltOps-Commercial","trainable":false}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "recipes.jsonl"), []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Guardrail #1 + Lease Windows + Scoped Principal Modes (`galt_ci_...` vs `galt_seat_...`)
func TestM3AGuardrail1_StrictPerBundleBindingImmutableRenewalAndLeaseModes(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src-pro-mig")
	writeM3ACommercialSource(t, srcDir, "pro-operator-migrations", "pro:operator-migrations")

	privTok, pubTok, err := GenerateEd25519SigningKeyPair("galtops-m3a-2026")
	if err != nil {
		t.Fatal(err)
	}
	sigID, sigPriv, _ := ParseEd25519PrivateKeyToken(privTok)
	_, sigPub, _ := brand.ParseEd25519PublicKeyToken(pubTok)
	extraPubs := map[string]ed25519.PublicKey{sigID: sigPub}

	cfgDir := filepath.Join(root, "cfg")
	custKP, err := GenerateCustomerX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	otherKP, err := GenerateCustomerX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	if err := AppendCustomerKeyFile(filepath.Join(cfgDir, brand.DefaultCartridgeKeyFileName), custKP); err != nil {
		t.Fatal(err)
	}

	bundlePath := filepath.Join(cfgDir, "cartridges", "pro-operator-migrations.cartridge.enc")
	packRep, err := PackEncryptedBundle(srcDir, bundlePath, PackEncryptedOptions{
		CustomerPublicKey:           custKP.PublicToken(),
		SigningKeyID:                sigID,
		SigningPrivateKey:           sigPriv,
		LicenseeID:                  "acme-corp",
		BundleSerial:                "galt-2027-000777",
		RequiresEntitlementManifest: true,
	})
	if err != nil {
		t.Fatalf("PackEncryptedBundle: %v", err)
	}
	origBundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}

	baseNow := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)

	// 1. Missing `entitlements.json` when `requires_entitlement_manifest: true` -> MUST fail closed!
	_, err = LoadWithOptions(bundlePath, LoadOptions{
		ConfigDir:              cfgDir,
		ExtraSigningPublicKeys: extraPubs,
		Now:                    baseNow,
	})
	if !errors.Is(err, ErrEntitlementManifestRequired) {
		t.Fatalf("expected ErrEntitlementManifestRequired when entitlements.json is absent, got: %v", err)
	}

	// 2. Oversized (> 256 KiB) `entitlements.json` -> rejected via io.LimitReader BEFORE Ed25519 verify!
	oversized := bytes.Repeat([]byte("A"), maxEntitlementFileBytes+100)
	if _, _, err := VerifyEntitlementManifestReader(bytes.NewReader(oversized), extraPubs); !errors.Is(err, ErrInvalidEntitlementManifest) {
		t.Fatalf("expected >256KiB entitlement envelope to fail with ErrInvalidEntitlementManifest, got: %v", err)
	}

	// 3. Non-strict padded Base64 (`=` padding) -> rejected by strict `base64.RawURLEncoding`!
	paddedEnv := `{"envelope":"galtops.entitlement/v1","signing_key_id":"galtops-m3a-2026","payload_base64":"e30=","signature_ed25519":"` + strings.Repeat("A", 86) + `=="}`
	if _, _, err := VerifyEntitlementManifestReader(strings.NewReader(paddedEnv), extraPubs); !errors.Is(err, ErrInvalidEntitlementManifest) {
		t.Fatalf("expected padded base64 envelope to be rejected by RawURLEncoding.Strict(), got: %v", err)
	}

	entPath := filepath.Join(cfgDir, brand.DefaultEntitlementsFileName)
	writeSignedEnt := func(m EntitlementManifest) {
		t.Helper()
		raw, _, sErr := SignEntitlementManifest(m, sigID, sigPriv)
		if sErr != nil {
			t.Fatalf("SignEntitlementManifest: %v", sErr)
		}
		if wErr := os.WriteFile(entPath, raw, 0o600); wErr != nil {
			t.Fatal(wErr)
		}
	}

	validBase := EntitlementManifest{
		SchemaVersion: 1,
		ManifestSeq:   1,
		OrgID:         "org_acme",
		PrincipalKind: PrincipalSeat,
		DeviceID:      "sha256:1122334455667788",
		CustomerKeyID: custKP.KeyID,
		IssuedAt:      "2027-01-01T00:00:00Z",
		ExpiresAt:     "2027-02-05T00:00:00Z",
		GraceUntil:    "2027-02-12T00:00:00Z",
		AllowedModes:  []string{"run", "batch", "chat", "mcp"},
		EntitledCartridges: []EntitledCartridgeEntry{{
			CapabilityTag: "pro:operator-migrations",
			Name:          "pro-operator-migrations",
			Version:       "1.0.0",
			BundleSerial:  packRep.BundleSerial,
			SHA256:        packRep.ArchiveSHA256,
		}},
	}

	// 4. Strict 4-way per-bundle binding checks:
	// 4a. Wrong customer_key_id in manifest:
	badKeyM := validBase
	badKeyM.CustomerKeyID = otherKP.KeyID
	writeSignedEnt(badKeyM)
	if _, err := LoadWithOptions(bundlePath, LoadOptions{ConfigDir: cfgDir, ExtraSigningPublicKeys: extraPubs, Now: baseNow}); !errors.Is(err, ErrCartridgeNotEntitled) {
		t.Fatalf("expected ErrCartridgeNotEntitled on customer_key_id mismatch, got: %v", err)
	}

	// 4b. Wrong sha256 in manifest:
	badSHAM := validBase
	badSHAM.EntitledCartridges = []EntitledCartridgeEntry{validBase.EntitledCartridges[0]}
	badSHAM.EntitledCartridges[0].SHA256 = strings.Repeat("f", 64)
	writeSignedEnt(badSHAM)
	if _, err := LoadWithOptions(bundlePath, LoadOptions{ConfigDir: cfgDir, ExtraSigningPublicKeys: extraPubs, Now: baseNow}); !errors.Is(err, ErrCartridgeNotEntitled) {
		t.Fatalf("expected ErrCartridgeNotEntitled on sha256 mismatch, got: %v", err)
	}

	// 4c. Wrong bundle_serial in manifest:
	badSerialM := validBase
	badSerialM.EntitledCartridges = []EntitledCartridgeEntry{validBase.EntitledCartridges[0]}
	badSerialM.EntitledCartridges[0].BundleSerial = "galt-2027-999999"
	writeSignedEnt(badSerialM)
	if _, err := LoadWithOptions(bundlePath, LoadOptions{ConfigDir: cfgDir, ExtraSigningPublicKeys: extraPubs, Now: baseNow}); !errors.Is(err, ErrCartridgeNotEntitled) {
		t.Fatalf("expected ErrCartridgeNotEntitled on bundle_serial mismatch, got: %v", err)
	}

	// 5. Exact 4-way match loads cleanly; pre-NTP cold-boot clock (`issued_at - 48h`) warns without failing!
	writeSignedEnt(validBase)
	var warnings []string
	preNTP := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	cartLoaded, err := LoadWithOptions(bundlePath, LoadOptions{
		ConfigDir:              cfgDir,
		ExtraSigningPublicKeys: extraPubs,
		RuntimeMode:            CommercialModeChat,
		Now:                    preNTP,
		OnWarning:              func(w string) { warnings = append(warnings, w) },
	})
	if err != nil || cartLoaded == nil {
		t.Fatalf("expected pre-NTP load to succeed with warning, got err=%v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "pre-NTP") {
		t.Fatalf("expected pre-NTP warning, got %v", warnings)
	}

	// 6. Grace period (`expires_at < now <= grace_until`) warns & succeeds; post-grace fails closed!
	warnings = nil
	inGraceNow := time.Date(2027, 2, 8, 12, 0, 0, 0, time.UTC)
	cartGrace, err := LoadWithOptions(bundlePath, LoadOptions{
		ConfigDir:              cfgDir,
		ExtraSigningPublicKeys: extraPubs,
		RuntimeMode:            CommercialModeRun,
		Now:                    inGraceNow,
		OnWarning:              func(w string) { warnings = append(warnings, w) },
	})
	if err != nil || cartGrace.EncryptedMeta.Lease == nil || !cartGrace.EncryptedMeta.Lease.InGracePeriod {
		t.Fatalf("expected grace-period load to succeed with InGracePeriod=true, got err=%v", err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "SUBSCRIPTION GRACE PERIOD") {
		t.Fatalf("expected grace period warning, got %v", warnings)
	}

	postGraceNow := time.Date(2027, 2, 13, 0, 0, 1, 0, time.UTC)
	_, err = LoadWithOptions(bundlePath, LoadOptions{
		ConfigDir:              cfgDir,
		ExtraSigningPublicKeys: extraPubs,
		RuntimeMode:            CommercialModeRun,
		Now:                    postGraceNow,
	})
	if !errors.Is(err, ErrCartridgeSubscriptionExpired) {
		t.Fatalf("expected ErrCartridgeSubscriptionExpired after grace_until, got: %v", err)
	}

	// 7. Immutable `.cartridge.enc` renewal (`manifest_seq: 2` extends `expires_at` without touching 1 byte of `.cartridge.enc`)
	//    AND `principal_kind: "ci"` (`allowed_modes: ["run", "batch"]`) blocks `chat` & `mcp`!
	ciRenewed := validBase
	ciRenewed.ManifestSeq = 2
	ciRenewed.PrincipalKind = PrincipalCI
	ciRenewed.AllowedModes = []string{"run", "batch"}
	ciRenewed.IssuedAt = "2027-02-14T00:00:00Z"
	ciRenewed.ExpiresAt = "2027-02-14T12:00:00Z"
	ciRenewed.GraceUntil = "2027-02-14T12:00:00Z"
	writeSignedEnt(ciRenewed)

	afterRenewalBytes, _ := os.ReadFile(bundlePath)
	if !bytes.Equal(origBundleBytes, afterRenewalBytes) {
		t.Fatal("CRITICAL: .cartridge.enc bytes were mutated during lease renewal!")
	}

	ciNow := time.Date(2027, 2, 14, 6, 0, 0, 0, time.UTC)
	if _, err := LoadWithOptions(bundlePath, LoadOptions{
		ConfigDir: cfgDir, ExtraSigningPublicKeys: extraPubs, RuntimeMode: CommercialModeRun, Now: ciNow,
	}); err != nil {
		t.Fatalf("expected CI principal to allow mode=run, got: %v", err)
	}
	for _, blockedMode := range []string{CommercialModeChat, CommercialModeMCP} {
		_, err := LoadWithOptions(bundlePath, LoadOptions{
			ConfigDir: cfgDir, ExtraSigningPublicKeys: extraPubs, RuntimeMode: blockedMode, Now: ciNow,
		})
		if !errors.Is(err, ErrCommercialModeDisallowed) {
			t.Fatalf("expected CI principal to block mode=%q with ErrCommercialModeDisallowed, got: %v", blockedMode, err)
		}
	}
}

// startTestCONNECTProxy launches an HTTP CONNECT tunnel proxy on 127.0.0.1:<port>
// (simulating an internal corporate HTTPS_PROXY on loopback/RFC1918 space) that maps
// logical public hostnames (e.g. `api.galtops.example:443`) to local TLS test servers.
func startTestCONNECTProxy(t *testing.T, hostToLocalAddr map[string]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		targetAddr, ok := hostToLocalAddr[r.Host]
		if !ok {
			http.Error(w, "unmapped host "+r.Host, http.StatusBadGateway)
			return
		}
		upConn, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upConn.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, clientBuf, err := hj.Hijack()
		if err != nil {
			_ = upConn.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
			buffered := make([]byte, clientBuf.Reader.Buffered())
			_, _ = io.ReadFull(clientBuf, buffered)
			_, _ = upConn.Write(buffered)
		}
		go func() {
			_, _ = io.Copy(upConn, clientConn)
			_ = upConn.Close()
		}()
		go func() {
			_, _ = io.Copy(clientConn, upConn)
			_ = clientConn.Close()
		}()
	}))
}

// Guardrail #2 + #5: Corporate HTTPS_PROXY, Cross-Origin Redirect Header Stripping,
// Direct-Dial SSRF Block, Monotonic manifest_seq Anti-Rollback, Prune-Last & Air-Gapped Fleet Sync
func TestM3AGuardrail2And5_CorporateProxySyncSSRFRedirectsRollbackAndFleetAirgap(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	srcMig := filepath.Join(root, "catalog", "pro-operator-migrations")
	srcHA := filepath.Join(root, "catalog", "pro-ha-failover")
	writeM3ACommercialSource(t, srcMig, "pro-operator-migrations", "pro:operator-migrations")
	writeM3ACommercialSource(t, srcHA, "pro-ha-failover", "pro:ha-failover")

	privTok, pubTok, _ := GenerateEd25519SigningKeyPair("galtops-sync-2026")
	sigID, sigPriv, _ := ParseEd25519PrivateKeyToken(privTok)
	_, sigPub, _ := brand.ParseEd25519PublicKeyToken(pubTok)
	extraPubs := map[string]ed25519.PublicKey{sigID: sigPub}

	var mu sync.Mutex
	cdnSawAuthHeader := false
	blobsBySHA := make(map[string][]byte)
	redirectToIMDS := false
	activeSeq := uint64(10)
	includeHA := true

	// Cross-origin blob CDN TLS server (`https://cdn.galtops-blobs.example`)
	cdnSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Authorization") != "" {
			cdnSawAuthHeader = true
		}
		shaKey := strings.TrimPrefix(r.URL.Path, "/cdn-blobs/")
		blob := blobsBySHA[shaKey]
		mu.Unlock()
		if len(blob) == 0 {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(blob)
	}))
	defer cdnSrv.Close()

	// Primary Registry TLS server (`https://api.galtops.example`)
	apiSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cartridges/sync":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer galt_seat_") {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var req OnlineSyncRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			mu.Lock()
			seq := activeSeq
			withHA := includeHA
			mu.Unlock()

			// Pack per-customer immutable bundles on demand for req.CustomerX25519Pub.
			packOne := func(src, tag, name, serial string) EntitledCartridgeEntry {
				outTmp := filepath.Join(t.TempDir(), name+".cartridge.enc")
				rep, err := PackEncryptedBundle(src, outTmp, PackEncryptedOptions{
					CustomerPublicKey:           req.CustomerX25519Pub,
					SigningKeyID:                sigID,
					SigningPrivateKey:           sigPriv,
					BundleSerial:                serial,
					RequiresEntitlementManifest: true,
				})
				if err != nil {
					t.Fatalf("server PackEncryptedBundle: %v", err)
				}
				raw, _ := os.ReadFile(outTmp)
				mu.Lock()
				blobsBySHA[rep.ArchiveSHA256] = raw
				mu.Unlock()
				return EntitledCartridgeEntry{
					CapabilityTag: tag,
					Name:          name,
					Version:       "1.0.0",
					BundleSerial:  serial,
					SHA256:        rep.ArchiveSHA256,
					SizeBytes:     int64(len(raw)),
					DownloadURL:   "https://api.galtops.example/v1/cartridges/blobs/" + rep.ArchiveSHA256,
				}
			}

			var entitled []EntitledCartridgeEntry
			var removed []string
			// Reuse already-installed SHA if client already has pro:operator-migrations!
			reusedMig := false
			for _, inst := range req.Installed {
				if inst.CapabilityTag == "pro:operator-migrations" {
					entitled = append(entitled, EntitledCartridgeEntry{
						CapabilityTag: inst.CapabilityTag,
						Name:          inst.Name,
						Version:       inst.Version,
						BundleSerial:  inst.BundleSerial,
						SHA256:        inst.SHA256,
					})
					reusedMig = true
				}
			}
			if !reusedMig {
				entitled = append(entitled, packOne(srcMig, "pro:operator-migrations", "pro-operator-migrations", "galt-sync-mig-01"))
			}
			if withHA {
				entitled = append(entitled, packOne(srcHA, "pro:ha-failover", "pro-ha-failover", "galt-sync-ha-01"))
			} else {
				removed = append(removed, "pro:ha-failover")
			}

			em := EntitlementManifest{
				SchemaVersion:      1,
				ManifestSeq:        seq,
				OrgID:              "org_acme",
				PrincipalKind:      PrincipalSeat,
				DeviceID:           req.DeviceID,
				CustomerKeyID:      req.CustomerKeyID,
				IssuedAt:           "2027-01-01T00:00:00Z",
				ExpiresAt:          "2027-02-05T00:00:00Z",
				GraceUntil:         "2027-02-12T00:00:00Z",
				AllowedModes:       []string{"run", "batch", "chat", "mcp"},
				EntitledCartridges: entitled,
				RemovedTags:        removed,
			}
			rawSigned, _, err := SignEntitlementManifest(em, sigID, sigPriv)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(rawSigned)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/cartridges/blobs/"):
			mu.Lock()
			evilIMDS := redirectToIMDS
			mu.Unlock()
			if evilIMDS {
				http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/iam/security-credentials/", http.StatusFound)
				return
			}
			shaKey := strings.TrimPrefix(r.URL.Path, "/v1/cartridges/blobs/")
			// Cross-origin 302 redirect to CDN to prove Authorization header stripping!
			http.Redirect(w, r, "https://cdn.galtops-blobs.example/cdn-blobs/"+shaKey, http.StatusFound)

		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	// Trust both httptest TLS certs.
	pool := x509.NewCertPool()
	pool.AddCert(apiSrv.Certificate())
	pool.AddCert(cdnSrv.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool, InsecureSkipVerify: true} //nolint:gosec // test SNI hostnames map to httptest self-signed certs

	apiAddr := strings.TrimPrefix(apiSrv.URL, "https://")
	cdnAddr := strings.TrimPrefix(cdnSrv.URL, "https://")
	corpProxy := startTestCONNECTProxy(t, map[string]string{
		"api.galtops.example:443":       apiAddr,
		"cdn.galtops-blobs.example:443": cdnAddr,
	})
	defer corpProxy.Close()
	proxyURL, _ := url.Parse(corpProxy.URL)
	proxyFn := http.ProxyURL(proxyURL)

	// 1. Direct (non-proxied) SSRF check: resolving `api.galtops.example` to RFC1918 / loopback / IMDS MUST fail closed!
	for _, blockedIP := range []string{"127.0.0.1", "10.20.30.40", "169.254.169.254", "fd00:ec2::254"} {
		_, err := SyncCartridges(ctx, SyncOptions{
			ConfigDir:              filepath.Join(root, "ssrf-direct-"+strings.ReplaceAll(blockedIP, ":", "_")),
			RegistryBaseURL:        "https://api.galtops.example",
			LicenseKey:             "galt_seat_live_1234567890abcdef",
			ExtraSigningPublicKeys: extraPubs,
			TLSClientConfig:        tlsCfg,
			ProxyFunc:              func(*http.Request) (*url.URL, error) { return nil, nil },
			LookupIPFunc: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(blockedIP)}, nil
			},
		})
		if !errors.Is(err, ErrSyncSSRFBlocked) {
			t.Fatalf("expected direct-dial SSRF block on %s, got: %v", blockedIP, err)
		}
	}

	// 2. Corporate HTTPS_PROXY (`http://127.0.0.1:<port>`) succeeds, auto-creates 0600 key, installs 2 SKUs,
	//    and strips `Authorization` on cross-origin redirect to `cdn.galtops-blobs.example`!
	cfgCorp := filepath.Join(root, "corp-workstation-cfg")
	syncNow := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	rep1, err := SyncCartridges(ctx, SyncOptions{
		ConfigDir:              cfgCorp,
		RegistryBaseURL:        "https://api.galtops.example",
		LicenseKey:             "galt_seat_live_1234567890abcdef",
		ExtraSigningPublicKeys: extraPubs,
		TLSClientConfig:        tlsCfg,
		ProxyFunc:              proxyFn,
		Now:                    syncNow,
	})
	if err != nil {
		t.Fatalf("SyncCartridges via corporate HTTPS_PROXY failed: %v", err)
	}
	if !rep1.AutoKeyCreated || len(rep1.Outcomes) != 2 {
		t.Fatalf("expected auto-created key and 2 installed SKUs, got: %+v", rep1)
	}
	mu.Lock()
	leakedAuth := cdnSawAuthHeader
	mu.Unlock()
	if leakedAuth {
		t.Fatal("CRITICAL: Authorization header leaked across cross-origin redirect to blob CDN!")
	}

	// 3. Even WITH corporate HTTPS_PROXY enabled, a redirect target to cloud IMDS (`169.254.169.254`) MUST be blocked!
	mu.Lock()
	redirectToIMDS = true
	activeSeq = 11
	mu.Unlock()
	_, err = SyncCartridges(ctx, SyncOptions{
		ConfigDir:              filepath.Join(root, "corp-imds-redirect-cfg"),
		RegistryBaseURL:        "https://api.galtops.example",
		LicenseKey:             "galt_seat_live_1234567890abcdef",
		ExtraSigningPublicKeys: extraPubs,
		TLSClientConfig:        tlsCfg,
		ProxyFunc:              proxyFn,
		Now:                    syncNow,
	})
	if !errors.Is(err, ErrSyncSSRFBlocked) {
		t.Fatalf("expected IMDS redirect target to fail with ErrSyncSSRFBlocked even under HTTPS_PROXY, got: %v", err)
	}

	// 4. Subscription package update (`manifest_seq: 12`): keeps SKU #1 `up_to_date` and prunes unsubscribed SKU #2 last!
	mu.Lock()
	redirectToIMDS = false
	activeSeq = 12
	includeHA = false
	mu.Unlock()
	rep2, err := SyncCartridges(ctx, SyncOptions{
		ConfigDir:              cfgCorp,
		RegistryBaseURL:        "https://api.galtops.example",
		LicenseKey:             "galt_seat_live_1234567890abcdef",
		ExtraSigningPublicKeys: extraPubs,
		TLSClientConfig:        tlsCfg,
		ProxyFunc:              proxyFn,
		Now:                    syncNow,
	})
	if err != nil {
		t.Fatalf("SyncCartridges seq=12 prune failed: %v", err)
	}
	var actions = map[string]string{}
	for _, o := range rep2.Outcomes {
		actions[o.CapabilityTag] = o.Action
	}
	if actions["pro:operator-migrations"] != "up_to_date" || actions["pro:ha-failover"] != "pruned" {
		t.Fatalf("expected up_to_date + pruned outcomes, got: %+v", rep2.Outcomes)
	}

	// 5. Anti-rollback: replaying `manifest_seq: 11` (< 12) MUST fail closed with ErrEntitlementManifestRollback!
	mu.Lock()
	activeSeq = 11
	mu.Unlock()
	_, err = SyncCartridges(ctx, SyncOptions{
		ConfigDir:              cfgCorp,
		RegistryBaseURL:        "https://api.galtops.example",
		LicenseKey:             "galt_seat_live_1234567890abcdef",
		ExtraSigningPublicKeys: extraPubs,
		TLSClientConfig:        tlsCfg,
		ProxyFunc:              proxyFn,
		Now:                    syncNow,
	})
	if !errors.Is(err, ErrEntitlementManifestRollback) {
		t.Fatalf("expected ErrEntitlementManifestRollback on seq 12 -> 11 replay, got: %v", err)
	}

	// 6. Air-Gapped Fleet `--from-file` Sync across 2 independent AMI nodes sharing 1 fleet X25519 key
	//    with omitted `device_id` on `principal_kind: "ami"` (Guardrail #5) + Tar-Slip rejection!
	fleetKP, err := GenerateCustomerX25519Key()
	if err != nil {
		t.Fatal(err)
	}
	fleetEncPath := filepath.Join(root, "fleet-pro-mig.cartridge.enc")
	fleetPackRep, err := PackEncryptedBundle(srcMig, fleetEncPath, PackEncryptedOptions{
		CustomerPublicKey:           fleetKP.PublicToken(),
		SigningKeyID:                sigID,
		SigningPrivateKey:           sigPriv,
		BundleSerial:                "galt-fleet-airgap-01",
		RequiresEntitlementManifest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fleetManifest := EntitlementManifest{
		SchemaVersion: 1,
		ManifestSeq:   1,
		OrgID:         "org_acme_airgap",
		PrincipalKind: PrincipalAMI,
		DeviceID:      "", // Guardrail #5: omitted device_id allowed for AMI fleet manifests
		CustomerKeyID: fleetKP.KeyID,
		IssuedAt:      "2027-01-01T00:00:00Z",
		ExpiresAt:     "2027-04-01T00:00:00Z",
		GraceUntil:    "2027-04-15T00:00:00Z",
		AllowedModes:  []string{"run", "batch", "mcp"},
		EntitledCartridges: []EntitledCartridgeEntry{{
			CapabilityTag: "pro:operator-migrations",
			Name:          "pro-operator-migrations",
			Version:       "1.0.0",
			BundleSerial:  fleetPackRep.BundleSerial,
			SHA256:        fleetPackRep.ArchiveSHA256,
		}},
	}
	rawFleetEnt, _, err := SignEntitlementManifest(fleetManifest, sigID, sigPriv)
	if err != nil {
		t.Fatalf("SignEntitlementManifest(AMI empty device_id): %v", err)
	}
	offlineTar := filepath.Join(root, "acme-airgap.galt-sync.tar.gz")
	if err := PackOfflineSyncBundle(offlineTar, rawFleetEnt, []string{fleetEncPath}); err != nil {
		t.Fatalf("PackOfflineSyncBundle: %v", err)
	}

	for _, amiNode := range []string{"ami-node-1", "ami-node-2"} {
		nodeCfg := filepath.Join(root, amiNode)
		if err := AppendCustomerKeyFile(filepath.Join(nodeCfg, "keys", "fleet.key"), fleetKP); err != nil {
			t.Fatal(err)
		}
		fRep, err := SyncCartridges(ctx, SyncOptions{
			ConfigDir:              nodeCfg,
			FromFile:               offlineTar,
			ExtraSigningPublicKeys: extraPubs,
			Now:                    syncNow,
		})
		if err != nil || len(fRep.Outcomes) != 1 || fRep.Outcomes[0].Action != "installed" {
			t.Fatalf("%s offline fleet sync failed: rep=%+v err=%v", amiNode, fRep, err)
		}
		// AMI principal allows `mcp`, blocks interactive `chat`!
		installedPath := fRep.Outcomes[0].Path
		if _, err := LoadWithOptions(installedPath, LoadOptions{
			ConfigDir: nodeCfg, ExtraSigningPublicKeys: extraPubs, RuntimeMode: CommercialModeMCP, Now: syncNow,
		}); err != nil {
			t.Fatalf("%s expected mode=mcp allowed on AMI manifest, got: %v", amiNode, err)
		}
		if _, err := LoadWithOptions(installedPath, LoadOptions{
			ConfigDir: nodeCfg, ExtraSigningPublicKeys: extraPubs, RuntimeMode: CommercialModeChat, Now: syncNow,
		}); !errors.Is(err, ErrCommercialModeDisallowed) {
			t.Fatalf("%s expected mode=chat blocked on AMI manifest, got: %v", amiNode, err)
		}
	}

	// Tar-slip (`../escape.cartridge.enc`) inside `--from-file` archive MUST fail closed!
	evilTarPath := filepath.Join(root, "evil-slip.galt-sync.tar.gz")
	{
		var b bytes.Buffer
		gzw := gzip.NewWriter(&b)
		tw := tar.NewWriter(gzw)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "../escape.cartridge.enc", Size: 4, Mode: 0o600})
		_, _ = tw.Write([]byte("evil"))
		_ = tw.Close()
		_ = gzw.Close()
		_ = os.WriteFile(evilTarPath, b.Bytes(), 0o600)
	}
	if _, err := SyncCartridges(ctx, SyncOptions{
		ConfigDir: filepath.Join(root, "ami-node-1"),
		FromFile:  evilTarPath,
	}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected tar-slip offline archive to fail with ErrInvalidBundle, got: %v", err)
	}
	_ = bufio.NewReader
}
