package cartridge

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/store"
)

func writeCommercialSourceCartridge(t *testing.T, dir string, minGaltVer string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	minLine := ""
	if minGaltVer != "" {
		minLine = "  min_galt_version: \"" + minGaltVer + "\"\n"
	}
	manifest := "apiVersion: " + brand.CartridgeAPIVersion + "\n" +
		"kind: Cartridge\n" +
		"metadata:\n" +
		"  name: pro-operator-migrations\n" +
		"  version: 0.2.0\n" +
		"  capability_tag: pro:operator-migrations\n" +
		"  description: Zero-deletion Helm/Kustomize to Tanka operator migration pack.\n" +
		"  license: GaltOps-Commercial\n" +
		"runtime:\n" +
		"  mode: soft\n" +
		"  base_socket: qwen3.5-9b-apache2\n" +
		minLine +
		"provenance:\n" +
		"  clean_room: false\n" +
		"  source_license: GaltOps-Commercial\n" +
		"  trainable: false\n" +
		"prompt:\n" +
		"  system_file: system.md\n" +
		"recipes:\n" +
		"  seed_file: recipes.jsonl\n" +
		"verification:\n" +
		"  sandbox: none\n" +
		"  commands:\n" +
		"    - name: tanka-syntax-audit\n" +
		"      cmd: [\"python3\", \"-c\", \"print('ok')\"]\n"
	if err := os.WriteFile(filepath.Join(dir, "cartridge.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write cartridge.yaml: %v", err)
	}

	systemMD := "You are GaltOps Pro Operator Migration Specialist.\n\n" +
		"Critical pre-flight invariants:\n" +
		"- Verify live CRD status.storedVersions before removing legacy API versions.\n" +
		"- Apply >262KiB operator CRDs exclusively via kubectl apply --server-side --force-conflicts.\n" +
		"- Wait for condition=Established before applying dependent workloads.\n" +
		"- Detach sh.helm.release.v1.* Secrets without running helm uninstall.\n"
	if err := os.WriteFile(filepath.Join(dir, "system.md"), []byte(systemMD), 0o644); err != nil {
		t.Fatalf("write system.md: %v", err)
	}

	recipesJSONL := `{"title":"CloudNativePG zero-deletion Helm to Tanka handoff","intent":"Migrate live CloudNativePG Cluster CRs from Helm to Tanka preserving primary/replica PVCs and metadata.uid","intent_variants":["Transfer CloudNativePG operator & Cluster CR ownership from Helm to Tanka with zero pod/PVC deletion","Adopt running CloudNativePG Helm release into declarative Tanka without helm uninstall"],"capability_tag":"pro:operator-migrations","lang_stack":"kubernetes,tanka,cnpg,postgres","solution_pattern":"1. Snapshot Cluster CR UID.\n2. SSA-apply clusters.postgresql.cnpg.io CRD.\n3. Strip Helm release secrets & adopt via tk apply.","source_license":"GaltOps-Commercial","trainable":false}` + "\n" +
		`{"title":"GitHub ARC RunnerScaleSet >262KiB SSA migration","intent":"Converge oversized RunnerScaleSet CRDs via Server-Side Apply and adopt runner scale sets into Tanka","capability_tag":"pro:operator-migrations","lang_stack":"kubernetes,tanka,arc","solution_pattern":"1. Enforce kubectl apply --server-side --force-conflicts.\n2. Detach Helm secrets preserving live RunnerScaleSet UID.","source_license":"GaltOps-Commercial","trainable":false}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "recipes.jsonl"), []byte(recipesJSONL), 0o644); err != nil {
		t.Fatalf("write recipes.jsonl: %v", err)
	}
}

func TestEncryptedBundleKeylessVerifyKeyringRotationWatermarkingAndZeroDiskLeaks(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srcDir := filepath.Join(root, "src-pro")
	writeCommercialSourceCartridge(t, srcDir, "0.2.0")

	// Generate test signing keypair (simulating GaltOps fulfillment pipeline).
	privTok, pubTok, err := GenerateEd25519SigningKeyPair("galtops-test-2026")
	if err != nil {
		t.Fatalf("GenerateEd25519SigningKeyPair: %v", err)
	}
	sigID, sigPriv, err := ParseEd25519PrivateKeyToken(privTok)
	if err != nil {
		t.Fatalf("ParseEd25519PrivateKeyToken: %v", err)
	}
	_, sigPub, err := brand.ParseEd25519PublicKeyToken(pubTok)
	if err != nil {
		t.Fatalf("ParseEd25519PublicKeyToken: %v", err)
	}
	extraPubs := map[string]ed25519.PublicKey{sigID: sigPub}

	// Generate Customer A key v1 and rotated key v2 in the same 0600 keyring file, plus Customer B key.
	cfgDirA := filepath.Join(root, "customer-a-cfg")
	keyFileA := filepath.Join(cfgDirA, "cartridge.key")
	custA1, err := GenerateCustomerX25519Key()
	if err != nil {
		t.Fatalf("GenerateCustomerX25519Key A1: %v", err)
	}
	custA2, err := GenerateCustomerX25519Key()
	if err != nil {
		t.Fatalf("GenerateCustomerX25519Key A2: %v", err)
	}
	custB, err := GenerateCustomerX25519Key()
	if err != nil {
		t.Fatalf("GenerateCustomerX25519Key B: %v", err)
	}
	if err := AppendCustomerKeyFile(keyFileA, custA1); err != nil {
		t.Fatalf("AppendCustomerKeyFile A1: %v", err)
	}
	if err := AppendCustomerKeyFile(keyFileA, custA2); err != nil {
		t.Fatalf("AppendCustomerKeyFile A2: %v", err)
	}

	wmSecret := []byte("galtops-fulfillment-hmac-secret-test")
	bundleA1 := filepath.Join(root, "pro-a1.cartridge.enc")
	bundleA2 := filepath.Join(root, "pro-a2.cartridge.enc")
	bundleB := filepath.Join(root, "pro-b.cartridge.enc")

	vecs := [][]float32{
		{0.6, 0.8, 0.0, 0.0},
		{0.0, 0.0, 0.6, 0.8},
	}

	repA1, err := PackEncryptedBundle(srcDir, bundleA1, PackEncryptedOptions{
		CustomerPublicKey:  custA1.PublicToken(),
		SigningKeyID:       sigID,
		SigningPrivateKey:  sigPriv,
		LicenseeID:         "acme-corp",
		BundleSerial:       "galt-2026-000101",
		WatermarkSecret:    wmSecret,
		EmbeddingModel:     "qwen3-embedding:0.6b",
		EmbeddingDim:       4,
		PrecomputedVectors: vecs,
		IssuedAt:           time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("PackEncryptedBundle A1: %v", err)
	}
	if repA1.CustomerKeyID != custA1.KeyID || repA1.CleanRoom || repA1.Trainable {
		t.Fatalf("unexpected PackEncryptedBundle report: %+v", repA1)
	}

	// Pack second bundle wrapped to rotated key A2 and third bundle for Customer B with different serial.
	if _, err := PackEncryptedBundle(srcDir, bundleA2, PackEncryptedOptions{
		CustomerPublicKey: custA2.PublicToken(),
		SigningKeyID:      sigID,
		SigningPrivateKey: sigPriv,
		LicenseeID:        "acme-corp",
		BundleSerial:      "galt-2026-000202",
		WatermarkSecret:   wmSecret,
	}); err != nil {
		t.Fatalf("PackEncryptedBundle A2: %v", err)
	}
	if _, err := PackEncryptedBundle(srcDir, bundleB, PackEncryptedOptions{
		CustomerPublicKey: custB.PublicToken(),
		SigningKeyID:      sigID,
		SigningPrivateKey: sigPriv,
		LicenseeID:        "globex-inc",
		BundleSerial:      "galt-2026-000999",
		WatermarkSecret:   wmSecret,
	}); err != nil {
		t.Fatalf("PackEncryptedBundle B: %v", err)
	}

	// 1. Keyless Pre-Install Security Audit: VerifyEncryptedBundle succeeds with ZERO customer keys
	//    and exposes plaintext verification.commands, while raw file bytes contain ZERO plaintext secrets!
	rawEncBytes, err := os.ReadFile(bundleA1)
	if err != nil {
		t.Fatalf("ReadFile(bundleA1): %v", err)
	}
	if strings.Contains(string(rawEncBytes), "Snapshot Cluster CR UID") {
		t.Fatal("CRITICAL: proprietary recipe solution_pattern leaked in cleartext inside .cartridge.enc!")
	}
	if !strings.Contains(string(rawEncBytes), "tanka-syntax-audit") {
		t.Fatal("expected verification.commands to remain human-auditable plaintext in Section 2")
	}

	vManifest, vRep, err := VerifyEncryptedBundle(bundleA1, LoadOptions{
		ConfigDir:              filepath.Join(root, "empty-no-keys"),
		ExtraSigningPublicKeys: extraPubs,
	})
	if err != nil {
		t.Fatalf("keyless VerifyEncryptedBundle failed: %v", err)
	}
	if vManifest.Metadata.CapabilityTag != "pro:operator-migrations" || len(vRep.VerificationCommands) != 1 {
		t.Fatalf("unexpected VerifyEncryptedBundle output: %+v", vRep)
	}

	// 2. Multi-Key Rotation Keyring: Customer A decrypts BOTH old bundleA1 and rotated bundleA2 in RAM,
	//    while bundleB fails immediately with fast ErrCustomerKeyMismatch!
	t.Setenv(brand.HomeEnvVar, cfgDirA)
	loadedA1, err := LoadWithOptions(bundleA1, LoadOptions{
		ConfigDir:              cfgDirA,
		ExtraSigningPublicKeys: extraPubs,
	})
	if err != nil {
		t.Fatalf("LoadWithOptions(bundleA1): %v", err)
	}
	if !loadedA1.IsEncrypted() || !loadedA1.IsCommercial() || loadedA1.Manifest.Provenance.SourceLicense != provenance.LicenseGaltOpsCommercial || len(loadedA1.SeedRecipes) != 2 || len(loadedA1.PrecomputedVectors) != 2 {
		t.Fatalf("unexpected loadedA1 state: enc=%v comm=%v seeds=%d vecs=%d",
			loadedA1.IsEncrypted(), loadedA1.IsCommercial(), len(loadedA1.SeedRecipes), len(loadedA1.PrecomputedVectors))
	}
	ref, serial := loadedA1.CommercialProvenanceRefs()
	if ref != "pro-operator-migrations@0.2.0" || serial != "galt-2026-000101" {
		t.Fatalf("CommercialProvenanceRefs = (%q, %q)", ref, serial)
	}

	loadedA2, err := LoadWithOptions(bundleA2, LoadOptions{
		ConfigDir:              cfgDirA,
		ExtraSigningPublicKeys: extraPubs,
	})
	if err != nil {
		t.Fatalf("LoadWithOptions(bundleA2 rotated key): %v", err)
	}
	if loadedA1.EncryptedMeta.Watermark.CorpusHMAC == loadedA2.EncryptedMeta.Watermark.CorpusHMAC {
		t.Fatal("expected distinct forensic watermark CorpusHMAC across distinct bundle serials")
	}

	_, err = LoadWithOptions(bundleB, LoadOptions{
		ConfigDir:              cfgDirA,
		ExtraSigningPublicKeys: extraPubs,
	})
	if !errors.Is(err, ErrCustomerKeyMismatch) {
		t.Fatalf("expected ErrCustomerKeyMismatch when Customer A loads Customer B bundle, got: %v", err)
	}

	// 3. InstallBundle + Seed + DiscoverByTag: installs single 0600 .cartridge.enc file,
	//    extracts ZERO plaintext directories, and writes ZERO rows to store.db!
	dbPath := filepath.Join(cfgDirA, "store.db")
	st, err := store.Open(ctx, store.Config{Path: dbPath})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	installDest := filepath.Join(cfgDirA, "cartridges")
	installedCart, instRep, err := InstallBundle(ctx, bundleA1, installDest, InstallOptions{
		ConfigDir:              cfgDirA,
		Store:                  st,
		ExtraSigningPublicKeys: extraPubs,
	})
	if err != nil {
		t.Fatalf("InstallBundle(.cartridge.enc): %v", err)
	}
	if instRep.SeededRecipes != 0 || !strings.HasSuffix(instRep.InstalledDir, EncryptedBundleExt) {
		t.Fatalf("unexpected InstallReport for .cartridge.enc: %+v", instRep)
	}
	if _, statErr := os.Stat(filepath.Join(installDest, "pro-operator-migrations", "system.md")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("CRITICAL: InstallBundle extracted plaintext system.md to disk!")
	}
	seedRep, err := Seed(ctx, installedCart, st, nil)
	if err != nil || seedRep.Upserted != 0 {
		t.Fatalf("Seed on commercial Cartridge must upsert 0 rows, got rep=%+v err=%v", seedRep, err)
	}
	hits, err := st.SearchRecipes(ctx, store.SearchQuery{Text: "CloudNativePG", Limit: 10})
	if err != nil || len(hits) != 0 {
		t.Fatalf("expected 0 store.db rows for encrypted commercial seeds, got %d (err=%v)", len(hits), err)
	}

	discCart, err := DiscoverByTagWithOptions([]string{installDest}, "pro:operator-migrations", LoadOptions{
		ConfigDir:              cfgDirA,
		ExtraSigningPublicKeys: extraPubs,
	})
	if err != nil || discCart.Name() != "pro-operator-migrations" {
		t.Fatalf("DiscoverByTag(.cartridge.enc) failed: cart=%v err=%v", discCart, err)
	}
}

func TestEncryptedBundleVerifyBeforeParseAndTamperDefenses(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src-pro")
	writeCommercialSourceCartridge(t, srcDir, "0.2.0")

	privTok, pubTok, _ := GenerateEd25519SigningKeyPair("galtops-test-2026")
	sigID, sigPriv, _ := ParseEd25519PrivateKeyToken(privTok)
	_, sigPub, _ := brand.ParseEd25519PublicKeyToken(pubTok)
	extraPubs := map[string]ed25519.PublicKey{sigID: sigPub}

	cust, _ := GenerateCustomerX25519Key()
	bundlePath := filepath.Join(root, "pro.cartridge.enc")
	if _, err := PackEncryptedBundle(srcDir, bundlePath, PackEncryptedOptions{
		CustomerPublicKey: cust.PublicToken(),
		SigningKeyID:      sigID,
		SigningPrivateKey: sigPriv,
		BundleSerial:      "galt-2026-sec",
	}); err != nil {
		t.Fatalf("PackEncryptedBundle: %v", err)
	}
	origBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	// 1. Unknown outer format version byte ("GALTCART\x03") -> static upgrade message without reflecting garbage.
	v3Bytes := append([]byte(nil), origBytes...)
	v3Bytes[8] = 0x03
	v3Path := filepath.Join(root, "v3.cartridge.enc")
	_ = os.WriteFile(v3Path, v3Bytes, 0o644)
	if _, _, err := VerifyEncryptedBundle(v3Path, LoadOptions{ExtraSigningPublicKeys: extraPubs}); !errors.Is(err, ErrUnsupportedEnvelopeVersion) {
		t.Fatalf("expected ErrUnsupportedEnvelopeVersion on GALTCART\\x03, got: %v", err)
	}

	// 2. Tamper 1 byte in plaintext Section 2 verification.commands -> MUST fail with ErrInvalidBundleSignature!
	tampered := append([]byte(nil), origBytes...)
	idx := strings.Index(string(tampered), "print('ok')")
	if idx < 0 {
		t.Fatal("failed to locate verification command in plaintext Section 2")
	}
	tampered[idx] = 'P'
	tamperedPath := filepath.Join(root, "tampered.cartridge.enc")
	_ = os.WriteFile(tamperedPath, tampered, 0o644)
	if _, _, err := VerifyEncryptedBundle(tamperedPath, LoadOptions{ExtraSigningPublicKeys: extraPubs}); !errors.Is(err, ErrInvalidBundleSignature) {
		t.Fatalf("expected ErrInvalidBundleSignature on tampered verification.commands, got: %v", err)
	}

	// 3. Unauthenticated malformed JSON in Section 1 -> MUST fail with ErrInvalidBundleSignature (NOT a JSON parse error),
	//    proving Verify-Before-Parse authenticates raw framed bytes BEFORE running encoding/json!
	badJSONFrame := make([]byte, 0, 256)
	badJSONFrame = append(badJSONFrame, []byte(EncryptedBundleMagic)...)
	var lbuf [4]byte
	sec1Garbage := []byte("{{{UNAUTHENTICATED_INVALID_JSON!!!")
	sec2Garbage := []byte(":::INVALID_YAML:::")
	sec3Garbage := make([]byte, 32)
	sigGarbage := make([]byte, ed25519.SignatureSize)
	binary.BigEndian.PutUint32(lbuf[:], uint32(len(sec1Garbage)))
	badJSONFrame = append(badJSONFrame, lbuf[:]...)
	badJSONFrame = append(badJSONFrame, sec1Garbage...)
	binary.BigEndian.PutUint32(lbuf[:], uint32(len(sec2Garbage)))
	badJSONFrame = append(badJSONFrame, lbuf[:]...)
	badJSONFrame = append(badJSONFrame, sec2Garbage...)
	binary.BigEndian.PutUint32(lbuf[:], uint32(len(sec3Garbage)))
	badJSONFrame = append(badJSONFrame, lbuf[:]...)
	badJSONFrame = append(badJSONFrame, sec3Garbage...)
	badJSONFrame = append(badJSONFrame, sigGarbage...)

	badJSONPath := filepath.Join(root, "unauth-json.cartridge.enc")
	_ = os.WriteFile(badJSONPath, badJSONFrame, 0o644)
	_, _, err = VerifyEncryptedBundle(badJSONPath, LoadOptions{ExtraSigningPublicKeys: extraPubs})
	if !errors.Is(err, ErrInvalidBundleSignature) {
		t.Fatalf("Verify-Before-Parse violation: expected ErrInvalidBundleSignature before JSON parse, got: %v", err)
	}
}
