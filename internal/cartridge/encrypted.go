package cartridge

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
)

const (
	// EncryptedBundleMagicPrefix identifies the 8-byte GaltOps encrypted Cartridge family header.
	EncryptedBundleMagicPrefix = "GALTCART"

	// EncryptedBundleMagic is the 9-byte v2 wire magic ("GALTCART\x02").
	EncryptedBundleMagic = "GALTCART\x02"

	// EncryptedBundleFormatV2 is the current Section 1 header.json format_version.
	EncryptedBundleFormatV2 = 2

	// EncryptedBundleExt is the canonical filename extension for commercial encrypted Cartridges.
	EncryptedBundleExt = ".cartridge.enc"

	// Customer key & signing key token prefixes.
	X25519PubTokenPrefix   = "galt-x25519-pub:"
	X25519PrivTokenPrefix  = "galt-x25519-priv:"
	Ed25519PrivTokenPrefix = "galt-ed25519-priv:"

	// Inner tar.gz entry filenames inside decrypted Section 3.
	encInnerSystemFile    = "system.md"
	encInnerRecipesFile   = "recipes.jsonl"
	encInnerVectorsFile   = "recipes.vec.bin"
	encInnerWatermarkFile = "watermark.json"

	// Hard verify-before-parse & inner decompression bomb ceilings (Spec v2.1 §2.1).
	maxEncryptedBundleBytes      int64 = 64 << 20  // 64 MiB outer .cartridge.enc ceiling
	maxEncryptedHeaderBytes      int64 = 16 << 10  // 16 KiB Section 1 header.json ceiling
	maxEncryptedManifestBytes    int64 = 256 << 10 // 256 KiB Section 2 cartridge.yaml ceiling
	maxEncryptedCiphertextBytes  int64 = 64 << 20  // 64 MiB Section 3 ciphertext ceiling
	maxEncryptedInnerTotalBytes  int64 = 64 << 20  // 64 MiB cumulative uncompressed inner tar ceiling
	maxEncryptedInnerSingleBytes int64 = 16 << 20  // 16 MiB single inner entry ceiling
	maxEncryptedInnerEntries     int   = 64        // Maximum inner tar headers
)

var (
	// ErrUnsupportedEnvelopeVersion is a static upgrade diagnostic emitted without
	// reflecting untrusted header bytes when an unknown GALTCART version is encountered.
	ErrUnsupportedEnvelopeVersion = errors.New("cartridge bundle: unsupported .cartridge.enc envelope version; upgrade galt to load this cartridge")

	// ErrInvalidBundleSignature is returned when Section 4 Ed25519 verification fails
	// over the raw framed bytes before any JSON/YAML parsing occurs.
	ErrInvalidBundleSignature = errors.New("cartridge bundle: Ed25519 release signature verification failed")

	// ErrCustomerKeyRequired is returned when loading an encrypted Cartridge with no customer X25519 key configured.
	ErrCustomerKeyRequired = errors.New("cartridge bundle: customer X25519 decryption key required (run `galt cartridge keygen` or set $GALT_CARTRIDGE_KEY_FILE)")

	// ErrCustomerKeyMismatch is returned before AES-GCM decryption when header.customer_key_id
	// does not match any key in the local customer keyring.
	ErrCustomerKeyMismatch = errors.New("cartridge bundle: customer_key_id mismatch against local keyring")
)

// EncryptedHeader models Section 1 (`header.json`) of a `.cartridge.enc` v2 bundle.
type EncryptedHeader struct {
	FormatVersion               int    `json:"format_version"`
	MinGaltVersion              string `json:"min_galt_version,omitempty"`
	SigningKeyID                string `json:"signing_key_id"`
	CustomerKeyID               string `json:"customer_key_id"`
	EphemeralX25519Pub          string `json:"ephemeral_x25519_pub"`
	HKDFSalt                    string `json:"hkdf_salt"`
	GCMNonce                    string `json:"gcm_nonce"`
	EmbeddingModel              string `json:"embedding_model,omitempty"`
	EmbeddingDim                int    `json:"embedding_dim,omitempty"`
	BundleSerial                string `json:"bundle_serial"`
	RequiresEntitlementManifest bool   `json:"requires_entitlement_manifest,omitempty"`
}

// EncryptedBundleMeta records verified envelope metadata attached to an in-RAM commercial Cartridge.
type EncryptedBundleMeta struct {
	BundlePath                  string                `json:"bundle_path"`
	ArchiveSHA256               string                `json:"archive_sha256"`
	ArchiveBytes                int64                 `json:"archive_bytes"`
	SigningKeyID                string                `json:"signing_key_id"`
	CustomerKeyID               string                `json:"customer_key_id"`
	BundleSerial                string                `json:"bundle_serial"`
	RequiresEntitlementManifest bool                  `json:"requires_entitlement_manifest,omitempty"`
	EmbeddingModel              string                `json:"embedding_model,omitempty"`
	EmbeddingDim                int                   `json:"embedding_dim,omitempty"`
	Watermark                   WatermarkMetadata     `json:"watermark"`
	Lease                       *EntitlementLeaseInfo `json:"lease,omitempty"`
}

// EncryptedVerifyReport summarizes a signature-verified `.cartridge.enc` audit
// (runnable via `galt cartridge verify` WITHOUT possessing the customer's decryption key).
type EncryptedVerifyReport struct {
	FormatVersion               int                   `json:"format_version"`
	Envelope                    string                `json:"envelope"`
	Name                        string                `json:"name"`
	Version                     string                `json:"version"`
	CapabilityTag               string                `json:"capability_tag"`
	License                     string                `json:"license"`
	CleanRoom                   bool                  `json:"clean_room"`
	Trainable                   bool                  `json:"trainable"`
	MinGaltVersion              string                `json:"min_galt_version,omitempty"`
	SigningKeyID                string                `json:"signing_key_id"`
	CustomerKeyID               string                `json:"customer_key_id"`
	BundleSerial                string                `json:"bundle_serial"`
	RequiresEntitlementManifest bool                  `json:"requires_entitlement_manifest,omitempty"`
	EmbeddingModel              string                `json:"embedding_model,omitempty"`
	EmbeddingDim                int                   `json:"embedding_dim,omitempty"`
	ArchivePath                 string                `json:"archive_path"`
	ArchiveSHA256               string                `json:"archive_sha256"`
	ArchiveBytes                int64                 `json:"archive_bytes"`
	VerificationSandbox         string                `json:"verification_sandbox,omitempty"`
	VerificationCommands        []VerificationCommand `json:"verification_commands,omitempty"`
	PlaintextManifest           string                `json:"plaintext_manifest,omitempty"`
}

// CustomerX25519KeyPair represents one X25519 private/public keypair in a customer keyring.
type CustomerX25519KeyPair struct {
	KeyID      string
	PrivateKey *ecdh.PrivateKey
	PublicKey  *ecdh.PublicKey
}

// PublicToken formats the shareable public key string (`galt-x25519-pub:<base64>`).
func (kp CustomerX25519KeyPair) PublicToken() string {
	return X25519PubTokenPrefix + base64.StdEncoding.EncodeToString(kp.PublicKey.Bytes())
}

// PrivateToken formats the confidential 0600 private key entry (`galt-x25519-priv:<base64>`).
func (kp CustomerX25519KeyPair) PrivateToken() string {
	return X25519PrivTokenPrefix + base64.StdEncoding.EncodeToString(kp.PrivateKey.Bytes())
}

// CustomerKeyring indexes 1..N customer X25519 private keys by 16-hex customer_key_id
// so seamless key rotation preserves decryption access to prior `.cartridge.enc` bundles.
type CustomerKeyring struct {
	byID      map[string]CustomerX25519KeyPair
	orderedID []string
}

// KeyIDs returns the sorted list of loaded customer_key_id values.
func (kr *CustomerKeyring) KeyIDs() []string {
	if kr == nil {
		return nil
	}
	return append([]string(nil), kr.orderedID...)
}

// Lookup retrieves a private keypair by its 16-hex customer_key_id.
func (kr *CustomerKeyring) Lookup(keyID string) (CustomerX25519KeyPair, bool) {
	if kr == nil {
		return CustomerX25519KeyPair{}, false
	}
	kp, ok := kr.byID[strings.ToLower(strings.TrimSpace(keyID))]
	return kp, ok
}

// Len reports how many distinct X25519 private keys are loaded.
func (kr *CustomerKeyring) Len() int {
	if kr == nil {
		return 0
	}
	return len(kr.byID)
}

// ComputeCustomerKeyID computes `hex(sha256(pub32)[:8])` (16 lowercase hex chars).
func ComputeCustomerKeyID(pub *ecdh.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return hex.EncodeToString(sum[:8])
}

// GenerateCustomerX25519Key generates a fresh X25519 customer keypair using crypto/rand.
func GenerateCustomerX25519Key() (CustomerX25519KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return CustomerX25519KeyPair{}, fmt.Errorf("generate X25519 key: %w", err)
	}
	pub := priv.PublicKey()
	return CustomerX25519KeyPair{
		KeyID:      ComputeCustomerKeyID(pub),
		PrivateKey: priv,
		PublicKey:  pub,
	}, nil
}

// ParseCustomerX25519PublicKey parses `galt-x25519-pub:<base64>` (or raw base64 32B).
func ParseCustomerX25519PublicKey(token string) (*ecdh.PublicKey, string, error) {
	s := strings.TrimSpace(token)
	s = strings.TrimPrefix(s, X25519PubTokenPrefix)
	raw, err := decodeBase64Flexible(s)
	if err != nil || len(raw) != 32 {
		return nil, "", fmt.Errorf("invalid customer X25519 public key (expected 32-byte base64 after %s)", X25519PubTokenPrefix)
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, "", fmt.Errorf("parse X25519 public key: %w", err)
	}
	return pub, ComputeCustomerKeyID(pub), nil
}

// ParseCustomerX25519PrivateKey parses `galt-x25519-priv:<base64>` (or raw base64 32B).
func ParseCustomerX25519PrivateKey(token string) (CustomerX25519KeyPair, error) {
	s := strings.TrimSpace(token)
	s = strings.TrimPrefix(s, X25519PrivTokenPrefix)
	raw, err := decodeBase64Flexible(s)
	if err != nil || len(raw) != 32 {
		return CustomerX25519KeyPair{}, errors.New("invalid customer X25519 private key (expected 32-byte base64)")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return CustomerX25519KeyPair{}, fmt.Errorf("parse X25519 private key: %w", err)
	}
	pub := priv.PublicKey()
	return CustomerX25519KeyPair{
		KeyID:      ComputeCustomerKeyID(pub),
		PrivateKey: priv,
		PublicKey:  pub,
	}, nil
}

// AppendCustomerKeyFile creates or appends a new 0600 X25519 private key entry into keyPath
// (refusing symlinks via O_NOFOLLOW) so rotated keys coexist with existing keys.
func AppendCustomerKeyFile(keyPath string, kp CustomerX25519KeyPair) error {
	cleanPath := strings.TrimSpace(keyPath)
	if cleanPath == "" {
		return errors.New("cartridge keygen: output key file path is required")
	}
	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o700); err != nil {
		return fmt.Errorf("create keyring directory: %w", err)
	}
	f, err := os.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing symlink key file %q", cleanPath)
		}
		return fmt.Errorf("open key file %q: %w", cleanPath, err)
	}
	defer f.Close()
	_ = f.Chmod(0o600)

	entry := fmt.Sprintf(
		"# GaltOps customer X25519 key (customer_key_id=%s, public=%s)\n%s\n",
		kp.KeyID, kp.PublicToken(), kp.PrivateToken(),
	)
	if _, err := io.WriteString(f, entry); err != nil {
		return fmt.Errorf("write key file %q: %w", cleanPath, err)
	}
	return f.Sync()
}

// GenerateEd25519SigningKeyPair generates a GaltOps Ed25519 release signing keypair
// formatted as `galt-ed25519-priv:<key_id>:<base64_64B>` and `galt-ed25519-pub:<key_id>:<base64_32B>`.
func GenerateEd25519SigningKeyPair(keyID string) (privToken string, pubToken string, err error) {
	id := strings.TrimSpace(keyID)
	if id == "" {
		return "", "", errors.New("signing key_id is required")
	}
	if strings.ContainsAny(id, ": \t\r\n|") {
		return "", "", fmt.Errorf("invalid signing key_id %q", id)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate Ed25519 signing key: %w", err)
	}
	privToken = fmt.Sprintf("%s%s:%s", Ed25519PrivTokenPrefix, id, base64.StdEncoding.EncodeToString(priv))
	pubToken = fmt.Sprintf("%s%s:%s", brand.Ed25519PubTokenPrefix, id, base64.StdEncoding.EncodeToString(pub))
	return privToken, pubToken, nil
}

// ParseEd25519PrivateKeyToken parses `galt-ed25519-priv:<key_id>:<base64_64B_or_32B_seed>`.
func ParseEd25519PrivateKeyToken(token string) (string, ed25519.PrivateKey, error) {
	s := strings.TrimSpace(token)
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		s = trimmed
		break
	}
	s = strings.TrimPrefix(s, Ed25519PrivTokenPrefix)
	keyID, b64, ok := strings.Cut(s, ":")
	keyID = strings.TrimSpace(keyID)
	b64 = strings.TrimSpace(b64)
	if !ok || keyID == "" || b64 == "" {
		return "", nil, fmt.Errorf("invalid Ed25519 private key token (expected %s<key_id>:<base64>)", Ed25519PrivTokenPrefix)
	}
	raw, err := decodeBase64Flexible(b64)
	if err != nil {
		return "", nil, fmt.Errorf("decode Ed25519 private key %q: %w", keyID, err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return keyID, ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return keyID, ed25519.NewKeyFromSeed(raw), nil
	default:
		return "", nil, fmt.Errorf("invalid Ed25519 private key %q length %d", keyID, len(raw))
	}
}

// LoadCustomerKeyring loads customer X25519 private keys across:
//  1. $GALT_CARTRIDGE_KEY (inline token(s))
//  2. explicitKeyFile or $GALT_CARTRIDGE_KEY_FILE
//  3. <configDir>/cartridge.key and <configDir>/keys/*.key
func LoadCustomerKeyring(configDir string, explicitKeyFile string) (*CustomerKeyring, error) {
	kr := &CustomerKeyring{byID: make(map[string]CustomerX25519KeyPair)}

	addRawText := func(raw string, sourceLabel string) error {
		sc := bufio.NewScanner(strings.NewReader(raw))
		lineNo := 0
		for sc.Scan() {
			lineNo++
			wholeLine := strings.TrimSpace(sc.Text())
			if wholeLine == "" || strings.HasPrefix(wholeLine, "#") {
				continue
			}
			for _, field := range strings.Split(wholeLine, ",") {
				line := strings.TrimSpace(field)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				kp, err := ParseCustomerX25519PrivateKey(line)
				if err != nil {
					return fmt.Errorf("parse %s line %d: %w", sourceLabel, lineNo, err)
				}
				kr.add(kp)
			}
		}
		return sc.Err()
	}

	addFile := func(p string, mustExist bool) error {
		clean := strings.TrimSpace(p)
		if clean == "" {
			return nil
		}
		f, err := os.OpenFile(clean, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !mustExist {
				return nil
			}
			if errors.Is(err, syscall.ELOOP) {
				return fmt.Errorf("refusing symlink customer key file %q", clean)
			}
			return fmt.Errorf("read customer key file %q: %w", clean, err)
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 256<<10))
		if err != nil {
			return fmt.Errorf("read customer key file %q: %w", clean, err)
		}
		return addRawText(string(raw), clean)
	}

	if inline := strings.TrimSpace(os.Getenv(brand.CartridgeKeyEnvVar)); inline != "" {
		if err := addRawText(inline, "$"+brand.CartridgeKeyEnvVar); err != nil {
			return nil, err
		}
	}

	keyFile := strings.TrimSpace(explicitKeyFile)
	explicitRequired := keyFile != ""
	if keyFile == "" {
		keyFile = strings.TrimSpace(os.Getenv(brand.CartridgeKeyFileEnvVar))
		explicitRequired = keyFile != ""
	}
	if keyFile != "" {
		if err := addFile(keyFile, explicitRequired); err != nil {
			return nil, err
		}
	}

	cfgDir := strings.TrimSpace(configDir)
	if cfgDir == "" && strings.TrimSpace(explicitKeyFile) == "" && strings.TrimSpace(os.Getenv(brand.CartridgeKeyFileEnvVar)) == "" {
		if defDir, err := brand.DefaultConfigDir(); err == nil {
			cfgDir = defDir
		}
	}
	if cfgDir != "" {
		if err := addFile(filepath.Join(cfgDir, brand.DefaultCartridgeKeyFileName), false); err != nil {
			return nil, err
		}
		keysSubdir := filepath.Join(cfgDir, brand.DefaultCartridgeKeysSubdir)
		if entries, err := os.ReadDir(keysSubdir); err == nil {
			names := make([]string, 0, len(entries))
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".key") {
					names = append(names, e.Name())
				}
			}
			sort.Strings(names)
			for _, name := range names {
				if err := addFile(filepath.Join(keysSubdir, name), false); err != nil {
					return nil, err
				}
			}
		}
	}

	return kr, nil
}

func (kr *CustomerKeyring) add(kp CustomerX25519KeyPair) {
	if kr.byID == nil {
		kr.byID = make(map[string]CustomerX25519KeyPair)
	}
	if _, exists := kr.byID[kp.KeyID]; !exists {
		kr.orderedID = append(kr.orderedID, kp.KeyID)
		sort.Strings(kr.orderedID)
	}
	kr.byID[kp.KeyID] = kp
}

// IsEncryptedBundlePath reports whether path targets a `.cartridge.enc` file (by suffix or magic bytes).
func IsEncryptedBundlePath(p string) bool {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false
	}
	if strings.HasSuffix(strings.ToLower(trimmed), EncryptedBundleExt) {
		return true
	}
	fi, err := os.Stat(trimmed)
	if err != nil || fi.IsDir() || fi.Size() < int64(len(EncryptedBundleMagicPrefix)) {
		return false
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [8]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return string(hdr[:]) == EncryptedBundleMagicPrefix
}

// PackEncryptedOptions configures per-customer `.cartridge.enc` v2 creation.
type PackEncryptedOptions struct {
	CustomerPublicKey           string // Required: `galt-x25519-pub:<base64>`
	SigningKeyID                string // Required (or parsed from SigningPrivateKey token)
	SigningPrivateKey           ed25519.PrivateKey
	LicenseeID                  string
	BundleSerial                string
	WatermarkSecret             []byte
	EmbeddingModel              string
	EmbeddingDim                int
	PrecomputedVectors          [][]float32
	RequiresEntitlementManifest bool
	IssuedAt                    time.Time
	AllowPrereleaseFloor        bool
	OnWarning                   func(string)
}

// PackEncryptedBundle watermarks, X25519-wraps, AES-256-GCM encrypts, and Ed25519-signs
// a commercial Cartridge directory into a `.cartridge.enc` v2 envelope while keeping
// Section 2 `cartridge.yaml` (`verification.commands`) plaintext and auditable.
func PackEncryptedBundle(cartDir string, outPath string, opts PackEncryptedOptions) (EncryptedVerifyReport, error) {
	trimmedOut := strings.TrimSpace(outPath)
	if trimmedOut == "" {
		return EncryptedVerifyReport{}, errors.New("cartridge pack: output .cartridge.enc path is required")
	}
	custPub, custKeyID, err := ParseCustomerX25519PublicKey(opts.CustomerPublicKey)
	if err != nil {
		return EncryptedVerifyReport{}, err
	}
	sigKeyID := strings.TrimSpace(opts.SigningKeyID)
	if sigKeyID == "" || len(opts.SigningPrivateKey) != ed25519.PrivateKeySize {
		return EncryptedVerifyReport{}, errors.New("cartridge pack: valid Ed25519 signing key and signing_key_id are required for .cartridge.enc")
	}
	serial := strings.TrimSpace(opts.BundleSerial)
	if serial == "" {
		var randSerial [6]byte
		if _, err := rand.Read(randSerial[:]); err != nil {
			return EncryptedVerifyReport{}, err
		}
		serial = "galt-" + hex.EncodeToString(randSerial[:])
	}
	licensee := strings.TrimSpace(opts.LicenseeID)
	if licensee == "" {
		licensee = "customer:" + custKeyID
	}

	cart, err := LoadWithOptions(cartDir, LoadOptions{
		AllowPrereleaseFloor:       opts.AllowPrereleaseFloor,
		OnWarning:                  opts.OnWarning,
		AllowAuthoringIntentVarKey: true,
	})
	if err != nil {
		return EncryptedVerifyReport{}, fmt.Errorf("load commercial cartridge source %q: %w", cartDir, err)
	}
	if cart.Manifest.Runtime.Mode == ModeAdapter {
		return EncryptedVerifyReport{}, errors.New("cartridge pack: .cartridge.enc v2 supports runtime.mode=\"soft\" only (mode=\"adapter\" is not used for IP protection)")
	}
	if cart.Manifest.Provenance.CleanRoom || cart.Manifest.Provenance.Trainable {
		return EncryptedVerifyReport{}, fmt.Errorf(
			"cartridge pack: commercial .cartridge.enc requires provenance.clean_room=false and provenance.trainable=false (got clean_room=%v trainable=%v)",
			cart.Manifest.Provenance.CleanRoom, cart.Manifest.Provenance.Trainable,
		)
	}
	if cart.Manifest.Provenance.SourceLicense != provenance.LicenseGaltOpsCommercial {
		return EncryptedVerifyReport{}, fmt.Errorf(
			"cartridge pack: commercial .cartridge.enc requires provenance.source_license=%q (got %q)",
			provenance.LicenseGaltOpsCommercial, cart.Manifest.Provenance.SourceLicense,
		)
	}

	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return EncryptedVerifyReport{}, err
	}
	if err := rejectOutputInsideCartridge(cart.Dir, absOut); err != nil {
		return EncryptedVerifyReport{}, err
	}

	rawManifestBytes, err := os.ReadFile(cart.ManifestPath)
	if err != nil {
		return EncryptedVerifyReport{}, fmt.Errorf("read %q: %w", cart.ManifestPath, err)
	}
	if int64(len(rawManifestBytes)) > maxEncryptedManifestBytes {
		return EncryptedVerifyReport{}, fmt.Errorf("cartridge.yaml exceeds %d-byte limit", maxEncryptedManifestBytes)
	}

	// Apply deterministic forensic watermarking before encryption & Ed25519 signing.
	wmSystem, wmSeeds, wmMeta := ApplyForensicWatermark(
		cart.SystemPrompt,
		cart.SeedRecipes,
		licensee,
		serial,
		custKeyID,
		opts.WatermarkSecret,
		opts.IssuedAt,
	)

	var vecBin []byte
	embedModel := strings.TrimSpace(opts.EmbeddingModel)
	embedDim := opts.EmbeddingDim
	if len(opts.PrecomputedVectors) > 0 {
		if len(opts.PrecomputedVectors) != len(wmSeeds) {
			return EncryptedVerifyReport{}, fmt.Errorf(
				"precomputed vector count (%d) does not match seed recipe count (%d)",
				len(opts.PrecomputedVectors), len(wmSeeds),
			)
		}
		if embedModel == "" || embedDim <= 0 {
			return EncryptedVerifyReport{}, errors.New("embedding_model and embedding_dim > 0 are required when precomputed vectors are supplied")
		}
		vecBin, err = encodeFloat32VectorsLE(opts.PrecomputedVectors, embedDim)
		if err != nil {
			return EncryptedVerifyReport{}, err
		}
	} else {
		embedModel = ""
		embedDim = 0
	}

	innerTarGz, err := buildEncryptedInnerTarGz(wmSystem, wmSeeds, vecBin, wmMeta)
	if err != nil {
		return EncryptedVerifyReport{}, err
	}

	// Ephemeral X25519 ECDH + HKDF-SHA256 (with full 32B epk + customer_pub bound into info) + AES-256-GCM.
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return EncryptedVerifyReport{}, fmt.Errorf("generate ephemeral X25519 key: %w", err)
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()
	sharedSecret, err := ephPriv.ECDH(custPub)
	if err != nil {
		return EncryptedVerifyReport{}, fmt.Errorf("compute X25519 shared secret: %w", err)
	}

	var salt [16]byte
	var nonce [12]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return EncryptedVerifyReport{}, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return EncryptedVerifyReport{}, err
	}

	header := EncryptedHeader{
		FormatVersion:               EncryptedBundleFormatV2,
		MinGaltVersion:              strings.TrimSpace(cart.Manifest.Runtime.MinGaltVersion),
		SigningKeyID:                sigKeyID,
		CustomerKeyID:               custKeyID,
		EphemeralX25519Pub:          base64.StdEncoding.EncodeToString(ephPubBytes),
		HKDFSalt:                    base64.StdEncoding.EncodeToString(salt[:]),
		GCMNonce:                    base64.StdEncoding.EncodeToString(nonce[:]),
		EmbeddingModel:              embedModel,
		EmbeddingDim:                embedDim,
		BundleSerial:                serial,
		RequiresEntitlementManifest: opts.RequiresEntitlementManifest,
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return EncryptedVerifyReport{}, fmt.Errorf("marshal header.json: %w", err)
	}
	if int64(len(headerBytes)) > maxEncryptedHeaderBytes {
		return EncryptedVerifyReport{}, fmt.Errorf("header.json exceeds %d-byte limit", maxEncryptedHeaderBytes)
	}

	cek, err := deriveCartridgeCEK(sharedSecret, salt[:], sigKeyID, ephPubBytes, custPub.Bytes())
	if err != nil {
		return EncryptedVerifyReport{}, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return EncryptedVerifyReport{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedVerifyReport{}, err
	}

	aad := buildEncryptedAAD(headerBytes, rawManifestBytes)
	ciphertext := gcm.Seal(nil, nonce[:], innerTarGz, aad)
	if int64(len(ciphertext)) > maxEncryptedCiphertextBytes {
		return EncryptedVerifyReport{}, fmt.Errorf("encrypted payload exceeds %d-byte limit", maxEncryptedCiphertextBytes)
	}

	var signedFrame bytes.Buffer
	signedFrame.Grow(len(aad) + 4 + len(ciphertext) + ed25519.SignatureSize)
	signedFrame.Write(aad)
	var len3Buf [4]byte
	binary.BigEndian.PutUint32(len3Buf[:], uint32(len(ciphertext)))
	signedFrame.Write(len3Buf[:])
	signedFrame.Write(ciphertext)

	sig := ed25519.Sign(opts.SigningPrivateKey, signedFrame.Bytes())
	signedFrame.Write(sig)
	fullBytes := signedFrame.Bytes()
	if int64(len(fullBytes)) > maxEncryptedBundleBytes {
		return EncryptedVerifyReport{}, fmt.Errorf(".cartridge.enc size %d exceeds %d-byte limit", len(fullBytes), maxEncryptedBundleBytes)
	}

	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return EncryptedVerifyReport{}, err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(absOut), ".galt-enc-pack-*")
	if err != nil {
		return EncryptedVerifyReport{}, err
	}
	tmpName := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmpFile.Write(fullBytes); err != nil {
		_ = tmpFile.Close()
		return EncryptedVerifyReport{}, err
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close()
		return EncryptedVerifyReport{}, err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return EncryptedVerifyReport{}, err
	}
	if err := tmpFile.Close(); err != nil {
		return EncryptedVerifyReport{}, err
	}
	if err := os.Rename(tmpName, absOut); err != nil {
		return EncryptedVerifyReport{}, err
	}
	cleanupTmp = false

	sum := sha256.Sum256(fullBytes)
	return EncryptedVerifyReport{
		FormatVersion:               EncryptedBundleFormatV2,
		Envelope:                    brand.EnvelopeVersionEncV2,
		Name:                        cart.Manifest.Metadata.Name,
		Version:                     cart.Manifest.Metadata.Version,
		CapabilityTag:               cart.Manifest.Metadata.CapabilityTag,
		License:                     cart.Manifest.Metadata.License,
		CleanRoom:                   cart.Manifest.Provenance.CleanRoom,
		Trainable:                   cart.Manifest.Provenance.Trainable,
		MinGaltVersion:              header.MinGaltVersion,
		SigningKeyID:                header.SigningKeyID,
		CustomerKeyID:               header.CustomerKeyID,
		BundleSerial:                header.BundleSerial,
		RequiresEntitlementManifest: header.RequiresEntitlementManifest,
		EmbeddingModel:              header.EmbeddingModel,
		EmbeddingDim:                header.EmbeddingDim,
		ArchivePath:                 absOut,
		ArchiveSHA256:               hex.EncodeToString(sum[:]),
		ArchiveBytes:                int64(len(fullBytes)),
		VerificationSandbox:         cart.Manifest.Verification.Sandbox,
		VerificationCommands:        append([]VerificationCommand(nil), cart.Manifest.Verification.Commands...),
		PlaintextManifest:           string(rawManifestBytes),
	}, nil
}

// VerifyEncryptedBundle authenticates a `.cartridge.enc` v2 archive strictly
// following Verify-Before-Parse (checking framing byte caps and Section 4 Ed25519
// signature over raw bytes BEFORE decoding Section 1 JSON or Section 2 YAML).
// Does NOT require the customer's X25519 decryption key so CISOs/SREs can audit
// plaintext `cartridge.yaml` and `verification.commands` pre-install.
func VerifyEncryptedBundle(bundlePath string, opts LoadOptions) (*Manifest, EncryptedVerifyReport, error) {
	parsed, err := readAndAuthenticateEncryptedFrame(bundlePath, opts)
	if err != nil {
		return nil, EncryptedVerifyReport{}, err
	}
	return parsed.manifest, parsed.report, nil
}

// LoadEncryptedBundle verifies Section 4 Ed25519 signature first, validates
// Section 1/2 metadata and `min_galt_version`, unwraps the customer's X25519 CEK,
// and decrypts Section 3 (`system.md`, `recipes.jsonl`, optional `recipes.vec.bin`,
// `watermark.json`) strictly in Go memory with zero disk extraction.
func LoadEncryptedBundle(bundlePath string, opts LoadOptions) (*Cartridge, error) {
	parsed, err := readAndAuthenticateEncryptedFrame(bundlePath, opts)
	if err != nil {
		return nil, err
	}

	leaseInfo, err := enforceEncryptedBundleEntitlement(parsed, opts)
	if err != nil {
		return nil, err
	}

	kr := opts.CustomerKeyring
	if kr == nil {
		kr, err = LoadCustomerKeyring(opts.ConfigDir, opts.CustomerKeyFile)
		if err != nil {
			return nil, err
		}
	}
	if kr.Len() == 0 {
		return nil, fmt.Errorf("cartridge %q (%s): %w", parsed.manifest.Metadata.Name, parsed.manifest.Metadata.CapabilityTag, ErrCustomerKeyRequired)
	}

	kp, ok := kr.Lookup(parsed.header.CustomerKeyID)
	if !ok {
		return nil, fmt.Errorf(
			"cartridge %q (%s): %w: bundle requires customer_key_id=%s, local keyring has [%s]",
			parsed.manifest.Metadata.Name,
			parsed.manifest.Metadata.CapabilityTag,
			ErrCustomerKeyMismatch,
			parsed.header.CustomerKeyID,
			strings.Join(kr.KeyIDs(), ", "),
		)
	}

	epkRaw, err := base64.StdEncoding.DecodeString(parsed.header.EphemeralX25519Pub)
	if err != nil || len(epkRaw) != 32 {
		return nil, fmt.Errorf("%w: invalid ephemeral_x25519_pub in header", ErrInvalidBundle)
	}
	epk, err := ecdh.X25519().NewPublicKey(epkRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral X25519 point: %v", ErrInvalidBundle, err)
	}
	saltRaw, err := base64.StdEncoding.DecodeString(parsed.header.HKDFSalt)
	if err != nil || len(saltRaw) != 16 {
		return nil, fmt.Errorf("%w: invalid 16-byte hkdf_salt in header", ErrInvalidBundle)
	}
	nonceRaw, err := base64.StdEncoding.DecodeString(parsed.header.GCMNonce)
	if err != nil || len(nonceRaw) != 12 {
		return nil, fmt.Errorf("%w: invalid 12-byte gcm_nonce in header", ErrInvalidBundle)
	}

	sharedSecret, err := kp.PrivateKey.ECDH(epk)
	if err != nil {
		return nil, fmt.Errorf("%w: X25519 ECDH failed: %v", ErrInvalidBundle, err)
	}
	cek, err := deriveCartridgeCEK(sharedSecret, saltRaw, parsed.header.SigningKeyID, epkRaw, kp.PublicKey.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: HKDF key derivation failed: %v", ErrInvalidBundle, err)
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintextTarGz, err := gcm.Open(nil, nonceRaw, parsed.ciphertext, parsed.aad)
	if err != nil {
		return nil, fmt.Errorf("%w: AES-256-GCM authentication failed: %v", ErrInvalidBundle, err)
	}

	inner, err := extractEncryptedInnerTarGzInMemory(plaintextTarGz, parsed.manifest, parsed.header)
	if err != nil {
		return nil, err
	}

	return &Cartridge{
		Dir:                 "",
		ManifestPath:        parsed.absPath,
		EncryptedBundlePath: parsed.absPath,
		Manifest:            *parsed.manifest,
		SystemPrompt:        inner.systemPrompt,
		SeedRecipes:         inner.seeds,
		PrecomputedVectors:  inner.vectors,
		EncryptedMeta: &EncryptedBundleMeta{
			BundlePath:                  parsed.absPath,
			ArchiveSHA256:               parsed.report.ArchiveSHA256,
			ArchiveBytes:                parsed.report.ArchiveBytes,
			SigningKeyID:                parsed.header.SigningKeyID,
			CustomerKeyID:               parsed.header.CustomerKeyID,
			BundleSerial:                parsed.header.BundleSerial,
			RequiresEntitlementManifest: parsed.header.RequiresEntitlementManifest,
			EmbeddingModel:              parsed.header.EmbeddingModel,
			EmbeddingDim:                parsed.header.EmbeddingDim,
			Watermark:                   inner.watermark,
			Lease:                       leaseInfo,
		},
	}, nil
}

type authenticatedEncryptedFrame struct {
	absPath    string
	header     EncryptedHeader
	manifest   *Manifest
	aad        []byte
	ciphertext []byte
	report     EncryptedVerifyReport
}

func readAndAuthenticateEncryptedFrame(bundlePath string, opts LoadOptions) (*authenticatedEncryptedFrame, error) {
	trimmed := strings.TrimSpace(bundlePath)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: archive path is required", ErrInvalidBundle)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve path %q: %v", ErrInvalidBundle, trimmed, err)
	}

	f, err := os.OpenFile(absPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %q must not be a symlink", ErrInvalidBundle, absPath)
		}
		return nil, fmt.Errorf("open encrypted cartridge %q: %w", absPath, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat encrypted cartridge %q: %w", absPath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidBundle, absPath)
	}
	const minFrameSize = 9 + 4 + 2 + 4 + 10 + 4 + 16 + ed25519.SignatureSize
	if fi.Size() < minFrameSize {
		// Check if it carries a GALTCART prefix with an unknown version byte before returning generic size error.
		var probe [9]byte
		if n, _ := io.ReadFull(f, probe[:]); n == 9 && string(probe[:8]) == EncryptedBundleMagicPrefix && probe[8] != EncryptedBundleMagic[8] {
			return nil, ErrUnsupportedEnvelopeVersion
		}
		return nil, fmt.Errorf("%w: encrypted bundle too small (%d bytes)", ErrInvalidBundle, fi.Size())
	}
	if fi.Size() > maxEncryptedBundleBytes {
		return nil, fmt.Errorf("%w: encrypted bundle size %d exceeds %d-byte limit", ErrInvalidBundle, fi.Size(), maxEncryptedBundleBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxEncryptedBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read encrypted cartridge %q: %w", absPath, err)
	}
	if int64(len(raw)) > maxEncryptedBundleBytes {
		return nil, fmt.Errorf("%w: encrypted bundle exceeds %d-byte limit", ErrInvalidBundle, maxEncryptedBundleBytes)
	}

	// 1. Check 9-byte outer magic BEFORE parsing any framed section.
	if string(raw[:8]) != EncryptedBundleMagicPrefix {
		return nil, fmt.Errorf("%w: invalid .cartridge.enc magic header", ErrInvalidBundle)
	}
	if raw[8] != EncryptedBundleMagic[8] {
		return nil, ErrUnsupportedEnvelopeVersion
	}

	// 2. Enforce strict section size caps and exact total framing match BEFORE signature/JSON/YAML.
	pos := 9
	if pos+4 > len(raw) {
		return nil, fmt.Errorf("%w: truncated section 1 length", ErrInvalidBundle)
	}
	len1 := int64(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if len1 <= 0 || len1 > maxEncryptedHeaderBytes || int64(pos)+len1+4 > int64(len(raw)) {
		return nil, fmt.Errorf("%w: invalid section 1 (header.json) length %d", ErrInvalidBundle, len1)
	}
	sec1Raw := raw[pos : pos+int(len1)]
	pos += int(len1)

	len2 := int64(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if len2 <= 0 || len2 > maxEncryptedManifestBytes || int64(pos)+len2+4 > int64(len(raw)) {
		return nil, fmt.Errorf("%w: invalid section 2 (cartridge.yaml) length %d", ErrInvalidBundle, len2)
	}
	sec2Raw := raw[pos : pos+int(len2)]
	aadEnd := pos + int(len2)
	pos = aadEnd

	len3 := int64(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4
	if len3 < 16 || len3 > maxEncryptedCiphertextBytes {
		return nil, fmt.Errorf("%w: invalid section 3 (ciphertext) length %d", ErrInvalidBundle, len3)
	}
	expectedTotal := int64(pos) + len3 + ed25519.SignatureSize
	if int64(len(raw)) != expectedTotal {
		return nil, fmt.Errorf("%w: framing size mismatch (got %d bytes, expected %d)", ErrInvalidBundle, len(raw), expectedTotal)
	}
	sec3Cipher := raw[pos : pos+int(len3)]
	sigOffset := pos + int(len3)
	sigBytes := raw[sigOffset:]
	signedData := raw[:sigOffset]

	// 3. VERIFY-BEFORE-PARSE: Authenticate Section 4 Ed25519 signature over raw framed bytes
	//    across trusted public keys BEFORE touching encoding/json or gopkg.in/yaml.v3!
	trustedPubs, err := brand.EffectiveSigningPublicKeys(opts.ExtraSigningPublicKeys)
	if err != nil {
		return nil, err
	}
	var verifiedKeyID string
	for _, keyID := range sortedPubKeyIDs(trustedPubs) {
		pub := trustedPubs[keyID]
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, signedData, sigBytes) {
			verifiedKeyID = keyID
			break
		}
	}
	if verifiedKeyID == "" {
		return nil, ErrInvalidBundleSignature
	}

	// 4. Parse authenticated Section 1 header.json strictly.
	var hdr EncryptedHeader
	dec := json.NewDecoder(bytes.NewReader(sec1Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hdr); err != nil {
		return nil, fmt.Errorf("%w: decode authenticated header.json: %v", ErrInvalidBundle, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing JSON in header.json", ErrInvalidBundle)
	}
	if hdr.FormatVersion != EncryptedBundleFormatV2 {
		return nil, ErrUnsupportedEnvelopeVersion
	}
	if strings.TrimSpace(hdr.SigningKeyID) != verifiedKeyID {
		return nil, fmt.Errorf("%w: header signing_key_id %q does not match verified signature key %q", ErrInvalidBundleSignature, hdr.SigningKeyID, verifiedKeyID)
	}
	if strings.TrimSpace(hdr.CustomerKeyID) == "" || strings.TrimSpace(hdr.BundleSerial) == "" {
		return nil, fmt.Errorf("%w: customer_key_id and bundle_serial are required in header.json", ErrInvalidBundle)
	}
	if hdr.EmbeddingDim < 0 || hdr.EmbeddingDim > 8192 {
		return nil, fmt.Errorf("%w: invalid header embedding_dim %d", ErrInvalidBundle, hdr.EmbeddingDim)
	}

	// 5. Enforce SemVer 2.0.0 min_galt_version floor immediately on authenticated header.json
	//    (before parsing YAML or running X25519/AES-GCM).
	binVer := strings.TrimSpace(opts.BinaryVersion)
	if binVer == "" {
		binVer = brand.EffectiveVersion()
	}
	var headerWarn string
	if strings.TrimSpace(hdr.MinGaltVersion) != "" {
		w, floorErr := brand.CheckMinGaltVersion(binVer, hdr.MinGaltVersion, opts.AllowPrereleaseFloor)
		if floorErr != nil {
			// Peek manifest metadata only if valid so MinVersionError includes Cartridge name/tag when possible.
			cartName, capTag := filepath.Base(absPath), ""
			if m, mErr := ParseManifest(sec2Raw); mErr == nil {
				cartName, capTag = m.Metadata.Name, m.Metadata.CapabilityTag
			}
			return nil, &MinVersionError{
				CartridgeName: cartName,
				CapabilityTag: capTag,
				MinVersion:    hdr.MinGaltVersion,
				BinaryVersion: binVer,
				Err:           floorErr,
			}
		}
		headerWarn = w
	}

	// 6. Parse authenticated Section 2 plaintext cartridge.yaml and enforce header<->manifest parity.
	manifest, err := ParseManifest(sec2Raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse section 2 cartridge.yaml: %w", ErrInvalidBundle, err)
	}
	if strings.TrimSpace(hdr.MinGaltVersion) != strings.TrimSpace(manifest.Runtime.MinGaltVersion) {
		return nil, fmt.Errorf(
			"%w: header.min_galt_version (%q) does not match cartridge.yaml runtime.min_galt_version (%q)",
			ErrInvalidBundle, hdr.MinGaltVersion, manifest.Runtime.MinGaltVersion,
		)
	}
	if manifest.Runtime.Mode == ModeAdapter {
		return nil, fmt.Errorf("%w: .cartridge.enc v2 forbids runtime.mode=\"adapter\"", ErrInvalidBundle)
	}
	if manifest.Provenance.CleanRoom || manifest.Provenance.Trainable || manifest.Provenance.SourceLicense != provenance.LicenseGaltOpsCommercial {
		return nil, fmt.Errorf(
			"%w: .cartridge.enc requires provenance.source_license=%q, clean_room=false, trainable=false",
			ErrInvalidBundle, provenance.LicenseGaltOpsCommercial,
		)
	}
	if headerWarn != "" && opts.OnWarning != nil {
		opts.OnWarning(fmt.Sprintf("[%s] %s", manifest.Metadata.CapabilityTag, headerWarn))
	}

	sum := sha256.Sum256(raw)
	rep := EncryptedVerifyReport{
		FormatVersion:        hdr.FormatVersion,
		Envelope:             brand.EnvelopeVersionEncV2,
		Name:                 manifest.Metadata.Name,
		Version:              manifest.Metadata.Version,
		CapabilityTag:        manifest.Metadata.CapabilityTag,
		License:              manifest.Metadata.License,
		CleanRoom:            manifest.Provenance.CleanRoom,
		Trainable:            manifest.Provenance.Trainable,
		MinGaltVersion:       hdr.MinGaltVersion,
		SigningKeyID:         hdr.SigningKeyID,
		CustomerKeyID:        hdr.CustomerKeyID,
		BundleSerial:         hdr.BundleSerial,
		EmbeddingModel:       hdr.EmbeddingModel,
		EmbeddingDim:         hdr.EmbeddingDim,
		ArchivePath:          absPath,
		ArchiveSHA256:        hex.EncodeToString(sum[:]),
		ArchiveBytes:         int64(len(raw)),
		VerificationSandbox:  manifest.Verification.Sandbox,
		VerificationCommands: append([]VerificationCommand(nil), manifest.Verification.Commands...),
		PlaintextManifest:    string(sec2Raw),
	}

	return &authenticatedEncryptedFrame{
		absPath:    absPath,
		header:     hdr,
		manifest:   manifest,
		aad:        raw[:aadEnd],
		ciphertext: sec3Cipher,
		report:     rep,
	}, nil
}

func deriveCartridgeCEK(sharedSecret, salt []byte, signingKeyID string, epk32, customerPub32 []byte) ([]byte, error) {
	if len(epk32) != 32 || len(customerPub32) != 32 {
		return nil, errors.New("invalid X25519 public key length for HKDF info binding")
	}
	var infoBuf bytes.Buffer
	infoBuf.Grow(64 + len(signingKeyID) + 64)
	infoBuf.WriteString("galtops-cartridge-v2|")
	infoBuf.WriteString(signingKeyID)
	infoBuf.WriteByte('|')
	infoBuf.Write(epk32)
	infoBuf.WriteByte('|')
	infoBuf.Write(customerPub32)
	return hkdf.Key(sha256.New, sharedSecret, salt, infoBuf.String(), 32)
}

func buildEncryptedAAD(headerJSON, manifestYAML []byte) []byte {
	var aad bytes.Buffer
	aad.Grow(len(EncryptedBundleMagic) + 4 + len(headerJSON) + 4 + len(manifestYAML))
	aad.WriteString(EncryptedBundleMagic)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(headerJSON)))
	aad.Write(lenBuf[:])
	aad.Write(headerJSON)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(manifestYAML)))
	aad.Write(lenBuf[:])
	aad.Write(manifestYAML)
	return aad.Bytes()
}

type innerPayloadEntry struct {
	name string
	data []byte
}

func buildEncryptedInnerTarGz(systemMD string, seeds []SeedRecipe, vecBin []byte, wm WatermarkMetadata) ([]byte, error) {
	var recipesBuf bytes.Buffer
	for _, sr := range seeds {
		clean := sr
		clean.IntentVariants = nil
		line, err := json.Marshal(clean)
		if err != nil {
			return nil, fmt.Errorf("marshal watermarked seed recipe %q: %w", sr.Title, err)
		}
		recipesBuf.Write(line)
		recipesBuf.WriteByte('\n')
	}
	wmBytes, err := json.Marshal(wm)
	if err != nil {
		return nil, fmt.Errorf("marshal watermark.json: %w", err)
	}

	entries := []innerPayloadEntry{
		{name: encInnerSystemFile, data: []byte(systemMD)},
		{name: encInnerWatermarkFile, data: wmBytes},
	}
	if len(seeds) > 0 {
		entries = append(entries, innerPayloadEntry{name: encInnerRecipesFile, data: recipesBuf.Bytes()})
	}
	if len(vecBin) > 0 {
		entries = append(entries, innerPayloadEntry{name: encInnerVectorsFile, data: vecBin})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	var out bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	gzw.Header.ModTime = canonicalBundleModTime
	gzw.Header.OS = gzipOSUnknown

	tw := tar.NewWriter(gzw)
	for _, e := range entries {
		if int64(len(e.data)) > maxEncryptedInnerSingleBytes {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, fmt.Errorf("inner entry %q (%d bytes) exceeds %d-byte limit", e.name, len(e.data), maxEncryptedInnerSingleBytes)
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     e.name,
			Size:     int64(len(e.data)),
			Mode:     0o600,
			ModTime:  canonicalBundleModTime,
			Format:   tar.FormatPAX,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
		if _, err := tw.Write(e.data); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type decryptedInnerAssets struct {
	systemPrompt string
	seeds        []SeedRecipe
	vectors      [][]float32
	watermark    WatermarkMetadata
}

func extractEncryptedInnerTarGzInMemory(comp []byte, manifest *Manifest, header EncryptedHeader) (decryptedInnerAssets, error) {
	gzr, err := gzip.NewReader(bytes.NewReader(comp))
	if err != nil {
		return decryptedInnerAssets{}, fmt.Errorf("%w: invalid inner gzip stream: %v", ErrInvalidBundle, err)
	}
	tr := tar.NewReader(gzr)

	files := make(map[string][]byte, 4)
	var totalBytes int64
	entryCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: read inner tar header: %v", ErrInvalidBundle, err)
		}
		entryCount++
		if entryCount > maxEncryptedInnerEntries {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner tar exceeds %d entries", ErrInvalidBundle, maxEncryptedInnerEntries)
		}
		if hdr.Typeflag != tar.TypeReg {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: non-regular inner tar entry %q (type=%v)", ErrInvalidBundle, hdr.Name, hdr.Typeflag)
		}
		cleanName := strings.TrimSpace(hdr.Name)
		if cleanName == "" || strings.ContainsAny(cleanName, `/\`) || strings.ContainsRune(cleanName, '\x00') || cleanName == "." || cleanName == ".." {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: illegal inner tar entry name %q", ErrInvalidBundle, hdr.Name)
		}
		if _, dup := files[cleanName]; dup {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: duplicate inner tar entry %q", ErrInvalidBundle, cleanName)
		}
		if hdr.Size < 0 || hdr.Size > maxEncryptedInnerSingleBytes {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner entry %q size %d out of bounds", ErrInvalidBundle, cleanName, hdr.Size)
		}
		if totalBytes+hdr.Size > maxEncryptedInnerTotalBytes {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner payload exceeds %d-byte uncompressed cap", ErrInvalidBundle, maxEncryptedInnerTotalBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxEncryptedInnerSingleBytes+1))
		if err != nil {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: read inner entry %q: %v", ErrInvalidBundle, cleanName, err)
		}
		if int64(len(data)) != hdr.Size {
			_ = gzr.Close()
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner entry %q size mismatch", ErrInvalidBundle, cleanName)
		}
		totalBytes += int64(len(data))
		files[cleanName] = data
	}

	// Drain trailing tar zero-padding inside gzip so RFC 1952 CRC32 + ISIZE footer is verified.
	remAllow := maxEncryptedInnerTotalBytes - totalBytes
	if remAllow > maxTrailingTarPadBytes {
		remAllow = maxTrailingTarPadBytes
	}
	trailingN, err := io.Copy(io.Discard, io.LimitReader(gzr, remAllow+1))
	if err != nil || trailingN > remAllow {
		_ = gzr.Close()
		return decryptedInnerAssets{}, fmt.Errorf("%w: inner gzip trailer/CRC invalid", ErrInvalidBundle)
	}
	if err := gzr.Close(); err != nil {
		return decryptedInnerAssets{}, fmt.Errorf("%w: close inner gzip: %v", ErrInvalidBundle, err)
	}

	sysBytes, ok := files[encInnerSystemFile]
	if !ok || strings.TrimSpace(string(sysBytes)) == "" {
		return decryptedInnerAssets{}, fmt.Errorf("%w: missing or empty inner %s", ErrInvalidBundle, encInnerSystemFile)
	}
	wmBytes, ok := files[encInnerWatermarkFile]
	if !ok {
		return decryptedInnerAssets{}, fmt.Errorf("%w: missing inner %s", ErrInvalidBundle, encInnerWatermarkFile)
	}
	var wm WatermarkMetadata
	wmDec := json.NewDecoder(bytes.NewReader(wmBytes))
	wmDec.DisallowUnknownFields()
	if err := wmDec.Decode(&wm); err != nil {
		return decryptedInnerAssets{}, fmt.Errorf("%w: invalid watermark.json: %v", ErrInvalidBundle, err)
	}
	if wm.BundleSerial != header.BundleSerial || wm.CustomerKeyID != header.CustomerKeyID {
		return decryptedInnerAssets{}, fmt.Errorf("%w: watermark serial/customer_key_id mismatch against header", ErrInvalidBundle)
	}

	var seeds []SeedRecipe
	if recBytes, hasRec := files[encInnerRecipesFile]; hasRec && len(bytes.TrimSpace(recBytes)) > 0 {
		seeds, err = parseSeedRecipesReader(bytes.NewReader(recBytes), manifest, false)
		if err != nil {
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner %s: %w", ErrInvalidBundle, encInnerRecipesFile, err)
		}
	}

	var vecs [][]float32
	if vecBytes, hasVec := files[encInnerVectorsFile]; hasVec && len(vecBytes) > 0 {
		if header.EmbeddingDim <= 0 || strings.TrimSpace(header.EmbeddingModel) == "" {
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner %s present without header embedding_model/embedding_dim", ErrInvalidBundle, encInnerVectorsFile)
		}
		vecs, err = decodeFloat32VectorsLE(vecBytes, len(seeds), header.EmbeddingDim)
		if err != nil {
			return decryptedInnerAssets{}, fmt.Errorf("%w: inner %s: %v", ErrInvalidBundle, encInnerVectorsFile, err)
		}
	}

	return decryptedInnerAssets{
		systemPrompt: string(sysBytes),
		seeds:        seeds,
		vectors:      vecs,
		watermark:    wm,
	}, nil
}

func encodeFloat32VectorsLE(vecs [][]float32, dim int) ([]byte, error) {
	if dim <= 0 || dim > 8192 {
		return nil, fmt.Errorf("invalid vector dim %d", dim)
	}
	buf := make([]byte, len(vecs)*dim*4)
	off := 0
	for i, v := range vecs {
		if len(v) != dim {
			return nil, fmt.Errorf("vector %d length %d != dim %d", i, len(v), dim)
		}
		var normSq float64
		for j, elem := range v {
			f := float64(elem)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("vector %d[%d] is NaN or Inf", i, j)
			}
			normSq += f * f
			binary.LittleEndian.PutUint32(buf[off:off+4], math.Float32bits(elem))
			off += 4
		}
		if normSq == 0 {
			return nil, fmt.Errorf("vector %d has zero L2 norm", i)
		}
	}
	return buf, nil
}

func decodeFloat32VectorsLE(raw []byte, count int, dim int) ([][]float32, error) {
	if count <= 0 || dim <= 0 {
		return nil, fmt.Errorf("invalid vector matrix dimensions (%d x %d)", count, dim)
	}
	wantBytes := count * dim * 4
	if len(raw) != wantBytes {
		return nil, fmt.Errorf("byte length %d != expected %d (%d x %d x 4)", len(raw), wantBytes, count, dim)
	}
	out := make([][]float32, count)
	off := 0
	for i := 0; i < count; i++ {
		vec := make([]float32, dim)
		var normSq float64
		for j := 0; j < dim; j++ {
			val := math.Float32frombits(binary.LittleEndian.Uint32(raw[off : off+4]))
			off += 4
			f := float64(val)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("vector %d[%d] is NaN or Inf", i, j)
			}
			normSq += f * f
			vec[j] = val
		}
		if normSq == 0 {
			return nil, fmt.Errorf("vector %d has zero L2 norm", i)
		}
		out[i] = vec
	}
	return out, nil
}

func sortedPubKeyIDs(m map[string]ed25519.PublicKey) []string {
	ids := make([]string, 0, len(m))
	for k := range m {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return ids
}

func decodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
