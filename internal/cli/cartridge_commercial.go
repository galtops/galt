package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/providers"
)

const signingPrivKeyEnvVar = "GALT_CARTRIDGE_SIGNING_PRIVKEY"

type keygenJSONOutput struct {
	Mode          string `json:"mode"`
	KeyID         string `json:"key_id"`
	PublicKey     string `json:"public_key"`
	KeyFilePath   string `json:"key_file_path,omitempty"`
	PrivateKeySet bool   `json:"private_key_persisted"`
}

func (a *App) runCartridgeKeygen(args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge keygen", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var outPath, signingKeyID string
	var signingMode, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&outPath, "o", "", "Output 0600 private key file path (default: ~/.config/"+brand.AppName+"/"+brand.DefaultCartridgeKeyFileName+")")
	fs.StringVar(&outPath, "out", "", "Output 0600 private key file path (default: ~/.config/"+brand.AppName+"/"+brand.DefaultCartridgeKeyFileName+")")
	fs.BoolVar(&signingMode, "signing", false, "Generate an Ed25519 Cartridge release signing keypair (vendor/enterprise fulfillment)")
	fs.StringVar(&signingKeyID, "key-id", "galtops-custom-2026", "Signing key identifier when --signing is enabled")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON keygen report (never emits private key material)")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("cartridge keygen", posArgs); err != nil {
		return err
	}

	if signingMode {
		privTok, pubTok, err := cartridge.GenerateEd25519SigningKeyPair(signingKeyID)
		if err != nil {
			return err
		}
		target := strings.TrimSpace(outPath)
		if target == "" {
			return fmt.Errorf("usage: %s cartridge keygen --signing --key-id <id> -o <signing-private.key>", brand.AppName)
		}
		absOut, err := filepath.Abs(target)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
			return err
		}
		content := fmt.Sprintf("# GaltOps Ed25519 Cartridge signing key (key_id=%s)\n# Public token: %s\n%s\n", strings.TrimSpace(signingKeyID), pubTok, privTok)
		if err := os.WriteFile(absOut, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write signing key %q: %w", absOut, err)
		}
		if asJSON {
			enc := json.NewEncoder(a.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(keygenJSONOutput{
				Mode:          "ed25519_signing",
				KeyID:         strings.TrimSpace(signingKeyID),
				PublicKey:     pubTok,
				KeyFilePath:   brand.RedactHomePath(absOut),
				PrivateKeySet: true,
			})
		}
		fmt.Fprintf(a.Stdout, "Generated Ed25519 Cartridge Signing Key %q\n", strings.TrimSpace(signingKeyID))
		fmt.Fprintf(a.Stdout, "  Private Key: %s (0600 — keep offline!)\n", brand.RedactHomePath(absOut))
		fmt.Fprintf(a.Stdout, "  Public Key:  %s\n", pubTok)
		return nil
	}

	kp, err := cartridge.GenerateCustomerX25519Key()
	if err != nil {
		return err
	}
	target := strings.TrimSpace(outPath)
	if target == "" {
		if envKeyFile := strings.TrimSpace(os.Getenv(brand.CartridgeKeyFileEnvVar)); envKeyFile != "" {
			target = envKeyFile
		} else {
			cfgDir, err := resolveConfigDir(g.configDir)
			if err != nil {
				return err
			}
			target = filepath.Join(cfgDir, brand.DefaultCartridgeKeyFileName)
		}
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	if err := cartridge.AppendCustomerKeyFile(absTarget, kp); err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(keygenJSONOutput{
			Mode:          "x25519_customer",
			KeyID:         kp.KeyID,
			PublicKey:     kp.PublicToken(),
			KeyFilePath:   brand.RedactHomePath(absTarget),
			PrivateKeySet: true,
		})
	}

	fmt.Fprintf(a.Stdout, "Generated Customer X25519 Decryption Key (customer_key_id=%s)\n", kp.KeyID)
	fmt.Fprintf(a.Stdout, "  Keyring File: %s (0600; prior rotated keys preserved)\n", brand.RedactHomePath(absTarget))
	fmt.Fprintf(a.Stdout, "  Public Key:   %s\n", kp.PublicToken())
	fmt.Fprintln(a.Stdout, "  Share ONLY the `galt-x25519-pub:...` public key with GaltOps to receive per-customer .cartridge.enc bundles.")
	return nil
}

func parseExtraSigningPubKeyTokens(tokens []string) (map[string]ed25519.PublicKey, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	out := make(map[string]ed25519.PublicKey, len(tokens))
	for _, raw := range tokens {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			id, pub, err := brand.ParseEd25519PublicKeyToken(trimmed)
			if err != nil {
				return nil, err
			}
			out[id] = pub
		}
	}
	return out, nil
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

func (a *App) packEncryptedCartridgeCLI(
	ctx context.Context,
	g globalOpts,
	srcDir string,
	outPath string,
	encryptForPub string,
	signingKeyFile string,
	licenseeID string,
	bundleSerial string,
	wmSecretEnv string,
	embedVectors bool,
	requireEntitlement bool,
	allowPrereleaseFloor bool,
	asJSON bool,
) error {
	var rawPrivToken string
	if strings.TrimSpace(signingKeyFile) != "" {
		rawBytes, err := os.ReadFile(strings.TrimSpace(signingKeyFile))
		if err != nil {
			return fmt.Errorf("read --signing-key-file %q: %w", signingKeyFile, err)
		}
		rawPrivToken = string(rawBytes)
	} else {
		rawPrivToken = strings.TrimSpace(os.Getenv(signingPrivKeyEnvVar))
	}
	if strings.TrimSpace(rawPrivToken) == "" {
		return fmt.Errorf("cartridge pack --encrypt-for requires --signing-key-file <path> or $%s", signingPrivKeyEnvVar)
	}
	sigID, sigPriv, err := cartridge.ParseEd25519PrivateKeyToken(rawPrivToken)
	if err != nil {
		return err
	}

	var wmSecret []byte
	if strings.TrimSpace(wmSecretEnv) != "" {
		val := os.Getenv(strings.TrimSpace(wmSecretEnv))
		if val == "" {
			return fmt.Errorf("cartridge pack: --watermark-secret-env %q resolved empty", wmSecretEnv)
		}
		wmSecret = []byte(val)
	}

	var preVecs [][]float32
	var embedModel string
	var embedDim int
	if embedVectors {
		rtEnv, err := a.openRuntime(ctx, g)
		if err != nil {
			return fmt.Errorf("open runtime for --embed-vectors: %w", err)
		}
		defer rtEnv.store.Close()

		emb, ok := rtEnv.registry.DefaultEmbedder()
		if !ok || emb == nil {
			return errors.New("cartridge pack --embed-vectors: no default embedder configured in providers.yaml")
		}
		srcCart, err := cartridge.LoadWithOptions(srcDir, cartridge.LoadOptions{
			AllowPrereleaseFloor:       allowPrereleaseFloor,
			AllowAuthoringIntentVarKey: true,
		})
		if err != nil {
			return err
		}
		if len(srcCart.SeedRecipes) > 0 {
			// Apply identical deterministic watermark selection before embedding so vectors match watermarked intents.
			_, custKeyID, kErr := cartridge.ParseCustomerX25519PublicKey(encryptForPub)
			if kErr != nil {
				return kErr
			}
			effSerial := strings.TrimSpace(bundleSerial)
			if effSerial == "" {
				return errors.New("cartridge pack --embed-vectors requires explicit --serial <bundle_serial> for deterministic vector alignment")
			}
			effLic := strings.TrimSpace(licenseeID)
			if effLic == "" {
				effLic = "customer:" + custKeyID
			}
			_, wmSeeds, _ := cartridge.ApplyForensicWatermark(
				srcCart.SystemPrompt, srcCart.SeedRecipes, effLic, effSerial, custKeyID, wmSecret, a.now(),
			)
			docs := make([]string, len(wmSeeds))
			for i, sr := range wmSeeds {
				docs[i] = sr.Title + "\n" + sr.Intent + "\n" + sr.SolutionPattern
			}
			vecs, eErr := emb.Embed(ctx, providers.EmbedRequest{
				Inputs:  docs,
				Purpose: providers.EmbedPurposeDocument,
			})
			if eErr != nil {
				return fmt.Errorf("embed commercial recipes: %w", eErr)
			}
			if len(vecs) > 0 {
				preVecs = vecs
				embedModel = rtEnv.registry.Defaults().EmbedModel
				embedDim = len(vecs[0])
			}
		}
	}

	rep, err := cartridge.PackEncryptedBundle(srcDir, outPath, cartridge.PackEncryptedOptions{
		CustomerPublicKey:           encryptForPub,
		SigningKeyID:                sigID,
		SigningPrivateKey:           sigPriv,
		LicenseeID:                  licenseeID,
		BundleSerial:                bundleSerial,
		WatermarkSecret:             wmSecret,
		EmbeddingModel:              embedModel,
		EmbeddingDim:                embedDim,
		PrecomputedVectors:          preVecs,
		RequiresEntitlementManifest: requireEntitlement,
		IssuedAt:                    a.now(),
		AllowPrereleaseFloor:        allowPrereleaseFloor,
		OnWarning:                   a.cartridgeWarningWriter(),
	})
	if err != nil {
		return err
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "Packed Encrypted Commercial Cartridge %q (%s v%s)\n", rep.Name, rep.CapabilityTag, rep.Version)
	fmt.Fprintf(a.Stdout, "  Archive:         %s (%d bytes, envelope=%s)\n", rep.ArchivePath, rep.ArchiveBytes, rep.Envelope)
	fmt.Fprintf(a.Stdout, "  SHA-256:         %s\n", rep.ArchiveSHA256)
	fmt.Fprintf(a.Stdout, "  Signing Key ID:  %s (Ed25519 verify-before-parse)\n", rep.SigningKeyID)
	fmt.Fprintf(a.Stdout, "  Customer Key ID: %s (X25519 + HKDF-SHA256 + AES-256-GCM)\n", rep.CustomerKeyID)
	fmt.Fprintf(a.Stdout, "  Bundle Serial:   %s (forensically watermarked; license=%s trainable=%v)\n",
		rep.BundleSerial, rep.License, rep.Trainable,
	)
	if rep.EmbeddingDim > 0 {
		fmt.Fprintf(a.Stdout, "  Vector Index:    precomputed %s (%d dims)\n", rep.EmbeddingModel, rep.EmbeddingDim)
	}
	fmt.Fprintf(a.Stdout, "  Auditable Gate:  %d plaintext verification command(s) signed in Section 2\n", len(rep.VerificationCommands))
	return nil
}

func (a *App) verifyEncryptedCartridgeCLI(
	bundlePath string,
	extraPubTokens []string,
	allowPrereleaseFloor bool,
	asJSON bool,
) error {
	extraPubs, err := parseExtraSigningPubKeyTokens(extraPubTokens)
	if err != nil {
		return err
	}
	opts := a.cartridgeLoadOptions(allowPrereleaseFloor)
	opts.ExtraSigningPublicKeys = extraPubs

	_, rep, err := cartridge.VerifyEncryptedBundle(bundlePath, opts)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "Verified Commercial Cartridge Bundle %q (%s v%s)\n", rep.Name, rep.CapabilityTag, rep.Version)
	fmt.Fprintf(a.Stdout, "  Archive:         %s (%d bytes, envelope=%s)\n", rep.ArchivePath, rep.ArchiveBytes, rep.Envelope)
	fmt.Fprintf(a.Stdout, "  SHA-256:         %s\n", rep.ArchiveSHA256)
	fmt.Fprintf(a.Stdout, "  Ed25519 Signer:  %s (VERIFIED over raw outer frame before parse)\n", rep.SigningKeyID)
	fmt.Fprintf(a.Stdout, "  Customer Key ID: %s | Serial: %s\n", rep.CustomerKeyID, rep.BundleSerial)
	fmt.Fprintf(a.Stdout, "  Provenance:      license=%s clean_room=%v trainable=%v\n", rep.License, rep.CleanRoom, rep.Trainable)
	if rep.MinGaltVersion != "" {
		fmt.Fprintf(a.Stdout, "  Min Galt Floor:  %s\n", rep.MinGaltVersion)
	}
	if rep.EmbeddingDim > 0 {
		fmt.Fprintf(a.Stdout, "  Precomputed Vec: %s (%d dims)\n", rep.EmbeddingModel, rep.EmbeddingDim)
	}
	sb := rep.VerificationSandbox
	if sb == "" {
		sb = "none"
	}
	fmt.Fprintf(a.Stdout, "  Auditable Plaintext Verification Commands (sandbox=%s, count=%d):\n", sb, len(rep.VerificationCommands))
	if len(rep.VerificationCommands) == 0 {
		fmt.Fprintln(a.Stdout, "    (none declared)")
	}
	for i, cmd := range rep.VerificationCommands {
		fmt.Fprintf(a.Stdout, "    %d. %s (required=%v): %s\n", i+1, cmd.Name, cmd.IsRequired(), strings.Join(cmd.Cmd, " "))
	}
	return nil
}

func (a *App) runCartridgeSync(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" cartridge sync", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var fromFile, registryURL, destDir, keyFile, caCertFile string
	var extraSigningPubs multiStringFlag
	var allowDowngrade, noPrune, allowPrereleaseFloor, asJSON bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&fromFile, "from-file", "", "Offline air-gapped `.galt-sync.tar.gz` entitlement bundle path")
	fs.StringVar(&registryURL, "registry-url", "", "Override GaltOps Registry base URL (default: $"+brand.RegistryURLEnvVar+" or "+brand.DefaultRegistryBaseURL+")")
	fs.StringVar(&destDir, "dest", "", "Destination Cartridges directory (default: ~/.config/"+brand.AppName+"/cartridges)")
	fs.StringVar(&keyFile, "key-file", "", "Optional customer/fleet X25519 private key file override")
	fs.StringVar(&caCertFile, "ca-cert", "", "Optional PEM root CA bundle for enterprise HTTPS proxy TLS verification (default: $GALT_CA_CERT_FILE)")
	fs.Var(&extraSigningPubs, "signing-pubkey", "Optional trusted Ed25519 verification public key (`galt-ed25519-pub:<id>:<base64>`)")
	fs.BoolVar(&allowDowngrade, "allow-downgrade", false, "Permit syncing an EntitlementManifest with lower manifest_seq than previously verified")
	fs.BoolVar(&noPrune, "no-prune", false, "Keep unsubscribed local .cartridge.enc files on disk (still blocked from loading)")
	fs.BoolVar(&allowPrereleaseFloor, "allow-prerelease-floor", false, "Allow prerelease galt binary to sync Cartridges matching its MAJOR.MINOR.PATCH floor")
	fs.BoolVar(&asJSON, "json", false, "Emit structured JSON SyncReport")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("cartridge sync", posArgs); err != nil {
		return err
	}
	if strings.TrimSpace(fromFile) != "" && strings.TrimSpace(registryURL) != "" {
		return errors.New("cartridge sync: --from-file and --registry-url are mutually exclusive")
	}

	cfgDir, err := resolveConfigDir(g.configDir)
	if err != nil {
		return err
	}
	allowHome := strings.TrimSpace(g.configDir) == "" && strings.TrimSpace(os.Getenv(brand.HomeEnvVar)) == ""
	dotEnv, err := loadRuntimeDotEnv(cfgDir, g.envFile, allowHome)
	if err != nil {
		return err
	}
	licKey := providers.ResolveEnv(brand.LicenseKeyEnvVar, dotEnv)
	if strings.TrimSpace(registryURL) == "" {
		registryURL = providers.ResolveEnv(brand.RegistryURLEnvVar, dotEnv)
	}
	if strings.TrimSpace(caCertFile) == "" {
		caCertFile = providers.ResolveEnv(brand.CACertFileEnvVar, dotEnv)
	}

	var tlsCfg *tls.Config
	if trimmedCA := strings.TrimSpace(caCertFile); trimmedCA != "" {
		pemBytes, rErr := os.ReadFile(trimmedCA)
		if rErr != nil {
			return fmt.Errorf("cartridge sync: read --ca-cert %q: %w", trimmedCA, rErr)
		}
		pool, pErr := x509.SystemCertPool()
		if pErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("cartridge sync: parse PEM certificate(s) from %q", trimmedCA)
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}

	extraPubs, err := parseExtraSigningPubKeyTokens(extraSigningPubs)
	if err != nil {
		return err
	}

	rep, err := cartridge.SyncCartridges(ctx, cartridge.SyncOptions{
		ConfigDir:              cfgDir,
		DestCartridgesDir:      destDir,
		CustomerKeyFile:        keyFile,
		FromFile:               fromFile,
		RegistryBaseURL:        registryURL,
		LicenseKey:             licKey,
		AllowDowngrade:         allowDowngrade,
		NoPrune:                noPrune,
		AllowPrereleaseFloor:   allowPrereleaseFloor,
		ExtraSigningPublicKeys: extraPubs,
		TLSClientConfig:        tlsCfg,
		Now:                    a.now(),
		OnWarning:              a.cartridgeWarningWriter(),
	})
	if err != nil {
		return err
	}

	for _, out := range rep.Outcomes {
		if out.Path == "" {
			continue
		}
		switch out.Action {
		case "installed", "updated", "up_to_date":
			_ = registerCartridgeDir(cfgDir, out.Path)
		case "pruned":
			_ = unregisterCartridgeDir(cfgDir, out.Path)
		}
	}

	if asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Fprintf(a.Stdout, "Synced Commercial Entitlements (org=%s principal=%s seq=%d source=%s)\n",
		rep.OrgID, rep.PrincipalKind, rep.ManifestSeq, rep.Source,
	)
	fmt.Fprintf(a.Stdout, "  Customer Key:  %s (auto_created=%v)\n", rep.CustomerKeyID, rep.AutoKeyCreated)
	fmt.Fprintf(a.Stdout, "  Lease Window:  expires=%s | grace_until=%s\n", rep.ExpiresAt, rep.GraceUntil)
	fmt.Fprintf(a.Stdout, "  Allowed Modes: %s\n", strings.Join(rep.AllowedModes, ", "))
	if len(rep.Outcomes) == 0 {
		fmt.Fprintln(a.Stdout, "  Cartridges:    (none active)")
		return nil
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TAG\tACTION\tNAME\tVERSION\tSERIAL")
	for _, out := range rep.Outcomes {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			out.CapabilityTag, out.Action, out.Name, out.Version, out.BundleSerial,
		)
	}
	return tw.Flush()
}
