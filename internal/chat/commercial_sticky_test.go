package chat_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/chat"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
	"github.com/galtops/galt/internal/router"
	"github.com/galtops/galt/internal/store"
)

func TestChatStickyCommercialTaintAcrossTagSwitchUntilClear(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "cfg")
	cartsDir := filepath.Join(cfgDir, "cartridges")
	workDir := filepath.Join(tmp, "work")
	_ = os.MkdirAll(workDir, 0o755)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "qwen3.8:27b",
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": "completed local response"}},
			},
			"usage": map[string]any{"prompt_tokens": 40, "completion_tokens": 20, "total_tokens": 60},
		})
	}))
	defer srv.Close()

	// 1. Create an Apache-2.0 `lang:go` Cartridge with a passing verification command (`trainable=true`).
	goDir := filepath.Join(cartsDir, "lang-go")
	_ = os.MkdirAll(goDir, 0o755)
	_ = os.WriteFile(filepath.Join(goDir, "cartridge.yaml"), []byte("apiVersion: "+brand.CartridgeAPIVersion+"\n"+
		"kind: Cartridge\n"+
		"metadata:\n"+
		"  name: lang-go\n"+
		"  version: 0.1.0\n"+
		"  capability_tag: lang:go\n"+
		"  description: Go specialist\n"+
		"  license: Apache-2.0\n"+
		"runtime:\n"+
		"  mode: soft\n"+
		"  base_socket: qwen3.5-9b-apache2\n"+
		"provenance:\n"+
		"  clean_room: true\n"+
		"  source_license: Apache-2.0\n"+
		"  trainable: true\n"+
		"prompt:\n"+
		"  system_file: system.md\n"+
		"verification:\n"+
		"  sandbox: none\n"+
		"  commands:\n"+
		"    - name: pass-check\n"+
		"      cmd: [\"python3\", \"-c\", \"pass\"]\n"), 0o644)
	_ = os.WriteFile(filepath.Join(goDir, "system.md"), []byte("Go clean-room specialist.\n"), 0o644)

	// 2. Pack an encrypted commercial `.cartridge.enc` (`pro:operator-migrations`) into the same cartridges directory.
	proSrc := filepath.Join(tmp, "pro-src")
	_ = os.MkdirAll(proSrc, 0o755)
	_ = os.WriteFile(filepath.Join(proSrc, "cartridge.yaml"), []byte("apiVersion: "+brand.CartridgeAPIVersion+"\n"+
		"kind: Cartridge\n"+
		"metadata:\n"+
		"  name: pro-operator-migrations\n"+
		"  version: 0.2.0\n"+
		"  capability_tag: pro:operator-migrations\n"+
		"  description: Pro migration pack\n"+
		"  license: GaltOps-Commercial\n"+
		"runtime:\n"+
		"  mode: soft\n"+
		"  base_socket: qwen3.5-9b-apache2\n"+
		"provenance:\n"+
		"  clean_room: false\n"+
		"  source_license: GaltOps-Commercial\n"+
		"  trainable: false\n"+
		"prompt:\n"+
		"  system_file: system.md\n"), 0o644)
	_ = os.WriteFile(filepath.Join(proSrc, "system.md"), []byte("Commercial migration rules.\n"), 0o644)

	privTok, pubTok, _ := cartridge.GenerateEd25519SigningKeyPair("galtops-chat-test")
	sigID, sigPriv, _ := cartridge.ParseEd25519PrivateKeyToken(privTok)
	_, sigPub, _ := brand.ParseEd25519PublicKeyToken(pubTok)
	extraPubs := map[string]ed25519.PublicKey{sigID: sigPub}

	custKP, _ := cartridge.GenerateCustomerX25519Key()
	_ = cartridge.AppendCustomerKeyFile(filepath.Join(cfgDir, "cartridge.key"), custKP)
	if _, err := cartridge.PackEncryptedBundle(proSrc, filepath.Join(cartsDir, "pro-operator-migrations.cartridge.enc"), cartridge.PackEncryptedOptions{
		CustomerPublicKey: custKP.PublicToken(),
		SigningKeyID:      sigID,
		SigningPrivateKey: sigPriv,
		BundleSerial:      "galt-2026-chat777",
	}); err != nil {
		t.Fatalf("PackEncryptedBundle: %v", err)
	}

	st, err := store.Open(ctx, store.Config{Path: filepath.Join(cfgDir, "store.db"), EmbedDim: 4})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	_ = st.UpsertProvider(ctx, store.ProviderRecord{
		ID:       "insightforge_local",
		Kind:     provenance.KindLocal,
		TOSClass: provenance.TOSOpenPermissive,
		Enabled:  true,
	})
	fileCfg, _ := providers.ParseConfig([]byte(`
version: 1
defaults:
  primary_local: insightforge_local
  embed_provider: insightforge_local
  embed_model: nomic-embed-text
  embed_dim: 4
providers:
  - id: insightforge_local
    kind: local
    tos_class: open_permissive
    enabled: true
    base_url: ` + srv.URL + `/v1
    default_model: qwen3.8:27b
`))
	reg, _ := providers.NewRegistry(fileCfg, providers.RegistryOptions{HTTPClient: srv.Client()})

	rt, err := router.New(router.Config{
		Store:                  st,
		Registry:               reg,
		CartridgeDirs:          []string{cartsDir},
		ConfigDir:              cfgDir,
		ExtraSigningPublicKeys: extraPubs,
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}

	// Drive 3 turns in one chat session:
	//   Turn 1: on `pro:operator-migrations` -> GaltOps-Commercial (trainable=false)
	//   Switch `/tag lang:go` WITHOUT `/clear` -> Turn 2 MUST STAY GaltOps-Commercial (trainable=false)!
	//   Run `/clear` -> Turn 3 on `lang:go` MUST RESET to clean-room Apache-2.0 (trainable=true)!
	script := strings.Join([]string{
		"Plan CNPG operator handoff",
		"/tag lang:go",
		"Write helper after commercial turn without clear",
		"/clear",
		"Write independent clean-room Go helper after clear",
		"/exit",
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	sess, err := chat.New(chat.Config{
		Router:          rt,
		Stdin:           strings.NewReader(script),
		Stdout:          &stdout,
		Stderr:          &stderr,
		WorkDir:         workDir,
		InitialTag:      "pro:operator-migrations",
		RunVerification: true,
		SkipEmbedding:   true,
	})
	if err != nil {
		t.Fatalf("chat.New: %v", err)
	}
	if _, err := sess.Run(ctx); err != nil {
		t.Fatalf("sess.Run: %v\nstderr=%s", err, stderr.String())
	}

	// Only Turn 3 (after /clear on Apache-2.0 lang:go) may appear in clean-room training exports!
	cleanExecs, err := st.ListCleanRoomTrainingExecutions(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListCleanRoomTrainingExecutions: %v", err)
	}
	if len(cleanExecs) != 1 || !strings.Contains(cleanExecs[0].PromptText, "after clear") {
		t.Fatalf("expected ONLY post-/clear Apache-2.0 turn in training export, got %d: %+v\nstderr=%s",
			len(cleanExecs), cleanExecs, stderr.String())
	}
}
