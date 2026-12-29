package brand

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	// DefaultReleaseSigningKeyID identifies GaltOps' compiled first-party Ed25519
	// Cartridge release verification public key (corresponding private key is strictly
	// offline; never stored in this repository or binary).
	DefaultReleaseSigningKeyID = "galtops-release-2026-01"

	// defaultReleaseSigningPubBase64 is the 32-byte Ed25519 public verification key for galtops-release-2026-01.
	defaultReleaseSigningPubBase64 = "7JqR8mK4xW2vN9pL5tY1cH8fB3dG6sJ0uA4eZ7qX9wM="

	// Ed25519PubTokenPrefix prefixes human-copyable Ed25519 verification public key tokens.
	Ed25519PubTokenPrefix = "galt-ed25519-pub:"
)

// EmbeddedSigningPublicKeys returns a fresh copy of the first-party Ed25519
// release verification public keys compiled directly into the Galt binary.
func EmbeddedSigningPublicKeys() map[string]ed25519.PublicKey {
	raw, err := base64.StdEncoding.DecodeString(defaultReleaseSigningPubBase64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return map[string]ed25519.PublicKey{}
	}
	return map[string]ed25519.PublicKey{
		DefaultReleaseSigningKeyID: ed25519.PublicKey(append([]byte(nil), raw...)),
	}
}

// ParseEd25519PublicKeyToken parses `"galt-ed25519-pub:<key_id>:<base64_32B>"` or `"<key_id>:<base64_32B>"`.
func ParseEd25519PublicKeyToken(token string) (string, ed25519.PublicKey, error) {
	s := strings.TrimSpace(token)
	s = strings.TrimPrefix(s, Ed25519PubTokenPrefix)
	keyID, b64, ok := strings.Cut(s, ":")
	keyID = strings.TrimSpace(keyID)
	b64 = strings.TrimSpace(b64)
	if !ok || keyID == "" || b64 == "" {
		return "", nil, fmt.Errorf("invalid Ed25519 public key token (expected %s<key_id>:<base64>)", Ed25519PubTokenPrefix)
	}
	raw, err := decodeFlexibleBase64(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", nil, fmt.Errorf("invalid Ed25519 public key %q: expected %d bytes", keyID, ed25519.PublicKeySize)
	}
	return keyID, ed25519.PublicKey(raw), nil
}

// EffectiveSigningPublicKeys merges EmbeddedSigningPublicKeys() with any extra
// public keys configured via $GALT_CARTRIDGE_SIGNING_PUBKEYS and explicit extras.
// Built-in release key IDs cannot be overwritten by environment overrides.
func EffectiveSigningPublicKeys(extra map[string]ed25519.PublicKey) (map[string]ed25519.PublicKey, error) {
	out := EmbeddedSigningPublicKeys()
	if envRaw := strings.TrimSpace(os.Getenv(CartridgeSigningPubKeysEnvVar)); envRaw != "" {
		for _, tok := range splitKeyTokens(envRaw) {
			id, pub, err := ParseEd25519PublicKeyToken(tok)
			if err != nil {
				return nil, fmt.Errorf("parse $%s: %w", CartridgeSigningPubKeysEnvVar, err)
			}
			if _, builtin := out[id]; builtin {
				return nil, fmt.Errorf("$%s cannot override embedded signing key id %q", CartridgeSigningPubKeysEnvVar, id)
			}
			out[id] = pub
		}
	}
	for id, pub := range extra {
		trimmedID := strings.TrimSpace(id)
		if trimmedID == "" || len(pub) != ed25519.PublicKeySize {
			continue
		}
		if _, builtin := EmbeddedSigningPublicKeys()[trimmedID]; builtin {
			return nil, fmt.Errorf("extra signing key cannot override embedded signing key id %q", trimmedID)
		}
		out[trimmedID] = ed25519.PublicKey(append([]byte(nil), pub...))
	}
	return out, nil
}

func splitKeyTokens(raw string) []string {
	var out []string
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		out = append(out, t)
	}
	return out
}

func sortedSigningKeyIDs(m map[string]ed25519.PublicKey) []string {
	ids := make([]string, 0, len(m))
	for k := range m {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return ids
}

func decodeFlexibleBase64(s string) ([]byte, error) {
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
