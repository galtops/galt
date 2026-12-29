package providers

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/provenance"
)

const maxCACertBytes = 1 << 20 // 1 MiB ceiling for custom Root CA bundles

// CustomCAOptions configures optional custom X.509 Root CA trust and optional
// ASN.1 DER SHA-256 certificate pinning for HTTPS /v1, /v1/tokenizer, and /mcp
// endpoints (such as private-VPC GaltForge appliances running Caddy's internal CA
// or enterprise self-hosted gateways).
type CustomCAOptions struct {
	// ExplicitFile indicates CACertFile came from an explicit YAML/JSON config
	// field (ca_cert_file) rather than environment discovery, so a missing file
	// must fail closed without falling back to base64 environment variables.
	ExplicitFile bool
	CACertFile   string
	CACertB64    string
	CACertSHA256 string
}

// Configured reports whether custom CA certificate material was supplied.
func (o CustomCAOptions) Configured() bool {
	return strings.TrimSpace(o.CACertFile) != "" || strings.TrimSpace(o.CACertB64) != ""
}

// ResolveGenericCAOptions resolves explicit ca_cert_file config or generic
// GALT_CA_CERT_{FILE,B64,SHA256} environment variables.
func ResolveGenericCAOptions(explicitFile string, dotEnv map[string]string) CustomCAOptions {
	return ResolveCompanionCAOptions(explicitFile, false, dotEnv)
}

// ResolveCompanionCAOptions resolves custom Root CA material in strict tier order:
//  1. Explicit YAML/JSON ca_cert_file (fails closed if missing; does not apply unrelated env SHA-256 pins)
//  2. Generic GALT_CA_CERT_{FILE,B64,SHA256}
//  3. When allowCompanionEnv is true: GALTFORGE_CA_CERT_{FILE,B64,SHA256} (written by
//     `pair-client.sh --include-ca-cert`), with backward-compatible INSIGHTFORGE_CA_CERT_* fallback.
func ResolveCompanionCAOptions(explicitFile string, allowCompanionEnv bool, dotEnv map[string]string) CustomCAOptions {
	if trimmed := strings.TrimSpace(explicitFile); trimmed != "" {
		return CustomCAOptions{
			ExplicitFile: true,
			CACertFile:   expandHomePath(trimmed),
		}
	}

	appPrefix := strings.ToUpper(strings.TrimSpace(brand.AppName))
	if appPrefix == "" {
		appPrefix = "GALT"
	}
	genericFile := strings.TrimSpace(ResolveEnv(appPrefix+"_CA_CERT_FILE", dotEnv))
	genericB64 := strings.TrimSpace(ResolveEnv(appPrefix+"_CA_CERT_B64", dotEnv))
	if genericFile != "" || genericB64 != "" {
		return CustomCAOptions{
			CACertFile:   expandHomePath(genericFile),
			CACertB64:    genericB64,
			CACertSHA256: strings.TrimSpace(ResolveEnv(appPrefix+"_CA_CERT_SHA256", dotEnv)),
		}
	}

	if allowCompanionEnv {
		for _, prefix := range []string{"GALTFORGE", "INSIGHTFORGE"} {
			cFile := strings.TrimSpace(ResolveEnv(prefix+"_CA_CERT_FILE", dotEnv))
			cB64 := strings.TrimSpace(ResolveEnv(prefix+"_CA_CERT_B64", dotEnv))
			if cFile != "" || cB64 != "" {
				return CustomCAOptions{
					CACertFile:   expandHomePath(cFile),
					CACertB64:    cB64,
					CACertSHA256: strings.TrimSpace(ResolveEnv(prefix+"_CA_CERT_SHA256", dotEnv)),
				}
			}
		}
	}

	return CustomCAOptions{}
}

// ResolveProviderCAOptions resolves custom Root CA trust for a ProviderSpec.
func ResolveProviderCAOptions(spec ProviderSpec, dotEnv map[string]string) CustomCAOptions {
	allowCompanion := false
	if spec.Kind == provenance.KindLocal {
		eff := spec.EffectiveBackend()
		upperKeyEnv := strings.ToUpper(strings.TrimSpace(spec.APIKeyEnv))
		if eff == BackendGaltForge || eff == BackendInsightForge ||
			strings.Contains(upperKeyEnv, "GALTFORGE") ||
			strings.Contains(upperKeyEnv, "INSIGHTFORGE") ||
			URLSharesHostWithCompanionEnv(spec.BaseURL, dotEnv) {
			allowCompanion = true
		}
	}
	return ResolveCompanionCAOptions(spec.CACertFile, allowCompanion, dotEnv)
}

// URLSharesHostWithCompanionEnv reports whether targetURL shares scheme+host
// with any configured GALTFORGE_* or INSIGHTFORGE_* companion URL in env/dotEnv.
func URLSharesHostWithCompanionEnv(targetURL string, dotEnv map[string]string) bool {
	targetOrigin := normalizedURLOrigin(targetURL)
	if targetOrigin == "" {
		return false
	}
	for _, envKey := range []string{
		"GALTFORGE_BASE_URL",
		"GALTFORGE_URL",
		"GALTFORGE_MCP_URL",
		"INSIGHTFORGE_BASE_URL",
		"INSIGHTFORGE_URL",
		"INSIGHTFORGE_MCP_URL",
	} {
		if cand := normalizedURLOrigin(ResolveEnv(envKey, dotEnv)); cand != "" && cand == targetOrigin {
			return true
		}
	}
	return false
}

func normalizedURLOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func expandHomePath(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			if trimmed == "~" {
				return home
			}
			return filepath.Join(home, trimmed[2:])
		}
	}
	return trimmed
}

// BuildRootCAPool loads X.509 certificate(s) from opts (supporting PEM or DER
// files and base64-encoded PEM/DER strings), enforces optional ASN.1 DER
// SHA-256 certificate pinning, and appends them onto x509.SystemCertPool().
// TLS verification remains strictly enabled (InsecureSkipVerify is never set).
func BuildRootCAPool(opts CustomCAOptions) (*x509.CertPool, error) {
	if !opts.Configured() {
		return nil, nil
	}

	rawBytes, sourceDesc, err := loadRawCABytes(opts)
	if err != nil {
		return nil, err
	}

	certs, err := parseCACertificates(rawBytes, sourceDesc)
	if err != nil {
		return nil, err
	}

	if wantPin := strings.TrimSpace(opts.CACertSHA256); wantPin != "" {
		normPin := strings.ToLower(strings.TrimPrefix(wantPin, "sha256:"))
		if len(normPin) != sha256.Size*2 {
			return nil, fmt.Errorf("tls ca: invalid sha256 pin %q (expected 64 hex characters)", wantPin)
		}
		if _, err := hex.DecodeString(normPin); err != nil {
			return nil, fmt.Errorf("tls ca: invalid sha256 pin %q: %w", wantPin, err)
		}
		matched := false
		var firstGot string
		for _, cert := range certs {
			sum := sha256.Sum256(cert.Raw)
			gotHex := hex.EncodeToString(sum[:])
			if firstGot == "" {
				firstGot = gotHex
			}
			if gotHex == normPin {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("tls ca: certificate sha256 pin mismatch for %s (got %s, want %s)", sourceDesc, firstGot, normPin)
		}
	}

	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool, nil
}

// WrapHTTPClientWithCA returns an *http.Client trusting the custom Root CA in
// opts alongside the host system trust store. When opts is unconfigured, base
// is returned unchanged (or a new client with defaultTimeout is allocated).
func WrapHTTPClientWithCA(base *http.Client, defaultTimeout time.Duration, opts CustomCAOptions) (*http.Client, error) {
	if !opts.Configured() {
		if base != nil {
			return base, nil
		}
		return &http.Client{Timeout: defaultTimeout}, nil
	}

	pool, err := BuildRootCAPool(opts)
	if err != nil {
		return nil, err
	}

	if base != nil {
		var trClone *http.Transport
		if base.Transport != nil {
			tr, ok := base.Transport.(*http.Transport)
			if !ok {
				// Preserve custom unit-test RoundTrippers while still validating CA material above.
				return base, nil
			}
			trClone = tr.Clone()
		} else {
			trClone = cloneDefaultHTTPTransport()
		}
		applyRootCAPoolToTransport(trClone, pool)
		hc := *base
		if hc.Timeout == 0 && defaultTimeout > 0 {
			hc.Timeout = defaultTimeout
		}
		hc.Transport = trClone
		return &hc, nil
	}

	trClone := cloneDefaultHTTPTransport()
	applyRootCAPoolToTransport(trClone, pool)
	return &http.Client{
		Timeout:   defaultTimeout,
		Transport: trClone,
	}, nil
}

func cloneDefaultHTTPTransport() *http.Transport {
	if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		return def.Clone()
	}
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func applyRootCAPoolToTransport(tr *http.Transport, pool *x509.CertPool) {
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	} else {
		tr.TLSClientConfig = &tls.Config{}
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
	}
	tr.TLSClientConfig.RootCAs = pool
}

func loadRawCABytes(opts CustomCAOptions) ([]byte, string, error) {
	filePath := strings.TrimSpace(opts.CACertFile)
	b64Val := strings.TrimSpace(opts.CACertB64)

	if filePath != "" {
		raw, err := readBoundedCAFile(filePath)
		if err == nil {
			return raw, filePath, nil
		}
		if !opts.ExplicitFile && errors.Is(err, os.ErrNotExist) && b64Val != "" {
			// Support remote pairing where .env was copied from an appliance host
			// and carries inline GALTFORGE_CA_CERT_B64 without the remote file path.
		} else {
			return nil, "", fmt.Errorf("tls ca: read certificate file %q: %w", filePath, err)
		}
	}

	if b64Val == "" {
		return nil, "", errors.New("tls ca: empty certificate configuration")
	}
	decoded, err := decodeFlexibleBase64(b64Val)
	if err != nil {
		return nil, "", fmt.Errorf("tls ca: decode base64 certificate: %w", err)
	}
	if len(decoded) > maxCACertBytes {
		return nil, "", fmt.Errorf("tls ca: decoded base64 certificate exceeds %d bytes", maxCACertBytes)
	}
	return decoded, "base64-env", nil
}

func readBoundedCAFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxCACertBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCACertBytes {
		return nil, fmt.Errorf("file exceeds %d-byte limit", maxCACertBytes)
	}
	return raw, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, s)
	if clean == "" {
		return nil, errors.New("empty base64 string")
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if out, err := enc.DecodeString(clean); err == nil {
			return out, nil
		}
	}
	return nil, errors.New("invalid base64 encoding")
}

func parseCACertificates(raw []byte, sourceDesc string) ([]*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("tls ca: %s is empty", sourceDesc)
	}

	if bytes.Contains(trimmed, []byte("-----BEGIN")) {
		var certs []*x509.Certificate
		rest := trimmed
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				if len(certs) == 0 {
					return nil, fmt.Errorf("tls ca: %s contains malformed PEM block", sourceDesc)
				}
				break
			}
			if block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("tls ca: %s contains unexpected PEM block %q (expected CERTIFICATE)", sourceDesc, block.Type)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("tls ca: parse X.509 certificate in %s: %w", sourceDesc, err)
			}
			certs = append(certs, cert)
			rest = bytes.TrimSpace(rest)
		}
		if len(certs) == 0 {
			return nil, fmt.Errorf("tls ca: no CERTIFICATE PEM block found in %s", sourceDesc)
		}
		return certs, nil
	}

	certs, err := x509.ParseCertificates(trimmed)
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("tls ca: parse X.509 DER certificate in %s: %w", sourceDesc, err)
	}
	return certs, nil
}
