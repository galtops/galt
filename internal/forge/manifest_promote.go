package forge

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/cartridge"
	"github.com/galtops/galt/internal/store"
)

const maxManifestBytes = 16 << 20

// PromoteManifestToAdapter upgrades a Cartridge's cartridge.yaml manifest to
// `runtime.mode: adapter` with `runtime.adapter_gguf: <adapterRelPath>` and
// stamps `eval.metrics` from the passing promotion benchmark run.
//
// Comment-preserving AST surgery:
// Rather than round-tripping through struct yaml.Marshal (which strips human
// YAML comments, reorders fields, and expands inline flow sequences such as
// `cmd: ["gofmt", "-l", "."]`), PromoteManifestToAdapter mutates only the
// target scalar yaml.Node children under `runtime` and `eval.metrics`, verifies
// the rendered bytes against cartridge.ParseManifest, and commits via an atomic
// sibling temp-file rename.
func PromoteManifestToAdapter(manifestPath string, adapterRelPath string, run store.EvalRunRecord) error {
	cleanPath := strings.TrimSpace(manifestPath)
	if cleanPath == "" {
		return errors.New("forge: manifestPath is required")
	}

	normalizedAdapterRel, err := validateRelativeAdapterManifestPath(adapterRelPath)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: refusing to overwrite symlinked manifest %q", cartridge.ErrPathEscapesCartridge, cleanPath)
		}
		return fmt.Errorf("open cartridge manifest %q: %w", cleanPath, err)
	}
	lfi, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return fmt.Errorf("stat cartridge manifest %q: %w", cleanPath, statErr)
	}
	if !lfi.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("forge: manifest %q is not a regular file", cleanPath)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	_ = f.Close()
	if readErr != nil {
		return fmt.Errorf("read cartridge manifest %q: %w", cleanPath, readErr)
	}
	if int64(len(raw)) > maxManifestBytes {
		return fmt.Errorf("forge: manifest %q exceeds %d MiB cap", cleanPath, maxManifestBytes>>20)
	}

	perm := lfi.Mode().Perm()
	if perm == 0 {
		perm = 0o644
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse manifest yaml AST %q: %w", cleanPath, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("forge: manifest %q root must be a single YAML mapping document", cleanPath)
	}

	root := doc.Content[0]
	runtimeMap, err := ensureMappingChildNode(root, "runtime")
	if err != nil {
		return fmt.Errorf("manifest %q: %w", cleanPath, err)
	}
	upsertStringScalarNode(runtimeMap, "mode", cartridge.ModeAdapter)
	upsertStringScalarNode(runtimeMap, "adapter_gguf", normalizedAdapterRel)

	evalMap, err := ensureMappingChildNode(root, "eval")
	if err != nil {
		return fmt.Errorf("manifest %q: %w", cleanPath, err)
	}
	metricsMap, err := ensureMappingChildNode(evalMap, "metrics")
	if err != nil {
		return fmt.Errorf("manifest %q eval: %w", cleanPath, err)
	}

	if run.CompareBaseline {
		upsertFloatScalarNode(metricsMap, "baseline_pass_rate", run.BaselinePassRate)
		upsertFloatScalarNode(metricsMap, "cartridge_pass_rate", run.CartridgePassRate)
		upsertFloatScalarNode(metricsMap, "avg_tokens_saved_pct", run.AvgTokensSavedPct)
	} else {
		upsertFloatScalarNode(metricsMap, "cartridge_pass_rate", run.CartridgePassRate)
	}

	var outBuf bytes.Buffer
	enc := yaml.NewEncoder(&outBuf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return fmt.Errorf("encode promoted manifest yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("close yaml encoder: %w", err)
	}

	outBytes := outBuf.Bytes()
	parsed, err := cartridge.ParseManifest(outBytes)
	if err != nil {
		return fmt.Errorf("validate promoted manifest before write: %w", err)
	}
	if parsed.Runtime.Mode != cartridge.ModeAdapter || parsed.Runtime.AdapterGGUF != normalizedAdapterRel {
		return fmt.Errorf(
			"validate promoted manifest: unexpected runtime state mode=%q adapter_gguf=%q",
			parsed.Runtime.Mode, parsed.Runtime.AdapterGGUF,
		)
	}

	return writeManifestAtomic(cleanPath, outBytes, perm)
}

func validateRelativeAdapterManifestPath(rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", errors.New("forge: adapter relative path is required")
	}
	if strings.ContainsRune(trimmed, '\x00') ||
		filepath.IsAbs(trimmed) ||
		strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: invalid adapter_gguf path %q", cartridge.ErrPathEscapesCartridge, rel)
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(trimmed)))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: adapter_gguf path %q escapes cartridge directory", cartridge.ErrPathEscapesCartridge, rel)
	}
	return cleaned, nil
}

func ensureMappingChildNode(parent *yaml.Node, key string) (*yaml.Node, error) {
	if parent == nil || parent.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected YAML mapping node when looking up %q", key)
	}

	for i := 0; i+1 < len(parent.Content); i += 2 {
		kNode := parent.Content[i]
		vNode := parent.Content[i+1]
		if kNode.Value != key {
			continue
		}
		if vNode.Kind == yaml.MappingNode {
			return vNode, nil
		}
		if vNode.Kind == yaml.ScalarNode && (vNode.Tag == "!!null" || vNode.Value == "" || vNode.Value == "null") {
			vNode.Kind = yaml.MappingNode
			vNode.Tag = "!!map"
			vNode.Value = ""
			vNode.Style = 0
			vNode.Content = nil
			return vNode, nil
		}
		return nil, fmt.Errorf("field %q is kind %v, expected mapping", key, vNode.Kind)
	}

	keyNode := &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: key,
	}
	valNode := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
	}
	parent.Content = append(parent.Content, keyNode, valNode)
	return valNode, nil
}

func upsertStringScalarNode(mapNode *yaml.Node, key, val string) {
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			vNode := mapNode.Content[i+1]
			vNode.Kind = yaml.ScalarNode
			vNode.Tag = "!!str"
			vNode.Value = val
			vNode.Style = 0
			vNode.Content = nil
			return
		}
	}

	mapNode.Content = append(mapNode.Content,
		&yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: key,
		},
		&yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: val,
		},
	)
}

func upsertFloatScalarNode(mapNode *yaml.Node, key string, val float64) {
	formatted := formatPromotedMetricFloat(val)
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			vNode := mapNode.Content[i+1]
			vNode.Kind = yaml.ScalarNode
			vNode.Tag = "!!float"
			vNode.Value = formatted
			vNode.Style = 0
			vNode.Content = nil
			return
		}
	}

	mapNode.Content = append(mapNode.Content,
		&yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: key,
		},
		&yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!float",
			Value: formatted,
		},
	)
}

func formatPromotedMetricFloat(val float64) string {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return "0.0"
	}
	rounded := math.Round(val*10000.0) / 10000.0
	if rounded == 0 {
		return "0.0"
	}
	s := strconv.FormatFloat(rounded, 'f', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return s
}

func writeManifestAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmpFile, err := os.CreateTemp(dir, ".cartridge.yaml.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp manifest in %q: %w", dir, err)
	}
	tmpName := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp manifest: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("fsync temp manifest: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp manifest: %w", err)
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return fmt.Errorf("chmod temp manifest: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("atomic rename temp manifest to %q: %w", targetPath, err)
	}
	cleanupTmp = false
	return nil
}
