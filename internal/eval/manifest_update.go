package eval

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

// UpdateManifestEvalMetrics updates `eval.metrics` inside cartridge.yaml
// in-place using gopkg.in/yaml.v3's yaml.Node AST rather than struct
// re-marshaling, then atomically replaces manifestPath via a sibling temp file
// and os.Rename.
//
// Go mentorship note — Why yaml.Node AST Editing Instead of Struct Marshal:
// Unmarshaling cartridge.yaml into cartridge.Manifest and calling yaml.Marshal
// would strip human-authored YAML comments (HeadComment, LineComment,
// FootComment), rewrite flow-style command arrays (`cmd: ["gofmt", "-l", "."]`)
// into multi-line block sequences, and emit zero-value fields omitted in the
// original file. Mutating only the target scalar yaml.Node children under
// `eval.metrics` preserves comments, flow/block styles, and exact key ordering,
// while a pre-commit cartridge.ParseManifest check guarantees we never persist
// schema-invalid YAML.
func UpdateManifestEvalMetrics(manifestPath string, run store.EvalRunRecord) error {
	cleanPath := strings.TrimSpace(manifestPath)
	if cleanPath == "" {
		return errors.New("eval: manifestPath is required")
	}

	f, err := os.OpenFile(cleanPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: refusing to overwrite symlinked manifest %q", ErrPathEscape, cleanPath)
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
		return fmt.Errorf("eval: manifest %q is not a regular file", cleanPath)
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, maxSuiteFileBytes+1))
	_ = f.Close()
	if readErr != nil {
		return fmt.Errorf("read cartridge manifest %q: %w", cleanPath, readErr)
	}
	if int64(len(raw)) > maxSuiteFileBytes {
		return fmt.Errorf("eval: manifest %q exceeds %d MiB cap", cleanPath, maxSuiteFileBytes>>20)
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
		return fmt.Errorf("eval: manifest %q root must be a single YAML mapping document", cleanPath)
	}

	root := doc.Content[0]
	evalMap, err := ensureChildMappingNode(root, "eval")
	if err != nil {
		return fmt.Errorf("manifest %q: %w", cleanPath, err)
	}
	metricsMap, err := ensureChildMappingNode(evalMap, "metrics")
	if err != nil {
		return fmt.Errorf("manifest %q eval: %w", cleanPath, err)
	}

	// If inserting into an empty metrics mapping when CompareBaseline is true,
	// follow the canonical key order used in shipped Cartridge manifests:
	// baseline_pass_rate -> cartridge_pass_rate -> avg_tokens_saved_pct.
	// If keys already exist in metricsMap, upsertFloatMetricNode mutates their
	// value nodes in-place without altering existing key order or comments.
	if run.CompareBaseline {
		upsertFloatMetricNode(metricsMap, "baseline_pass_rate", run.BaselinePassRate)
		upsertFloatMetricNode(metricsMap, "cartridge_pass_rate", run.CartridgePassRate)
		upsertFloatMetricNode(metricsMap, "avg_tokens_saved_pct", run.AvgTokensSavedPct)
	} else {
		upsertFloatMetricNode(metricsMap, "cartridge_pass_rate", run.CartridgePassRate)
	}

	var outBuf bytes.Buffer
	enc := yaml.NewEncoder(&outBuf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return fmt.Errorf("encode updated manifest yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("close yaml encoder: %w", err)
	}

	outBytes := outBuf.Bytes()
	// Pre-flight schema & ADR-001 validation before touching disk.
	if _, err := cartridge.ParseManifest(outBytes); err != nil {
		return fmt.Errorf("validate updated manifest before write: %w", err)
	}

	return writeFileAtomic(cleanPath, outBytes, perm)
}

func ensureChildMappingNode(parent *yaml.Node, key string) (*yaml.Node, error) {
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
		// An empty YAML key (e.g. `metrics:` with no children or `metrics: null`)
		// unmarshals as a !!null ScalarNode; promote it to an empty MappingNode
		// while preserving any attached comments.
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

func upsertFloatMetricNode(mapNode *yaml.Node, key string, val float64) {
	formatted := formatMetricFloat(val)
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

func formatMetricFloat(val float64) string {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		return "0.0"
	}
	rounded := math.Round(val*10000.0) / 10000.0
	if rounded == 0 {
		// Avoid "-0.0" on tiny negative floating-point residuals.
		return "0.0"
	}
	s := strconv.FormatFloat(rounded, 'f', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return s
}

func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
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
