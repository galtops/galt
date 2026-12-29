package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/policy"
	"github.com/galtops/galt/internal/provenance"
	"github.com/galtops/galt/internal/providers"
)

type detectedModelRow struct {
	providerID     string
	model          string
	effectiveCtx   int
	nativeCtx      int
	dualGPUCtx     int
	dualGPUActive  bool
	source         string
	recommendedCap int
	trainable      bool
	license        string
	probeErr       error
}

// runProvidersDetectContext probes live HTTP inference providers (InsightForge,
// Ollama, vLLM, SGLang, llama-server, LM Studio, OpenRouter) to discover each
// configured model's effective context window, computes the recommended
// compaction token ceiling under policy.yaml, and optionally writes the
// discovered model_context_windows into providers.yaml (--write) while
// preserving YAML comments.
func (a *App) runProvidersDetectContext(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet(brand.AppName+" providers detect-context", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	var g globalOpts
	var filterProvider, filterModel string
	var writeConfigs, probeAllModels bool
	bindGlobalFlags(fs, &g)
	fs.StringVar(&filterProvider, "provider", "", "Optional provider ID to probe (defaults to all enabled HTTP providers)")
	fs.StringVar(&filterModel, "model", "", "Optional specific model tag to probe")
	fs.BoolVar(&probeAllModels, "all-models", false, "Also probe every model returned by GET /v1/models on local servers")
	fs.BoolVar(&writeConfigs, "write", false, "Persist detected model_context_windows into providers.yaml (preserving comments)")

	posArgs, err := parseInterspersedFlags(fs, args)
	if err != nil {
		return err
	}
	if err := rejectUnexpectedPositionalArgs("providers detect-context", posArgs); err != nil {
		return err
	}

	rtEnv, err := a.openRuntime(ctx, g)
	if err != nil {
		return err
	}
	defer rtEnv.store.Close()

	compCfg := policy.Default().Compaction
	licPol := provenance.Policy{}
	if rtEnv.policy != nil {
		compCfg = rtEnv.policy.Compaction
		licPol = rtEnv.policy.Provenance
	}

	specs := rtEnv.registry.Specs()
	var rows []detectedModelRow
	detectedByProv := make(map[string]map[string]int)

	for _, spec := range specs {
		if filterProvider != "" && !strings.EqualFold(spec.ID, strings.TrimSpace(filterProvider)) {
			continue
		}
		if !spec.Enabled && filterProvider == "" {
			continue
		}
		if provenance.IsCLIDelegateKind(spec.Kind) {
			continue
		}
		detector, ok := rtEnv.registry.ContextDetector(spec.ID)
		if !ok || detector == nil {
			continue
		}

		modelsToProbe := collectCandidateModelsForProbe(ctx, rtEnv, spec, filterModel, probeAllModels)
		for _, m := range modelsToProbe {
			info, dErr := detector.DetectModelContext(ctx, m)
			recCap := policy.RecommendCompactionBudget(info.EffectiveContextTokens, compCfg)
			if spec.CompactionBudgetTokens > 0 {
				recCap = spec.CompactionBudgetTokens
			}

			lic := provenance.LicenseProprietaryNoTrain
			trainable := false
			if spec.TOSClass == provenance.TOSOpenPermissive {
				resolvedName := m
				if strings.TrimSpace(info.ResolvedModel) != "" {
					resolvedName = info.ResolvedModel
				}
				lic, trainable = provenance.ClassifyOpenWeightModelWithPolicy(resolvedName, licPol)
			}

			rows = append(rows, detectedModelRow{
				providerID:     spec.ID,
				model:          m,
				effectiveCtx:   info.EffectiveContextTokens,
				nativeCtx:      info.NativeContextTokens,
				dualGPUCtx:     info.DualGPUContextTokens,
				dualGPUActive:  info.DualGPUActive,
				source:         info.Source,
				recommendedCap: recCap,
				trainable:      trainable,
				license:        lic,
				probeErr:       dErr,
			})
			if dErr == nil && info.EffectiveContextTokens > 0 {
				if detectedByProv[spec.ID] == nil {
					detectedByProv[spec.ID] = make(map[string]int)
				}
				detectedByProv[spec.ID][m] = info.EffectiveContextTokens
			}
		}
	}

	if len(rows) == 0 {
		return errors.New("no enabled HTTP providers/models matched for context detection")
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PROVIDER\tMODEL\tEFFECTIVE_CTX\tNATIVE_CTX\tCOMPACTION_BUDGET\tTRAINABLE\tSOURCE")
	for _, r := range rows {
		if r.probeErr != nil {
			fmt.Fprintf(tw, "%s\t%s\t-\t-\t%d (fallback)\t%t (%s)\terror: %v\n",
				r.providerID, r.model, r.recommendedCap, r.trainable, r.license, r.probeErr,
			)
			continue
		}
		effLabel := strconv.Itoa(r.effectiveCtx)
		if r.dualGPUActive {
			effLabel += " (dual-GPU)"
		} else if r.dualGPUCtx > r.effectiveCtx {
			effLabel += fmt.Sprintf(" (dual=%d)", r.dualGPUCtx)
		}
		natLabel := "-"
		if r.nativeCtx > 0 {
			natLabel = strconv.Itoa(r.nativeCtx)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%t (%s)\t%s\n",
			r.providerID, r.model, effLabel, natLabel, r.recommendedCap, r.trainable, r.license, r.source,
		)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	if writeConfigs && len(detectedByProv) > 0 {
		provPath := filepath.Join(rtEnv.configDir, brand.DefaultProvidersFileName)
		if err := persistDetectedContextWindowsYAML(provPath, detectedByProv); err != nil {
			return err
		}
		fmt.Fprintf(a.Stdout, "\nUpdated model_context_windows in %s (adjust values anytime or leave 0/omit for live auto-detection).\n", provPath)
	}
	return nil
}

func collectCandidateModelsForProbe(
	ctx context.Context,
	rtEnv *runtimeEnv,
	spec providers.ProviderSpec,
	explicitModel string,
	includeAllLive bool,
) []string {
	if trimmed := strings.TrimSpace(explicitModel); trimmed != "" {
		return []string{trimmed}
	}
	seen := make(map[string]bool)
	var out []string
	add := func(m string) {
		t := strings.TrimSpace(m)
		lower := strings.ToLower(t)
		if t == "" || strings.Contains(lower, "embed") || seen[lower] {
			return
		}
		seen[lower] = true
		out = append(out, t)
	}
	add(spec.DefaultModel)
	for _, dm := range spec.DualGPUModels {
		add(dm)
	}
	for mk := range spec.ModelContextWindows {
		add(mk)
	}
	if includeAllLive && spec.Kind == provenance.KindLocal {
		if lister, ok := rtEnv.registry.ModelLister(spec.ID); ok && lister != nil {
			if liveModels, err := lister.ListModels(ctx); err == nil {
				for _, lm := range liveModels {
					add(lm)
				}
			}
		}
	}
	return out
}

func persistDetectedContextWindowsYAML(provPath string, detectedByProv map[string]map[string]int) error {
	raw, err := os.ReadFile(provPath)
	if err != nil {
		return fmt.Errorf("read %q: %w", provPath, err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("parse %q yaml AST: %w", provPath, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("unexpected YAML root in %q", provPath)
	}
	docMap := root.Content[0]
	for i := 0; i+1 < len(docMap.Content); i += 2 {
		if docMap.Content[i].Value != "providers" || docMap.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for _, pNode := range docMap.Content[i+1].Content {
			if pNode.Kind != yaml.MappingNode {
				continue
			}
			provID := lookupYAMLMapString(pNode, "id")
			winMap := detectedByProv[provID]
			if len(winMap) == 0 {
				continue
			}
			upsertYAMLIntMapField(pNode, "model_context_windows", winMap)
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&root); err != nil {
		return fmt.Errorf("encode updated providers.yaml: %w", err)
	}
	_ = enc.Close()

	// Strictly validate the modified YAML before touching disk!
	if _, err := providers.ParseConfig(buf.Bytes()); err != nil {
		return fmt.Errorf("validate updated providers.yaml: %w", err)
	}

	fi, err := os.Stat(provPath)
	perm := os.FileMode(0o600)
	if err == nil {
		perm = fi.Mode().Perm()
	}
	tmpPath := provPath + ".tmp"
	if err := os.WriteFile(tmpPath, buf.Bytes(), perm); err != nil {
		return fmt.Errorf("write %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, provPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %q -> %q: %w", tmpPath, provPath, err)
	}
	return nil
}

func lookupYAMLMapString(mapNode *yaml.Node, key string) string {
	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == key {
			return strings.TrimSpace(mapNode.Content[i+1].Value)
		}
	}
	return ""
}

func upsertYAMLIntMapField(mapNode *yaml.Node, fieldKey string, values map[string]int) {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	buildSubMap := func(existing map[string]int) *yaml.Node {
		merged := make(map[string]int, len(existing)+len(values))
		for k, v := range existing {
			merged[k] = v
		}
		for k, v := range values {
			merged[k] = v
		}
		allKeys := make([]string, 0, len(merged))
		for k := range merged {
			allKeys = append(allKeys, k)
		}
		sort.Strings(allKeys)

		sub := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, mk := range allKeys {
			sub.Content = append(sub.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: mk},
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(merged[mk])},
			)
		}
		return sub
	}

	for i := 0; i+1 < len(mapNode.Content); i += 2 {
		if mapNode.Content[i].Value == fieldKey {
			existing := make(map[string]int)
			if mapNode.Content[i+1].Kind == yaml.MappingNode {
				sub := mapNode.Content[i+1]
				for j := 0; j+1 < len(sub.Content); j += 2 {
					if v, err := strconv.Atoi(strings.TrimSpace(sub.Content[j+1].Value)); err == nil && v > 0 {
						existing[sub.Content[j].Value] = v
					}
				}
			}
			mapNode.Content[i+1] = buildSubMap(existing)
			return
		}
	}

	mapNode.Content = append(mapNode.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fieldKey},
		buildSubMap(nil),
	)
}
