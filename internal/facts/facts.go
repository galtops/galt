// Package facts defines Galt's typed cross-Cartridge discovery inventory
// (`kind: InfraFacts`) and FinOps budget guardrail (`kind: BudgetConstraints`)
// schemas under `apiVersion: galtops.com/v1alpha1`.
//
// This contract enables deterministic pipeline chaining such as:
//
//	galt run --tag ops:linux --shell readonly --emit-facts infra.json ...
//	galt run --tag iac:opentofu --facts infra.json --constraints budget.yaml ...
package facts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/brand"
	"github.com/galtops/galt/internal/pruner"
)

const (
	// APIVersion matches Galt's Kubernetes-style v1alpha1 API group/version.
	APIVersion = brand.CartridgeAPIVersion

	// KindInfraFacts identifies a normalized infrastructure/network discovery snapshot.
	KindInfraFacts = "InfraFacts"

	// KindBudgetConstraints identifies a FinOps budget & architectural constraint spec.
	KindBudgetConstraints = "BudgetConstraints"

	maxInfraFactsBytes        = 1 << 20   // 1 MiB safety cap
	maxBudgetConstraintsBytes = 256 << 10 // 256 KiB safety cap
)

// InfraFacts captures normalized infrastructure, Kubernetes, network, datastore,
// workload, observability, and risk findings discovered by an upstream run.
type InfraFacts struct {
	APIVersion      string                `json:"apiVersion" yaml:"apiVersion"`
	Kind            string                `json:"kind" yaml:"kind"`
	GeneratedAt     string                `json:"generated_at,omitempty" yaml:"generated_at,omitempty"`
	SourceCartridge string                `json:"source_cartridge,omitempty" yaml:"source_cartridge,omitempty"`
	Environment     string                `json:"environment,omitempty" yaml:"environment,omitempty"`
	Summary         string                `json:"summary,omitempty" yaml:"summary,omitempty"`
	Clouds          []CloudAccountFact    `json:"clouds,omitempty" yaml:"clouds,omitempty"`
	Compute         []ComputeNodeFact     `json:"compute,omitempty" yaml:"compute,omitempty"`
	Kubernetes      []K8sClusterFact      `json:"kubernetes,omitempty" yaml:"kubernetes,omitempty"`
	Networks        []NetworkTopologyFact `json:"networks,omitempty" yaml:"networks,omitempty"`
	Datastores      []DatastoreFact       `json:"datastores,omitempty" yaml:"datastores,omitempty"`
	Workloads       []WorkloadFact        `json:"workloads,omitempty" yaml:"workloads,omitempty"`
	Observability   *ObservabilityFact    `json:"observability,omitempty" yaml:"observability,omitempty"`
	Risks           []RiskFindingFact     `json:"risks,omitempty" yaml:"risks,omitempty"`
	Metadata        map[string]any        `json:"metadata,omitempty" yaml:"metadata,omitempty"`

	// rawDoc preserves rich environment-specific nested attributes (e.g. sysctl,
	// failed_units, selinux_mode, custom cloud tags) across Load -> Scrub -> Marshal.
	rawDoc map[string]any `json:"-" yaml:"-"`
}

type CloudAccountFact struct {
	Provider     string   `json:"provider" yaml:"provider"`
	AccountAlias string   `json:"account_alias,omitempty" yaml:"account_alias,omitempty"`
	Regions      []string `json:"regions,omitempty" yaml:"regions,omitempty"`
	ActiveZones  int      `json:"active_zones,omitempty" yaml:"active_zones,omitempty"`
}

type ComputeNodeFact struct {
	Name         string   `json:"name" yaml:"name"`
	Hostname     string   `json:"hostname,omitempty" yaml:"hostname,omitempty"`
	Role         string   `json:"role,omitempty" yaml:"role,omitempty"`
	InstanceType string   `json:"instance_type,omitempty" yaml:"instance_type,omitempty"`
	CPUCores     int      `json:"cpu_cores,omitempty" yaml:"cpu_cores,omitempty"`
	MemoryGB     float64  `json:"memory_gb,omitempty" yaml:"memory_gb,omitempty"`
	DiskGB       float64  `json:"disk_gb,omitempty" yaml:"disk_gb,omitempty"`
	Filesystem   string   `json:"filesystem,omitempty" yaml:"filesystem,omitempty"`
	OS           string   `json:"os,omitempty" yaml:"os,omitempty"`
	Kernel       string   `json:"kernel,omitempty" yaml:"kernel,omitempty"`
	IPAddresses  []string `json:"ip_addresses,omitempty" yaml:"ip_addresses,omitempty"`
}

type K8sClusterFact struct {
	Name         string   `json:"name" yaml:"name"`
	Distribution string   `json:"distribution,omitempty" yaml:"distribution,omitempty"`
	Version      string   `json:"version,omitempty" yaml:"version,omitempty"`
	NodeCount    int      `json:"node_count,omitempty" yaml:"node_count,omitempty"`
	CNI          string   `json:"cni,omitempty" yaml:"cni,omitempty"`
	Ingress      string   `json:"ingress,omitempty" yaml:"ingress,omitempty"`
	Namespaces   []string `json:"namespaces,omitempty" yaml:"namespaces,omitempty"`
	Operators    []string `json:"operators,omitempty" yaml:"operators,omitempty"`
}

type NetworkTopologyFact struct {
	Name          string   `json:"name" yaml:"name"`
	CIDRs         []string `json:"cidrs,omitempty" yaml:"cidrs,omitempty"`
	DNS           string   `json:"dns,omitempty" yaml:"dns,omitempty"`
	LoadBalancers int      `json:"load_balancers,omitempty" yaml:"load_balancers,omitempty"`
	NATGateways   int      `json:"nat_gateways,omitempty" yaml:"nat_gateways,omitempty"`
	EgressMode    string   `json:"egress_mode,omitempty" yaml:"egress_mode,omitempty"`
}

type DatastoreFact struct {
	Engine        string  `json:"engine" yaml:"engine"`
	Name          string  `json:"name" yaml:"name"`
	Version       string  `json:"version,omitempty" yaml:"version,omitempty"`
	HAMode        string  `json:"ha_mode,omitempty" yaml:"ha_mode,omitempty"`
	StorageGB     float64 `json:"storage_gb,omitempty" yaml:"storage_gb,omitempty"`
	BackupEnabled bool    `json:"backup_enabled,omitempty" yaml:"backup_enabled,omitempty"`
}

type WorkloadFact struct {
	Name         string   `json:"name" yaml:"name"`
	Node         string   `json:"node,omitempty" yaml:"node,omitempty"`
	Kind         string   `json:"kind,omitempty" yaml:"kind,omitempty"`
	Runtime      string   `json:"runtime,omitempty" yaml:"runtime,omitempty"`
	Status       string   `json:"status,omitempty" yaml:"status,omitempty"`
	Replicas     int      `json:"replicas,omitempty" yaml:"replicas,omitempty"`
	ExposedPorts []string `json:"exposed_ports,omitempty" yaml:"exposed_ports,omitempty"`
	SLATier      string   `json:"sla_tier,omitempty" yaml:"sla_tier,omitempty"`
}

type ObservabilityFact struct {
	Metrics                string  `json:"metrics,omitempty" yaml:"metrics,omitempty"`
	Logs                   string  `json:"logs,omitempty" yaml:"logs,omitempty"`
	Traces                 string  `json:"traces,omitempty" yaml:"traces,omitempty"`
	Alerting               string  `json:"alerting,omitempty" yaml:"alerting,omitempty"`
	EstimatedDailyIngestGB float64 `json:"estimated_daily_ingest_gb,omitempty" yaml:"estimated_daily_ingest_gb,omitempty"`
}

type RiskFindingFact struct {
	ID             string `json:"id,omitempty" yaml:"id,omitempty"`
	Severity       string `json:"severity" yaml:"severity"` // "critical", "high", "medium", "low", "info"
	Category       string `json:"category,omitempty" yaml:"category,omitempty"`
	Node           string `json:"node,omitempty" yaml:"node,omitempty"`
	Resource       string `json:"resource,omitempty" yaml:"resource,omitempty"`
	Detail         string `json:"detail" yaml:"detail"`
	Recommendation string `json:"recommendation,omitempty" yaml:"recommendation,omitempty"`
}

var allowedInfraFactsTopKeys = map[string]bool{
	"apiVersion":       true,
	"kind":             true,
	"generated_at":     true,
	"source_cartridge": true,
	"environment":      true,
	"summary":          true,
	"clouds":           true,
	"compute":          true,
	"kubernetes":       true,
	"networks":         true,
	"datastores":       true,
	"workloads":        true,
	"observability":    true,
	"risks":            true,
	"metadata":         true,
}

// Validate enforces APIVersion, Kind, and risk severity invariants on InfraFacts.
func (f *InfraFacts) Validate() error {
	if f == nil {
		return errors.New("facts: nil InfraFacts")
	}
	if strings.TrimSpace(f.APIVersion) != APIVersion {
		return fmt.Errorf("facts: unsupported apiVersion %q (expected %q)", f.APIVersion, APIVersion)
	}
	if strings.TrimSpace(f.Kind) != KindInfraFacts {
		return fmt.Errorf("facts: unsupported kind %q (expected %q)", f.Kind, KindInfraFacts)
	}
	for i, r := range f.Risks {
		switch strings.ToLower(strings.TrimSpace(r.Severity)) {
		case "critical", "high", "medium", "low", "info":
		default:
			return fmt.Errorf("facts: risks[%d].severity %q must be critical, high, medium, low, or info", i, r.Severity)
		}
	}
	return nil
}

// MarshalCanonical serializes InfraFacts to indented JSON while preserving all
// validated environment-specific nested attributes stored in rawDoc.
func (f *InfraFacts) MarshalCanonical() ([]byte, error) {
	if f == nil {
		return nil, errors.New("facts: nil InfraFacts")
	}
	if len(f.rawDoc) > 0 {
		merged := cloneTopMap(f.rawDoc)
		merged["apiVersion"] = f.APIVersion
		merged["kind"] = f.Kind
		if strings.TrimSpace(f.GeneratedAt) != "" {
			merged["generated_at"] = f.GeneratedAt
		}
		if strings.TrimSpace(f.SourceCartridge) != "" {
			merged["source_cartridge"] = f.SourceCartridge
		}
		if strings.TrimSpace(f.Environment) != "" {
			merged["environment"] = f.Environment
		}
		if strings.TrimSpace(f.Summary) != "" {
			merged["summary"] = f.Summary
		}
		return json.MarshalIndent(merged, "", "  ")
	}
	return json.MarshalIndent(f, "", "  ")
}

// Scrub redacts any accidental secret tokens or credential URIs across all free-text fields.
func (f *InfraFacts) Scrub() int {
	if f == nil {
		return 0
	}
	raw, err := f.MarshalCanonical()
	if err != nil {
		return 0
	}
	scrubbed, count := pruner.SanitizeContextText(string(raw))
	if count > 0 {
		var clean InfraFacts
		if decodeInfraFactsBytes([]byte(scrubbed), &clean) == nil {
			*f = clean
		}
	}
	return count
}

// RetentionPolicySpec specifies telemetry/backup retention horizons in days.
type RetentionPolicySpec struct {
	Metrics int `json:"metrics,omitempty" yaml:"metrics,omitempty"`
	Logs    int `json:"logs,omitempty" yaml:"logs,omitempty"`
	Traces  int `json:"traces,omitempty" yaml:"traces,omitempty"`
	Backups int `json:"backups,omitempty" yaml:"backups,omitempty"`
}

// BudgetConstraints defines hard FinOps cost and architectural boundaries for
// downstream solution Cartridges (`obs:stack`, `cloud:*`, `iac:opentofu`, `k8s:tanka`).
type BudgetConstraints struct {
	APIVersion              string              `json:"apiVersion" yaml:"apiVersion"`
	Kind                    string              `json:"kind" yaml:"kind"`
	Currency                string              `json:"currency,omitempty" yaml:"currency,omitempty"`
	MonthlyCeilingUSD       float64             `json:"monthly_ceiling_usd" yaml:"monthly_ceiling_usd"`
	AlertThresholdPct       float64             `json:"alert_threshold_pct,omitempty" yaml:"alert_threshold_pct,omitempty"`
	TargetCloud             string              `json:"target_cloud,omitempty" yaml:"target_cloud,omitempty"`
	PreferOpenSource        bool                `json:"prefer_open_source,omitempty" yaml:"prefer_open_source,omitempty"`
	AllowManagedServices    *bool               `json:"allow_managed_services,omitempty" yaml:"allow_managed_services,omitempty"`
	PreferSpotOrPreemptible bool                `json:"prefer_spot_or_preemptible,omitempty" yaml:"prefer_spot_or_preemptible,omitempty"`
	MaxNATGateways          *int                `json:"max_nat_gateways,omitempty" yaml:"max_nat_gateways,omitempty"`
	RetentionDays           RetentionPolicySpec `json:"retention_days,omitempty" yaml:"retention_days,omitempty"`
	ComplianceFrameworks    []string            `json:"compliance_frameworks,omitempty" yaml:"compliance_frameworks,omitempty"`
	HardRules               []string            `json:"hard_rules,omitempty" yaml:"hard_rules,omitempty"`
	Notes                   string              `json:"notes,omitempty" yaml:"notes,omitempty"`
}

// Validate enforces APIVersion, Kind, and numeric bounds on BudgetConstraints.
func (b *BudgetConstraints) Validate() error {
	if b == nil {
		return errors.New("constraints: nil BudgetConstraints")
	}
	if strings.TrimSpace(b.APIVersion) != APIVersion {
		return fmt.Errorf("constraints: unsupported apiVersion %q (expected %q)", b.APIVersion, APIVersion)
	}
	if strings.TrimSpace(b.Kind) != KindBudgetConstraints {
		return fmt.Errorf("constraints: unsupported kind %q (expected %q)", b.Kind, KindBudgetConstraints)
	}
	if b.MonthlyCeilingUSD < 0 {
		return fmt.Errorf("constraints: monthly_ceiling_usd (%.2f) must be >= 0", b.MonthlyCeilingUSD)
	}
	if b.AlertThresholdPct < 0 || b.AlertThresholdPct > 100 {
		return fmt.Errorf("constraints: alert_threshold_pct (%.1f) must be in [0, 100]", b.AlertThresholdPct)
	}
	if b.MaxNATGateways != nil && *b.MaxNATGateways < 0 {
		return fmt.Errorf("constraints: max_nat_gateways (%d) must be >= 0", *b.MaxNATGateways)
	}
	if cur := strings.TrimSpace(b.Currency); cur != "" && !strings.EqualFold(cur, "USD") {
		return fmt.Errorf("constraints: unsupported currency %q (expected USD)", b.Currency)
	}
	return nil
}

// LoadInfraFacts reads, parses (JSON or YAML), scrubs, and validates an InfraFacts file.
func LoadInfraFacts(path string) (InfraFacts, error) {
	raw, err := readBoundedFile(path, maxInfraFactsBytes, "facts")
	if err != nil {
		return InfraFacts{}, err
	}
	var out InfraFacts
	if err := decodeInfraFactsBytes(raw, &out); err != nil {
		return InfraFacts{}, err
	}
	if err := out.Validate(); err != nil {
		return InfraFacts{}, err
	}
	out.Scrub()
	return out, nil
}

func cloneTopMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		out := make(map[string]any, len(src))
		for k, v := range src {
			out[k] = v
		}
		return out
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		return src
	}
	return out
}

func asFlexString(v any) string {
	switch tv := v.(type) {
	case nil:
		return ""
	case string:
		return tv
	case fmt.Stringer:
		return tv.String()
	case float64, float32, int, int64, uint64, bool:
		return fmt.Sprintf("%v", tv)
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			return fmt.Sprintf("%v", tv)
		}
		return string(b)
	}
}

func asFlexInt(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	default:
		return 0
	}
}

func asFlexFloat(v any) float64 {
	switch tv := v.(type) {
	case float64:
		return tv
	case float32:
		return float64(tv)
	case int:
		return float64(tv)
	case int64:
		return float64(tv)
	default:
		return 0
	}
}

func asFlexBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func asFlexStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s := strings.TrimSpace(asFlexString(item)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func requireObjectSlice(topMap map[string]any, key string) ([]map[string]any, error) {
	val, exists := topMap[key]
	if !exists || val == nil {
		return nil, nil
	}
	arr, ok := val.([]any)
	if !ok {
		return nil, fmt.Errorf("facts: top-level InfraFacts field %q must be an array", key)
	}
	out := make([]map[string]any, 0, len(arr))
	for i, elem := range arr {
		m, ok := elem.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("facts: %s[%d] must be an object", key, i)
		}
		out = append(out, m)
	}
	return out, nil
}

func decodeInfraFactsBytes(raw []byte, dst *InfraFacts) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("facts: empty InfraFacts document")
	}
	var topMap map[string]any
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &topMap); err != nil {
			return fmt.Errorf("facts: invalid JSON schema: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(trimmed, &topMap); err != nil {
			return fmt.Errorf("facts: invalid YAML schema: %w", err)
		}
	}
	for k := range topMap {
		if !allowedInfraFactsTopKeys[k] {
			return fmt.Errorf("facts: unknown top-level InfraFacts field %q", k)
		}
	}

	strField := func(key string) (string, error) {
		val, exists := topMap[key]
		if !exists || val == nil {
			return "", nil
		}
		s, ok := val.(string)
		if !ok {
			return "", fmt.Errorf("facts: top-level InfraFacts field %q must be a string", key)
		}
		return s, nil
	}

	var out InfraFacts
	var err error
	if out.APIVersion, err = strField("apiVersion"); err != nil {
		return err
	}
	if out.Kind, err = strField("kind"); err != nil {
		return err
	}
	if out.GeneratedAt, err = strField("generated_at"); err != nil {
		return err
	}
	if out.SourceCartridge, err = strField("source_cartridge"); err != nil {
		return err
	}
	if out.Environment, err = strField("environment"); err != nil {
		return err
	}
	if out.Summary, err = strField("summary"); err != nil {
		return err
	}

	clouds, err := requireObjectSlice(topMap, "clouds")
	if err != nil {
		return err
	}
	for _, m := range clouds {
		out.Clouds = append(out.Clouds, CloudAccountFact{
			Provider:     asFlexString(m["provider"]),
			AccountAlias: asFlexString(m["account_alias"]),
			Regions:      asFlexStringSlice(m["regions"]),
			ActiveZones:  asFlexInt(m["active_zones"]),
		})
	}

	compute, err := requireObjectSlice(topMap, "compute")
	if err != nil {
		return err
	}
	for _, m := range compute {
		out.Compute = append(out.Compute, ComputeNodeFact{
			Name:         asFlexString(m["name"]),
			Hostname:     asFlexString(m["hostname"]),
			Role:         asFlexString(m["role"]),
			InstanceType: asFlexString(m["instance_type"]),
			CPUCores:     asFlexInt(m["cpu_cores"]),
			MemoryGB:     asFlexFloat(m["memory_gb"]),
			DiskGB:       asFlexFloat(m["disk_gb"]),
			Filesystem:   asFlexString(m["filesystem"]),
			OS:           asFlexString(m["os"]),
			Kernel:       asFlexString(m["kernel"]),
			IPAddresses:  asFlexStringSlice(m["ip_addresses"]),
		})
	}

	k8sList, err := requireObjectSlice(topMap, "kubernetes")
	if err != nil {
		return err
	}
	for _, m := range k8sList {
		out.Kubernetes = append(out.Kubernetes, K8sClusterFact{
			Name:         asFlexString(m["name"]),
			Distribution: asFlexString(m["distribution"]),
			Version:      asFlexString(m["version"]),
			NodeCount:    asFlexInt(m["node_count"]),
			CNI:          asFlexString(m["cni"]),
			Ingress:      asFlexString(m["ingress"]),
			Namespaces:   asFlexStringSlice(m["namespaces"]),
			Operators:    asFlexStringSlice(m["operators"]),
		})
	}

	nets, err := requireObjectSlice(topMap, "networks")
	if err != nil {
		return err
	}
	for _, m := range nets {
		out.Networks = append(out.Networks, NetworkTopologyFact{
			Name:          asFlexString(m["name"]),
			CIDRs:         asFlexStringSlice(m["cidrs"]),
			DNS:           asFlexString(m["dns"]),
			LoadBalancers: asFlexInt(m["load_balancers"]),
			NATGateways:   asFlexInt(m["nat_gateways"]),
			EgressMode:    asFlexString(m["egress_mode"]),
		})
	}

	stores, err := requireObjectSlice(topMap, "datastores")
	if err != nil {
		return err
	}
	for _, m := range stores {
		out.Datastores = append(out.Datastores, DatastoreFact{
			Engine:        asFlexString(m["engine"]),
			Name:          asFlexString(m["name"]),
			Version:       asFlexString(m["version"]),
			HAMode:        asFlexString(m["ha_mode"]),
			StorageGB:     asFlexFloat(m["storage_gb"]),
			BackupEnabled: asFlexBool(m["backup_enabled"]),
		})
	}

	workloads, err := requireObjectSlice(topMap, "workloads")
	if err != nil {
		return err
	}
	for _, m := range workloads {
		out.Workloads = append(out.Workloads, WorkloadFact{
			Name:         asFlexString(m["name"]),
			Node:         asFlexString(m["node"]),
			Kind:         asFlexString(m["kind"]),
			Runtime:      asFlexString(m["runtime"]),
			Status:       asFlexString(m["status"]),
			Replicas:     asFlexInt(m["replicas"]),
			ExposedPorts: asFlexStringSlice(m["exposed_ports"]),
			SLATier:      asFlexString(m["sla_tier"]),
		})
	}

	if obsVal, exists := topMap["observability"]; exists && obsVal != nil {
		switch ov := obsVal.(type) {
		case string:
			out.Observability = &ObservabilityFact{Logs: ov}
		case map[string]any:
			out.Observability = &ObservabilityFact{
				Metrics:                asFlexString(ov["metrics"]),
				Logs:                   asFlexString(ov["logs"]),
				Traces:                 asFlexString(ov["traces"]),
				Alerting:               asFlexString(ov["alerting"]),
				EstimatedDailyIngestGB: asFlexFloat(ov["estimated_daily_ingest_gb"]),
			}
		default:
			return errors.New("facts: top-level InfraFacts field \"observability\" must be an object or string")
		}
	}

	risks, err := requireObjectSlice(topMap, "risks")
	if err != nil {
		return err
	}
	for _, m := range risks {
		out.Risks = append(out.Risks, RiskFindingFact{
			ID:             asFlexString(m["id"]),
			Severity:       asFlexString(m["severity"]),
			Category:       asFlexString(m["category"]),
			Node:           asFlexString(m["node"]),
			Resource:       asFlexString(m["resource"]),
			Detail:         asFlexString(m["detail"]),
			Recommendation: asFlexString(m["recommendation"]),
		})
	}

	if metaVal, exists := topMap["metadata"]; exists && metaVal != nil {
		metaMap, ok := metaVal.(map[string]any)
		if !ok {
			return errors.New("facts: top-level InfraFacts field \"metadata\" must be an object")
		}
		out.Metadata = metaMap
	}

	out.rawDoc = cloneTopMap(topMap)
	*dst = out
	return nil
}

var allowedBudgetConstraintsTopKeys = map[string]bool{
	"apiVersion":                 true,
	"kind":                       true,
	"currency":                   true,
	"monthly_ceiling_usd":        true,
	"alert_threshold_pct":        true,
	"target_cloud":               true,
	"prefer_open_source":         true,
	"allow_managed_services":     true,
	"prefer_spot_or_preemptible": true,
	"max_nat_gateways":           true,
	"retention_days":             true,
	"compliance_frameworks":      true,
	"hard_rules":                 true,
	"notes":                      true,
}

func normalizeStringOrSeq(val any, sep string, field string) (string, error) {
	switch tv := val.(type) {
	case nil:
		return "", nil
	case string:
		return tv, nil
	case []any:
		parts := make([]string, 0, len(tv))
		for i, item := range tv {
			s, ok := item.(string)
			if !ok {
				return "", fmt.Errorf("constraints: %s[%d] must be a string", field, i)
			}
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				parts = append(parts, trimmed)
			}
		}
		return strings.Join(parts, sep), nil
	default:
		return "", fmt.Errorf("constraints: %q must be a string or list of strings", field)
	}
}

func normalizeSeqOrString(val any, field string) ([]string, error) {
	switch tv := val.(type) {
	case nil:
		return nil, nil
	case string:
		if trimmed := strings.TrimSpace(tv); trimmed != "" {
			return []string{trimmed}, nil
		}
		return nil, nil
	case []any:
		out := make([]string, 0, len(tv))
		for i, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("constraints: %s[%d] must be a string", field, i)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("constraints: %q must be a list of strings", field)
	}
}

func decodeBudgetConstraintsBytes(raw []byte, dst *BudgetConstraints) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("constraints: empty document")
	}
	var topMap map[string]any
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &topMap); err != nil {
			return fmt.Errorf("constraints: invalid JSON schema: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(trimmed, &topMap); err != nil {
			return fmt.Errorf("constraints: invalid YAML schema: %w", err)
		}
	}
	for k := range topMap {
		if !allowedBudgetConstraintsTopKeys[k] {
			return fmt.Errorf("constraints: unknown BudgetConstraints field %q", k)
		}
	}
	if _, ok := topMap["notes"]; ok {
		s, err := normalizeStringOrSeq(topMap["notes"], "; ", "notes")
		if err != nil {
			return err
		}
		topMap["notes"] = s
	}
	if _, ok := topMap["target_cloud"]; ok {
		s, err := normalizeStringOrSeq(topMap["target_cloud"], ", ", "target_cloud")
		if err != nil {
			return err
		}
		topMap["target_cloud"] = s
	}
	for _, seqField := range []string{"hard_rules", "compliance_frameworks"} {
		if _, ok := topMap[seqField]; ok {
			arr, err := normalizeSeqOrString(topMap[seqField], seqField)
			if err != nil {
				return err
			}
			topMap[seqField] = arr
		}
	}
	normJSON, err := json.Marshal(topMap)
	if err != nil {
		return fmt.Errorf("constraints: normalize schema: %w", err)
	}
	return decodeJSONOrYAML(normJSON, dst, "constraints")
}

// LoadBudgetConstraints reads, parses (YAML or JSON), and validates a BudgetConstraints file.
func LoadBudgetConstraints(path string) (BudgetConstraints, error) {
	raw, err := readBoundedFile(path, maxBudgetConstraintsBytes, "constraints")
	if err != nil {
		return BudgetConstraints{}, err
	}
	var out BudgetConstraints
	if err := decodeBudgetConstraintsBytes(raw, &out); err != nil {
		return BudgetConstraints{}, err
	}
	if strings.TrimSpace(out.Currency) == "" {
		out.Currency = "USD"
	}
	if err := out.Validate(); err != nil {
		return BudgetConstraints{}, err
	}
	return out, nil
}

func readBoundedFile(path string, maxBytes int64, prefix string) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%s: file path is empty", prefix)
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%s: open %q: %w", prefix, trimmed, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: stat %q: %w", prefix, trimmed, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %q must be a regular file", prefix, trimmed)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%s: %q exceeds %d-byte limit", prefix, trimmed, maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: read %q: %w", prefix, trimmed, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%s: %q exceeds %d-byte limit", prefix, trimmed, maxBytes)
	}
	return raw, nil
}

func decodeJSONOrYAML(raw []byte, dst any, prefix string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("%s: empty document", prefix)
	}
	if trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(dst); err != nil {
			return fmt.Errorf("%s: invalid JSON schema: %w", prefix, err)
		}
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s: invalid YAML schema: %w", prefix, err)
	}
	return nil
}

// FormatPromptContextBlock renders validated InfraFacts and/or BudgetConstraints
// into a deterministic user-message context block (keeping `messages[0]` untouched
// so Cartridge KV-cache prefixes remain 100% warm).
func FormatPromptContextBlock(infra *InfraFacts, budget *BudgetConstraints) string {
	var parts []string
	if infra != nil {
		rawJSON, err := infra.MarshalCanonical()
		if err == nil {
			cleanJSON, _ := pruner.SanitizeContextText(string(rawJSON))
			parts = append(parts, "### Discovered Infrastructure Facts (`galtops.com/v1alpha1` `InfraFacts`)\n```json\n"+cleanJSON+"\n```")
		}
	}
	if budget != nil {
		rawYAML, err := yaml.Marshal(budget)
		if err == nil {
			cleanYAML, _ := pruner.SanitizeContextText(strings.TrimSpace(string(rawYAML)))
			parts = append(parts, fmt.Sprintf(
				"### Mandatory FinOps & Architectural Constraints (`galtops.com/v1alpha1` `BudgetConstraints` — Ceiling: $%.2f/mo)\n"+
					"Every proposed architecture, manifest, and service choice MUST fit within these constraints:\n```yaml\n%s\n```",
				budget.MonthlyCeilingUSD, cleanYAML,
			))
		}
	}
	return strings.Join(parts, "\n\n")
}

// EmitFactsPromptInstruction returns the explicit schema instruction appended to
// user prompts whenever `--emit-facts <out.json>` is requested.
func EmitFactsPromptInstruction() string {
	return `### Required Output Artifact: Structured InfraFacts JSON
Produce a valid ` + "`apiVersion: \"galtops.com/v1alpha1\"`" + `, ` + "`kind: \"InfraFacts\"`" + ` JSON document (allowed top-level fields: apiVersion, kind, generated_at, source_cartridge, environment, summary, clouds[], compute[], kubernetes[], networks[], datastores[], workloads[], observability{}, risks[], metadata{} — note that clouds, compute, kubernetes, networks, datastores, workloads, and risks MUST be JSON arrays ` + "`[]`" + ` of objects, and every ` + "`risks[]`" + ` entry MUST set ` + "`severity`" + ` to critical, high, medium, low, or info). If file-writing tools are enabled, write the JSON directly to the requested file in the workspace (no need to duplicate the full JSON in prose); otherwise include a single fenced ` + "```json" + ` block in your final response.`
}

// ExtractAndWriteEmittedFacts extracts or loads an InfraFacts payload produced by
// a run, stamps provenance metadata, scrubs secrets, and writes canonical indented JSON to outPath.
func ExtractAndWriteEmittedFacts(outPath string, workDir string, outputText string, sourceTag string, now time.Time) (InfraFacts, error) {
	trimmedOut := strings.TrimSpace(outPath)
	if trimmedOut == "" {
		return InfraFacts{}, errors.New("facts: --emit-facts output path is empty")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var parsed InfraFacts
	loaded := false

	// 1. Check whether the agent already wrote an InfraFacts file at outPath (or relative to workDir).
	// Never silently clobber an existing agent-written file with a prose summary stub if schema validation fails.
	candidates := []string{trimmedOut}
	if !filepath.IsAbs(trimmedOut) && strings.TrimSpace(workDir) != "" {
		candidates = append([]string{filepath.Join(workDir, trimmedOut)}, candidates...)
	}
	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 && fi.Size() <= maxInfraFactsBytes {
			fromDisk, lErr := LoadInfraFacts(cand)
			if lErr != nil {
				return InfraFacts{}, fmt.Errorf("facts: validate emitted file %q: %w", cand, lErr)
			}
			parsed = fromDisk
			loaded = true
			break
		}
	}

	// 2. Otherwise extract fenced ```json ... ``` or raw JSON object containing "InfraFacts" from outputText.
	if !loaded {
		if extracted, ok := extractInfraFactsFromText(outputText); ok {
			if err := decodeInfraFactsBytes([]byte(extracted), &parsed); err != nil {
				return InfraFacts{}, err
			}
			loaded = true
		}
	}

	// 3. Fallback: if the model produced a clean non-empty text summary without a fenced JSON block,
	// synthesize a valid minimal InfraFacts envelope carrying the scrubbed summary.
	if !loaded {
		cleanSummary, _ := pruner.SanitizeContextText(strings.TrimSpace(outputText))
		if cleanSummary == "" {
			return InfraFacts{}, errors.New("facts: run produced neither an InfraFacts JSON block nor a non-empty discovery summary")
		}
		if len(cleanSummary) > 4096 {
			cleanSummary = cleanSummary[:4096]
		}
		parsed = InfraFacts{
			APIVersion: APIVersion,
			Kind:       KindInfraFacts,
			Summary:    cleanSummary,
		}
	}

	if strings.TrimSpace(parsed.APIVersion) == "" {
		parsed.APIVersion = APIVersion
	}
	if strings.TrimSpace(parsed.Kind) == "" {
		parsed.Kind = KindInfraFacts
	}
	if strings.TrimSpace(parsed.GeneratedAt) == "" {
		parsed.GeneratedAt = now.Format(time.RFC3339)
	}
	if strings.TrimSpace(parsed.SourceCartridge) == "" {
		parsed.SourceCartridge = strings.TrimSpace(sourceTag)
	}
	if err := parsed.Validate(); err != nil {
		return InfraFacts{}, err
	}
	parsed.Scrub()

	payload, err := parsed.MarshalCanonical()
	if err != nil {
		return InfraFacts{}, fmt.Errorf("facts: marshal InfraFacts: %w", err)
	}
	payload = append(payload, '\n')

	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return InfraFacts{}, err
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		return InfraFacts{}, fmt.Errorf("facts: create output directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(absOut), ".galt-facts-*")
	if err != nil {
		return InfraFacts{}, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		return InfraFacts{}, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return InfraFacts{}, err
	}
	if err := tmp.Close(); err != nil {
		return InfraFacts{}, err
	}
	if err := os.Rename(tmpName, absOut); err != nil {
		return InfraFacts{}, err
	}
	committed = true
	return parsed, nil
}

func extractInfraFactsFromText(text string) (string, bool) {
	// Look for fenced ```json blocks first.
	rem := text
	for {
		start := strings.Index(rem, "```")
		if start < 0 {
			break
		}
		afterTick := rem[start+3:]
		nl := strings.IndexByte(afterTick, '\n')
		if nl < 0 {
			break
		}
		body := afterTick[nl+1:]
		end := strings.Index(body, "```")
		if end < 0 {
			break
		}
		block := strings.TrimSpace(body[:end])
		if strings.HasPrefix(block, "{") && strings.Contains(block, KindInfraFacts) {
			return block, true
		}
		rem = body[end+3:]
	}
	// Fallback: whole response is a JSON object containing InfraFacts.
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") && strings.Contains(trimmed, KindInfraFacts) {
		return trimmed, true
	}
	return "", false
}
