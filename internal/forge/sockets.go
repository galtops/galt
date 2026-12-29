package forge

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/galtops/galt/internal/provenance"
)

// ErrUnknownBaseSocket is returned when a Cartridge references a runtime.base_socket
// that is not registered in the clean-room sockets registry.
var ErrUnknownBaseSocket = errors.New("forge: unknown or unregistered base_socket")

// BaseSocketSpec defines a pinned permissive open-weight base model checkpoint
// and default QLoRA hyperparameters for Phase 4 adapter training.
type BaseSocketSpec struct {
	ID               string   `yaml:"id" json:"id"`
	HFRepo           string   `yaml:"hf_repo" json:"hf_repo"`
	LocalModelTag    string   `yaml:"local_model_tag" json:"local_model_tag"`
	License          string   `yaml:"license" json:"license"`
	ContextWindow    int      `yaml:"context_window" json:"context_window"`
	TargetModules    []string `yaml:"target_modules" json:"target_modules"`
	DefaultLoRARank  int      `yaml:"default_lora_rank" json:"default_lora_rank"`
	DefaultLoRAAlpha int      `yaml:"default_lora_alpha" json:"default_lora_alpha"`
	DefaultMaxSeqLen int      `yaml:"default_max_seq_len" json:"default_max_seq_len"`
}

// SocketsConfig models configs/sockets.yaml.
type SocketsConfig struct {
	Version int              `yaml:"version" json:"version"`
	Sockets []BaseSocketSpec `yaml:"sockets" json:"sockets"`
}

// DefaultSocketsConfig returns the built-in clean-room Apache-2.0 socket table
// matching configs/sockets.yaml so standalone binaries work without external files.
func DefaultSocketsConfig() *SocketsConfig {
	denseHybridMods := []string{
		"q_proj", "k_proj", "v_proj", "o_proj",
		"in_proj_qkv", "in_proj_z", "in_proj_a", "in_proj_b", "out_proj",
		"gate_proj", "up_proj", "down_proj",
	}
	moeHybridMods := []string{
		"q_proj", "k_proj", "v_proj", "o_proj",
		"in_proj_qkv", "in_proj_z", "in_proj_a", "in_proj_b", "out_proj",
	}
	return &SocketsConfig{
		Version: 1,
		Sockets: []BaseSocketSpec{
			{
				ID:               "qwen3.5-4b-apache2",
				HFRepo:           "Qwen/Qwen3.5-4B",
				LocalModelTag:    "qwen3.5:4b",
				License:          provenance.LicenseApache2,
				ContextWindow:    262144,
				TargetModules:    append([]string(nil), denseHybridMods...),
				DefaultLoRARank:  16,
				DefaultLoRAAlpha: 32,
				DefaultMaxSeqLen: 4096,
			},
			{
				ID:               "qwen3.5-9b-apache2",
				HFRepo:           "Qwen/Qwen3.5-9B",
				LocalModelTag:    "qwen3.5:9b",
				License:          provenance.LicenseApache2,
				ContextWindow:    262144,
				TargetModules:    append([]string(nil), denseHybridMods...),
				DefaultLoRARank:  16,
				DefaultLoRAAlpha: 32,
				DefaultMaxSeqLen: 4096,
			},
			{
				ID:               "qwen3.8-27b-apache2",
				HFRepo:           "Qwen/Qwen3.8-27B",
				LocalModelTag:    "qwen3.8:27b",
				License:          provenance.LicenseApache2,
				ContextWindow:    262144,
				TargetModules:    append([]string(nil), denseHybridMods...),
				DefaultLoRARank:  16,
				DefaultLoRAAlpha: 32,
				DefaultMaxSeqLen: 4096,
			},
			{
				ID:               "qwen3.6-35b-apache2",
				HFRepo:           "Qwen/Qwen3.6-35B-A3B",
				LocalModelTag:    "qwen3.6:35b",
				License:          provenance.LicenseApache2,
				ContextWindow:    262144,
				TargetModules:    append([]string(nil), moeHybridMods...),
				DefaultLoRARank:  16,
				DefaultLoRAAlpha: 32,
				DefaultMaxSeqLen: 4096,
			},
		},
	}
}

// LoadSocketsFile loads and validates a sockets.yaml file using O_NOFOLLOW,
// enforcing permissive open-source licenses on every declared socket.
func LoadSocketsFile(path string) (*SocketsConfig, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return DefaultSocketsConfig(), nil
	}
	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open sockets config %q: %w", trimmed, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("read sockets config %q: %w", trimmed, err)
	}
	if len(raw) > 1<<20 {
		return nil, fmt.Errorf("sockets config %q exceeds 1 MiB limit", trimmed)
	}
	return ParseSocketsYAML(raw)
}

// ParseSocketsYAML strictly parses and validates a sockets.yaml document.
func ParseSocketsYAML(raw []byte) (*SocketsConfig, error) {
	var cfg SocketsConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode sockets yaml: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode sockets yaml: multiple YAML documents are not allowed")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks structural and ADR-001 clean-room license rules on SocketsConfig.
func (c *SocketsConfig) Validate() error {
	if c == nil {
		return errors.New("sockets config: nil config")
	}
	if c.Version != 1 {
		return fmt.Errorf("sockets config: unsupported version %d (expected 1)", c.Version)
	}
	if len(c.Sockets) == 0 {
		return errors.New("sockets config: at least one socket must be defined")
	}
	seen := make(map[string]struct{}, len(c.Sockets))
	for i, s := range c.Sockets {
		id := strings.TrimSpace(s.ID)
		if id == "" {
			return fmt.Errorf("sockets config: sockets[%d].id is required", i)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("sockets config: duplicate socket id %q", id)
		}
		seen[id] = struct{}{}
		if strings.TrimSpace(s.HFRepo) == "" || strings.TrimSpace(s.LocalModelTag) == "" {
			return fmt.Errorf("sockets config: socket %q requires hf_repo and local_model_tag", id)
		}
		if !provenance.IsPermissiveOpenLicense(strings.TrimSpace(s.License)) {
			return fmt.Errorf(
				"%w: socket %q declares non-permissive license %q (clean-room sockets require Apache-2.0, MIT, or CC0-1.0)",
				ErrCleanRoomViolation, id, s.License,
			)
		}
		if len(s.TargetModules) == 0 {
			return fmt.Errorf("sockets config: socket %q requires non-empty target_modules", id)
		}
		if s.DefaultLoRARank <= 0 || s.DefaultLoRAAlpha <= 0 || s.DefaultMaxSeqLen < 512 {
			return fmt.Errorf("sockets config: socket %q has invalid rank/alpha/max_seq_len", id)
		}
	}
	return nil
}

// Lookup finds a BaseSocketSpec by exact socket ID (case-insensitive).
func (c *SocketsConfig) Lookup(socketID string) (BaseSocketSpec, error) {
	if c == nil {
		c = DefaultSocketsConfig()
	}
	want := strings.TrimSpace(socketID)
	for _, s := range c.Sockets {
		if strings.EqualFold(strings.TrimSpace(s.ID), want) {
			cp := s
			cp.TargetModules = append([]string(nil), s.TargetModules...)
			return cp, nil
		}
	}
	return BaseSocketSpec{}, fmt.Errorf("%w: %q", ErrUnknownBaseSocket, want)
}
