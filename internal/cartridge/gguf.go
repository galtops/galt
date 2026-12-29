package cartridge

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const (
	// GGUFMagic is the 4-byte ASCII magic header ("GGUF") at offset 0 of every
	// valid llama.cpp GGUF model or LoRA adapter file.
	GGUFMagic = "GGUF"

	// ggufHeaderBytes is the fixed 24-byte GGUF v2/v3 binary header:
	//   [0..3]   magic ("GGUF")
	//   [4..7]   version (uint32 little-endian: 2 or 3)
	//   [8..15]  tensor_count (uint64 little-endian)
	//   [16..23] metadata_kv_count (uint64 little-endian)
	ggufHeaderBytes = 24

	maxGGUFTensorCount = 1 << 20
	maxGGUFKVCount     = 1 << 20
)

// ErrInvalidGGUF is returned when an adapter_gguf file is missing, is a symlink,
// or fails binary GGUF v2/v3 header validation.
var ErrInvalidGGUF = errors.New("cartridge: invalid GGUF adapter file")

// GGUFHeader captures the parsed 24-byte header of a validated GGUF file.
type GGUFHeader struct {
	Version         uint32 `json:"version"`
	TensorCount     uint64 `json:"tensor_count"`
	MetadataKVCount uint64 `json:"metadata_kv_count"`
	FileSizeBytes   int64  `json:"file_size_bytes"`
}

// ValidateGGUFFile opens path with O_NOFOLLOW, verifies it is a non-empty
// regular file, and validates its 24-byte GGUF v2/v3 binary header.
func ValidateGGUFFile(path string) (GGUFHeader, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return GGUFHeader{}, fmt.Errorf("%w: empty path", ErrInvalidGGUF)
	}
	f, err := os.OpenFile(trimmed, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return GGUFHeader{}, fmt.Errorf("%w: %w: symlinked GGUF %q is not allowed", ErrInvalidGGUF, ErrPathEscapesCartridge, trimmed)
		}
		return GGUFHeader{}, fmt.Errorf("open GGUF %q: %w", trimmed, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return GGUFHeader{}, fmt.Errorf("stat GGUF %q: %w", trimmed, err)
	}
	if !fi.Mode().IsRegular() {
		return GGUFHeader{}, fmt.Errorf("%w: %q is not a regular file", ErrInvalidGGUF, trimmed)
	}
	if fi.Size() < ggufHeaderBytes {
		return GGUFHeader{}, fmt.Errorf("%w: %q is too small (%d bytes < %d)", ErrInvalidGGUF, trimmed, fi.Size(), ggufHeaderBytes)
	}

	var hdr [ggufHeaderBytes]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return GGUFHeader{}, fmt.Errorf("%w: read header %q: %v", ErrInvalidGGUF, trimmed, err)
	}
	if string(hdr[0:4]) != GGUFMagic {
		return GGUFHeader{}, fmt.Errorf("%w: %q bad magic %q (expected %q)", ErrInvalidGGUF, trimmed, string(hdr[0:4]), GGUFMagic)
	}

	ver := binary.LittleEndian.Uint32(hdr[4:8])
	if ver != 2 && ver != 3 {
		return GGUFHeader{}, fmt.Errorf("%w: %q unsupported GGUF version %d (expected 2 or 3)", ErrInvalidGGUF, trimmed, ver)
	}

	tensors := binary.LittleEndian.Uint64(hdr[8:16])
	kvCount := binary.LittleEndian.Uint64(hdr[16:24])
	if tensors == 0 || tensors > maxGGUFTensorCount {
		return GGUFHeader{}, fmt.Errorf("%w: %q invalid tensor_count %d", ErrInvalidGGUF, trimmed, tensors)
	}
	if kvCount > maxGGUFKVCount {
		return GGUFHeader{}, fmt.Errorf("%w: %q excessive metadata_kv_count %d", ErrInvalidGGUF, trimmed, kvCount)
	}

	return GGUFHeader{
		Version:         ver,
		TensorCount:     tensors,
		MetadataKVCount: kvCount,
		FileSizeBytes:   fi.Size(),
	}, nil
}

// AdapterGGUFPath resolves runtime.adapter_gguf with strict symlink and
// path-traversal containment inside the Cartridge directory and validates its
// binary GGUF header when present on disk.
//
// When runtime.mode == "adapter", a missing or invalid GGUF file fails closed
// with ErrInvalidGGUF.
func (c *Cartridge) AdapterGGUFPath() (string, bool, error) {
	if c == nil {
		return "", false, nil
	}
	rel := strings.TrimSpace(c.Manifest.Runtime.AdapterGGUF)
	isAdapterMode := strings.EqualFold(strings.TrimSpace(c.Manifest.Runtime.Mode), ModeAdapter)
	if c.IsEncrypted() || strings.TrimSpace(c.Dir) == "" {
		if isAdapterMode || rel != "" {
			return "", false, fmt.Errorf("%w: encrypted commercial cartridge %q cannot load on-disk adapter_gguf", ErrInvalidGGUF, c.Name())
		}
		return "", false, nil
	}
	if rel == "" {
		if isAdapterMode {
			return "", false, fmt.Errorf("%w: cartridge %q has runtime.mode=adapter without runtime.adapter_gguf", ErrInvalidGGUF, c.Name())
		}
		return "", false, nil
	}
	resolved, err := resolveContainedPath(c.Dir, rel, false, false)
	if err != nil {
		return "", false, err
	}
	if _, statErr := os.Lstat(resolved); errors.Is(statErr, os.ErrNotExist) {
		if isAdapterMode {
			return "", false, fmt.Errorf("%w: cartridge %q adapter_gguf %q does not exist on disk", ErrInvalidGGUF, c.Name(), rel)
		}
		return "", false, nil
	}
	if _, err := ValidateGGUFFile(resolved); err != nil {
		return "", false, err
	}
	return resolved, true, nil
}
