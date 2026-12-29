// Package mcp wraps the official pure-Go Model Context Protocol SDK
// (github.com/modelcontextprotocol/go-sdk/mcp) with Galt's KV-cache schema
// canonicalizer, Cartridge tool allowlists, and `galt mcp serve` server.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/galtops/galt/internal/providers"
)

// defaultEmptyObjectSchema is the canonicalized empty JSON Schema object
// (lexicographically sorted keys: "properties" before "type").
const defaultEmptyObjectSchema = `{"properties":{},"type":"object"}`

// CanonicalizeJSONSchema decodes raw JSON Schema bytes with json.Decoder.UseNumber
// (preserving exact integer tokens like minimum: 0 instead of turning them into
// floating-point values or losing 64-bit integer precision) and re-encodes
// compact JSON with every nested object's keys sorted lexicographically.
//
// Empty, whitespace-only, or JSON null inputs default to {"properties":{},"type":"object"}
// (the canonical form of {"type":"object","properties":{}}).
func CanonicalizeJSONSchema(raw []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(defaultEmptyObjectSchema), nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("canonicalize json schema: decode: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("canonicalize json schema: unexpected trailing JSON value")
		}
		return nil, fmt.Errorf("canonicalize json schema: trailing data: %w", err)
	}

	if val == nil {
		return json.RawMessage(defaultEmptyObjectSchema), nil
	}

	var buf bytes.Buffer
	buf.Grow(len(trimmed))
	if err := writeCanonicalJSON(&buf, val); err != nil {
		return nil, fmt.Errorf("canonicalize json schema: encode: %w", err)
	}
	return json.RawMessage(buf.Bytes()), nil
}

// CanonicalizeTools normalizes a slice of OpenAI/TurnCompleter tool definitions
// so bytes 0..N of the tool-schema prefix remain bit-for-bit deterministic
// across turns and process restarts:
//   - Forces Type = "function"
//   - Canonicalizes every Function.Parameters JSON Schema with sorted keys
//   - Sorts tools lexicographically by Function.Name without mutating the input slice
func CanonicalizeTools(tools []providers.ToolDef) ([]providers.ToolDef, error) {
	out := make([]providers.ToolDef, len(tools))
	for i, t := range tools {
		name := strings.TrimSpace(t.Function.Name)
		if name == "" {
			return nil, fmt.Errorf("canonicalize tools: tools[%d].function.name is required", i)
		}
		canonParams, err := CanonicalizeJSONSchema(t.Function.Parameters)
		if err != nil {
			return nil, fmt.Errorf("canonicalize tools (%s): %w", name, err)
		}
		out[i] = providers.ToolDef{
			Type: "function",
			Function: providers.ToolFunctionDef{
				Name:        name,
				Description: t.Function.Description,
				Parameters:  canonParams,
			},
		}
	}

	slices.SortStableFunc(out, func(a, b providers.ToolDef) int {
		if cmp := strings.Compare(a.Function.Name, b.Function.Name); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Function.Description, b.Function.Description); cmp != 0 {
			return cmp
		}
		return bytes.Compare(a.Function.Parameters, b.Function.Parameters)
	})
	return out, nil
}

// writeCanonicalJSON recursively writes v as compact RFC 8259 JSON with all
// map keys sorted in deterministic lexicographical byte order.
func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case json.Number:
		encoded, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(encoded)
		return nil
	case string:
		encoded, err := json.Marshal(val)
		if err != nil {
			return err
		}
		buf.Write(encoded)
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			keyBytes, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(keyBytes)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		encoded, err := json.Marshal(val)
		if err != nil {
			return err
		}
		canon, err := CanonicalizeJSONSchema(encoded)
		if err != nil {
			return err
		}
		buf.Write(canon)
		return nil
	}
}
