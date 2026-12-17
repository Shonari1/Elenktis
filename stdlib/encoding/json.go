package encoding

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"unicode/utf8"
)

// StrictJSONLimits bounds strict JSON parsing to defend against DoS and differential parsing.
type StrictJSONLimits struct {
	MaxBytes       int
	MaxDepth       int
	MaxObjectKeys  int
	MaxArrayLength int
}

// DefaultStrictJSONLimits returns conservative Elenktis strict JSON limits.
func DefaultStrictJSONLimits() StrictJSONLimits {
	return StrictJSONLimits{
		MaxBytes:       1 << 20,
		MaxDepth:       64,
		MaxObjectKeys:  4096,
		MaxArrayLength: 16384,
	}
}

// DecodeJSONStrict parses raw JSON bytes enforcing valid UTF-8, finite numbers,
// bounded nesting/lengths, zero trailing data, and zero duplicate object keys.
func DecodeJSONStrict(raw []byte, lim StrictJSONLimits) (any, error) {
	if lim.MaxBytes <= 0 {
		lim = DefaultStrictJSONLimits()
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty JSON payload")
	}
	if len(raw) > lim.MaxBytes {
		return nil, fmt.Errorf("JSON payload exceeds limit (%d > %d)", len(raw), lim.MaxBytes)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("JSON payload contains invalid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := parseStrictValue(dec, 0, lim)
	if err != nil {
		return nil, err
	}
	if _, trailingErr := dec.Token(); trailingErr != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token")
	}
	return val, nil
}

func parseStrictValue(dec *json.Decoder, depth int, lim StrictJSONLimits) (any, error) {
	if depth > lim.MaxDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds maximum (%d)", lim.MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("invalid JSON token: %w", err)
	}
	return parseStrictFromToken(dec, tok, depth, lim)
}

func parseStrictFromToken(dec *json.Decoder, tok json.Token, depth int, lim StrictJSONLimits) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			seen := make(map[string]bool)
			for dec.More() {
				if len(seen) >= lim.MaxObjectKeys {
					return nil, fmt.Errorf("JSON object exceeds maximum keys (%d)", lim.MaxObjectKeys)
				}
				kTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("expected JSON object key: %w", err)
				}
				key, ok := kTok.(string)
				if !ok {
					return nil, fmt.Errorf("JSON object key must be string")
				}
				if seen[key] {
					return nil, fmt.Errorf("duplicate JSON object key %q", key)
				}
				seen[key] = true
				val, err := parseStrictValue(dec, depth+1, lim)
				if err != nil {
					return nil, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim('}') {
				return nil, fmt.Errorf("unterminated JSON object")
			}
			return obj, nil

		case '[':
			var arr []any
			for dec.More() {
				if len(arr) >= lim.MaxArrayLength {
					return nil, fmt.Errorf("JSON array exceeds maximum items (%d)", lim.MaxArrayLength)
				}
				el, err := parseStrictValue(dec, depth+1, lim)
				if err != nil {
					return nil, err
				}
				arr = append(arr, el)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				return nil, fmt.Errorf("unterminated JSON array")
			}
			return arr, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", t)
		}
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, nil
		}
		f, err := t.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("non-finite or invalid JSON number %q", t.String())
		}
		return f, nil
	case string, bool, nil:
		return t, nil
	default:
		return nil, fmt.Errorf("unsupported JSON token type %T", tok)
	}
}

// EncodeJSONStrict deterministically encodes v to UTF-8 JSON without HTML escaping.
func EncodeJSONStrict(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	return string(out), nil
}
