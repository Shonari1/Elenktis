package validation

import (
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

func isOptionalType(typ string) bool {
	return strings.HasSuffix(typ, "?") || (strings.HasPrefix(typ, "Option<") && strings.HasSuffix(typ, ">"))
}

func checkType(val any, typ string) error {
	if strings.HasSuffix(typ, "?") {
		if val == nil {
			return nil
		}
		typ = strings.TrimSuffix(typ, "?")
	} else if strings.HasPrefix(typ, "Option<") && strings.HasSuffix(typ, ">") {
		if val == nil {
			return nil
		}
		typ = typ[len("Option<") : len(typ)-1]
	}

	if val == nil {
		return fmt.Errorf("unexpected null for non-optional %s", typ)
	}

	if strings.HasPrefix(typ, "[") && strings.HasSuffix(typ, "]") {
		elemTyp := typ[1 : len(typ)-1]
		arr, ok := val.([]any)
		if !ok {
			return fmt.Errorf("expected array %s", typ)
		}
		for i, el := range arr {
			if err := checkType(el, elemTyp); err != nil {
				return fmt.Errorf("index %d: %w", i, err)
			}
		}
		return nil
	}
	if (strings.HasPrefix(typ, "Array<") || strings.HasPrefix(typ, "List<")) && strings.HasSuffix(typ, ">") {
		inner := typ[strings.IndexByte(typ, '<')+1 : len(typ)-1]
		return checkType(val, "["+inner+"]")
	}
	if (strings.HasPrefix(typ, "Map<") || strings.HasPrefix(typ, "OrderedMap<")) && strings.HasSuffix(typ, ">") {
		inner := typ[strings.IndexByte(typ, '<')+1 : len(typ)-1]
		keyTyp, valTyp, ok := splitTopLevelComma(inner)
		if !ok {
			return fmt.Errorf("invalid map schema type %q", typ)
		}
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("expected object for %s", typ)
		}
		if err := validateMapKeyType(strings.TrimSpace(keyTyp)); err != nil {
			return err
		}
		valTyp = strings.TrimSpace(valTyp)
		for k, mv := range obj {
			if !utf8.ValidString(k) {
				return fmt.Errorf("invalid UTF-8 map key")
			}
			if err := checkType(mv, valTyp); err != nil {
				return fmt.Errorf("key %q: %w", k, err)
			}
		}
		return nil
	}

	switch typ {
	case "Bool":
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("expected Bool")
		}
	case "Int", "I8", "I16", "I32", "I64", "UInt", "U8", "U16", "U32", "U64":
		n, ok := val.(int64)
		if !ok {
			return fmt.Errorf("expected integer %s (no coercion)", typ)
		}
		if err := checkIntRange(n, typ); err != nil {
			return err
		}
	case "F32", "F64":
		var f float64
		switch x := val.(type) {
		case float64:
			f = x
		case int64:
			f = float64(x)
		default:
			return fmt.Errorf("expected float %s", typ)
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("non-finite %s value", typ)
		}
		if typ == "F32" && math.Abs(f) > math.MaxFloat32 {
			return fmt.Errorf("value out of range for F32")
		}
	case "String":
		s, ok := val.(string)
		if !ok || !utf8.ValidString(s) {
			return fmt.Errorf("expected valid UTF-8 String")
		}
	case "Bytes":
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("expected base64 Bytes string")
		}
		if _, err := base64.StdEncoding.DecodeString(s); err != nil {
			if _, urlErr := base64.RawURLEncoding.DecodeString(s); urlErr != nil {
				return fmt.Errorf("expected valid base64 Bytes")
			}
		}
	case "Duration":
		switch x := val.(type) {
		case string:
			if _, err := time.ParseDuration(x); err != nil {
				return fmt.Errorf("expected valid Duration string")
			}
		case int64:
			if x < 0 {
				return fmt.Errorf("duration nanoseconds cannot be negative")
			}
		default:
			return fmt.Errorf("expected Duration")
		}
	case "UUID":
		s, ok := val.(string)
		if !ok || !isValidUUID(s) {
			return fmt.Errorf("expected canonical UUID")
		}
	case "URL":
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("expected URL string")
		}
		if u, err := url.Parse(s); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid URL value")
		}
	case "IPAddress":
		s, ok := val.(string)
		if !ok || net.ParseIP(s) == nil {
			return fmt.Errorf("expected valid IPAddress")
		}
	case "Timestamp":
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("expected RFC3339 Timestamp string")
		}
		if _, err := time.Parse(time.RFC3339, s); err != nil {
			return fmt.Errorf("expected RFC3339 Timestamp")
		}
	default:
		return fmt.Errorf("unsupported schema type %q", typ)
	}
	return nil
}

func checkIntRange(n int64, typ string) error {
	switch typ {
	case "I8":
		if n < math.MinInt8 || n > math.MaxInt8 {
			return fmt.Errorf("value %d out of range for I8", n)
		}
	case "I16":
		if n < math.MinInt16 || n > math.MaxInt16 {
			return fmt.Errorf("value %d out of range for I16", n)
		}
	case "I32":
		if n < math.MinInt32 || n > math.MaxInt32 {
			return fmt.Errorf("value %d out of range for I32", n)
		}
	case "U8":
		if n < 0 || n > math.MaxUint8 {
			return fmt.Errorf("value %d out of range for U8", n)
		}
	case "U16":
		if n < 0 || n > math.MaxUint16 {
			return fmt.Errorf("value %d out of range for U16", n)
		}
	case "U32":
		if n < 0 || n > math.MaxUint32 {
			return fmt.Errorf("value %d out of range for U32", n)
		}
	case "U64", "UInt":
		if n < 0 {
			return fmt.Errorf("unsigned type %s cannot be negative", typ)
		}
	}
	return nil
}

func parseTypedQueryScalar(raw, typ string) (any, error) {
	base := strings.TrimSuffix(typ, "?")
	if strings.HasPrefix(base, "Option<") && strings.HasSuffix(base, ">") {
		base = base[len("Option<") : len(base)-1]
	}
	switch base {
	case "Bool":
		if raw == "true" {
			return true, nil
		}
		if raw == "false" {
			return false, nil
		}
		return nil, fmt.Errorf("expected Bool")
	case "Int", "I8", "I16", "I32", "I64", "UInt", "U8", "U16", "U32", "U64":
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("expected %s", base)
		}
		if err := checkIntRange(n, base); err != nil {
			return nil, err
		}
		return n, nil
	case "F32", "F64":
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("expected finite %s", base)
		}
		if base == "F32" && math.Abs(f) > math.MaxFloat32 {
			return nil, fmt.Errorf("value out of range for F32")
		}
		return f, nil
	default:
		if err := checkType(raw, base); err != nil {
			return nil, err
		}
		return raw, nil
	}
}

func splitTopLevelComma(s string) (string, string, bool) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<', '[':
			depth++
		case '>', ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				return s[:i], s[i+1:], true
			}
		}
	}
	return "", "", false
}

func validateMapKeyType(keyTyp string) error {
	switch keyTyp {
	case "String", "UUID", "URL", "IPAddress", "Timestamp", "Duration":
		return nil
	default:
		return fmt.Errorf("JSON object keys only support string-compatible map key types, got %q", keyTyp)
	}
}

func isValidUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
