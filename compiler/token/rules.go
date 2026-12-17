package token

import (
	"fmt"
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SourceLimits defines configurable Stage 1/2 resource bounds for source files.
type SourceLimits struct {
	MaxFileBytes    int
	MaxTokens       int
	MaxNestingDepth int
	MaxStringBytes  int
}

// DefaultSourceLimits returns conservative limits for safe compilation.
func DefaultSourceLimits() SourceLimits {
	return SourceLimits{
		MaxFileBytes:    4 * 1024 * 1024, // 4 MiB
		MaxTokens:       250_000,
		MaxNestingDepth: 128,
		MaxStringBytes:  1 * 1024 * 1024, // 1 MiB
	}
}

var durationUnits = map[string]int64{
	"ns": 1,
	"us": 1_000,
	"ms": 1_000_000,
	"s":  1_000_000_000,
	"m":  60 * 1_000_000_000,
	"h":  3600 * 1_000_000_000,
}

var sizeUnits = map[string]uint64{
	"B":   1,
	"KB":  1_000,
	"MB":  1_000_000,
	"GB":  1_000_000_000,
	"KiB": 1024,
	"MiB": 1024 * 1024,
	"GiB": 1024 * 1024 * 1024,
}

// IsValidIdentifier validates Section 1.4 identifier syntax: [A-Za-z_][A-Za-z0-9_]*.
func IsValidIdentifier(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// IsSnakeCase reports whether an identifier follows snake_case convention (Section 1.1).
func IsSnakeCase(s string) bool {
	if !IsValidIdentifier(s) || strings.HasPrefix(s, "_") || strings.HasSuffix(s, "_") || strings.Contains(s, "__") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return false
		}
	}
	return true
}

// IsPascalCase reports whether an identifier follows PascalCase convention (Section 1.1).
func IsPascalCase(s string) bool {
	if !IsValidIdentifier(s) {
		return false
	}
	if s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	return !strings.Contains(s, "_")
}

// IsValidIntLiteral validates Section 1.4 integer literals (decimal, 0x, 0b; underscores between digits only).
func IsValidIntLiteral(s string) bool {
	if len(s) == 0 {
		return false
	}
	base := 10
	digits := s
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if s[1] == 'X' {
			// Section 1.4 specifies lowercase 0x / 0b prefixes.
			return false
		}
		base = 16
		digits = s[2:]
	} else if strings.HasPrefix(s, "0b") || strings.HasPrefix(s, "0B") {
		if s[1] == 'B' {
			return false
		}
		base = 2
		digits = s[2:]
	}
	return validDigits(digits, base)
}

func validDigits(digits string, base int) bool {
	if len(digits) == 0 {
		return false
	}
	prevUnderscore := false
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if c == '_' {
			if i == 0 || i == len(digits)-1 || prevUnderscore {
				return false
			}
			prevUnderscore = true
			continue
		}
		prevUnderscore = false
		if !isDigitForBase(c, base) {
			return false
		}
	}
	return true
}

func isDigitForBase(c byte, base int) bool {
	switch base {
	case 2:
		return c == '0' || c == '1'
	case 10:
		return c >= '0' && c <= '9'
	case 16:
		return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
	default:
		return false
	}
}

// IsValidFloatLiteral validates Section 1.4 decimal floating-point literals.
// NaN and Infinity are explicitly not numeric literals.
func IsValidFloatLiteral(s string) bool {
	if len(s) == 0 {
		return false
	}
	dotIdx := strings.IndexByte(s, '.')
	expIdx := strings.IndexAny(s, "eE")
	if dotIdx == -1 && expIdx == -1 {
		return false
	}
	if dotIdx != -1 && expIdx != -1 && expIdx < dotIdx {
		return false
	}

	intEnd := len(s)
	if dotIdx != -1 {
		intEnd = dotIdx
	} else if expIdx != -1 {
		intEnd = expIdx
	}
	if !validDigits(s[:intEnd], 10) {
		return false
	}

	if dotIdx != -1 {
		fracEnd := len(s)
		if expIdx != -1 {
			fracEnd = expIdx
		}
		if !validDigits(s[dotIdx+1:fracEnd], 10) {
			return false
		}
	}

	if expIdx != -1 {
		expPart := s[expIdx+1:]
		if len(expPart) == 0 {
			return false
		}
		if expPart[0] == '+' || expPart[0] == '-' {
			expPart = expPart[1:]
		}
		if !validDigits(expPart, 10) {
			return false
		}
	}
	return true
}

// ParseDurationLiteral validates and converts a Section 1.4 duration literal to nanoseconds.
func ParseDurationLiteral(s string) (int64, error) {
	numStr, unit, ok := splitNumericSuffix(s)
	if !ok {
		return 0, fmt.Errorf("invalid duration literal %q", s)
	}
	mult, ok := durationUnits[unit]
	if !ok {
		return 0, fmt.Errorf("unknown duration unit %q in %q", unit, s)
	}
	if !validDigits(numStr, 10) {
		return 0, fmt.Errorf("invalid integer prefix in duration literal %q", s)
	}
	clean := strings.ReplaceAll(numStr, "_", "")
	val, ok := new(big.Int).SetString(clean, 10)
	if !ok {
		return 0, fmt.Errorf("invalid duration magnitude %q", s)
	}
	prod := new(big.Int).Mul(val, big.NewInt(mult))
	if !prod.IsInt64() {
		return 0, fmt.Errorf("duration literal %q overflows Int64 nanoseconds", s)
	}
	return prod.Int64(), nil
}

// ParseSizeLiteral validates and converts a Section 1.4 size literal to bytes.
// Decimal units (KB, MB, GB) use base 1000; binary units (KiB, MiB, GiB) use base 1024.
func ParseSizeLiteral(s string) (uint64, error) {
	numStr, unit, ok := splitNumericSuffix(s)
	if !ok {
		return 0, fmt.Errorf("invalid size literal %q", s)
	}
	mult, ok := sizeUnits[unit]
	if !ok {
		return 0, fmt.Errorf("unknown size unit %q in %q", unit, s)
	}
	if !validDigits(numStr, 10) {
		return 0, fmt.Errorf("invalid integer prefix in size literal %q", s)
	}
	clean := strings.ReplaceAll(numStr, "_", "")
	val, ok := new(big.Int).SetString(clean, 10)
	if !ok {
		return 0, fmt.Errorf("invalid size magnitude %q", s)
	}
	prod := new(big.Int).Mul(val, new(big.Int).SetUint64(mult))
	if !prod.IsUint64() {
		return 0, fmt.Errorf("size literal %q overflows UInt64 bytes", s)
	}
	return prod.Uint64(), nil
}

func splitNumericSuffix(s string) (num string, unit string, ok bool) {
	if len(s) < 2 {
		return "", "", false
	}
	split := len(s)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		split = i
		break
	}
	if split == 0 || split == len(s) {
		return "", "", false
	}
	return s[:split], s[split:], true
}

// UnescapeString validates and decodes a Section 1.4 string literal interior (without outer quotes).
func UnescapeString(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("string literal contains invalid UTF-8")
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			r, w := utf8.DecodeRuneInString(raw[i:])
			b.WriteRune(r)
			i += w
			continue
		}
		if i+1 >= len(raw) {
			return "", fmt.Errorf("unterminated escape sequence at end of string")
		}
		switch raw[i+1] {
		case '\\':
			b.WriteByte('\\')
			i += 2
		case '"':
			b.WriteByte('"')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'u':
			if i+2 >= len(raw) || raw[i+2] != '{' {
				return "", fmt.Errorf("expected '{' after \\u escape")
			}
			closeIdx := strings.IndexByte(raw[i+3:], '}')
			if closeIdx < 1 || closeIdx > 6 {
				return "", fmt.Errorf("invalid \\u{HEX} escape length")
			}
			hexPart := raw[i+3 : i+3+closeIdx]
			var cp rune
			for j := 0; j < len(hexPart); j++ {
				h := hexPart[j]
				var nibble rune
				switch {
				case h >= '0' && h <= '9':
					nibble = rune(h - '0')
				case h >= 'a' && h <= 'f':
					nibble = rune(h-'a') + 10
				case h >= 'A' && h <= 'F':
					nibble = rune(h-'A') + 10
				default:
					return "", fmt.Errorf("invalid hex digit %q in \\u{...} escape", h)
				}
				cp = (cp << 4) | nibble
			}
			if !utf8.ValidRune(cp) || cp > unicode.MaxRune {
				return "", fmt.Errorf("invalid Unicode scalar value U+%X", cp)
			}
			b.WriteRune(cp)
			i = i + 3 + closeIdx + 1
		default:
			return "", fmt.Errorf("invalid escape sequence \\%c", raw[i+1])
		}
	}
	return b.String(), nil
}
