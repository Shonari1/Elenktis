package core

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// ValidateUTF8 verifies that data is valid UTF-8 and returns the decoded string.
func ValidateUTF8(data []byte) (string, error) {
	if !utf8.Valid(data) {
		return "", fmt.Errorf("invalid UTF-8 byte sequence")
	}
	return string(data), nil
}

// RuneCount returns the Unicode scalar count of s.
func RuneCount(s string) int {
	return utf8.RuneCountInString(s)
}

// Chars returns the Unicode scalar characters of s as single-rune strings.
func Chars(s string) []string {
	out := make([]string, 0, utf8.RuneCountInString(s))
	for _, r := range s {
		out = append(out, string(r))
	}
	return out
}

// Substring returns the slice of s spanning rune indices [start, end).
func Substring(s string, start, end int) (string, error) {
	runes := []rune(s)
	if start < 0 || end < start || end > len(runes) {
		return "", fmt.Errorf("substring bounds [%d:%d] out of range (len=%d)", start, end, len(runes))
	}
	return string(runes[start:end]), nil
}

// Format interpolates `{}` placeholders in tmpl sequentially with args.
func Format(tmpl string, args ...string) string {
	if len(args) == 0 {
		return tmpl
	}
	var b strings.Builder
	argIdx := 0
	for i := 0; i < len(tmpl); i++ {
		if i+1 < len(tmpl) && tmpl[i] == '{' && tmpl[i+1] == '}' && argIdx < len(args) {
			b.WriteString(args[argIdx])
			argIdx++
			i++
			continue
		}
		b.WriteByte(tmpl[i])
	}
	return b.String()
}

// Trim strips leading and trailing Unicode whitespace.
func Trim(s string) string { return strings.TrimSpace(s) }

// Contains reports whether substr is within s.
func Contains(s, substr string) bool { return strings.Contains(s, substr) }

// StartsWith reports whether s starts with prefix.
func StartsWith(s, prefix string) bool { return strings.HasPrefix(s, prefix) }

// EndsWith reports whether s ends with suffix.
func EndsWith(s, suffix string) bool { return strings.HasSuffix(s, suffix) }

// Split splits s around sep.
func Split(s, sep string) []string { return strings.Split(s, sep) }

// ToUpper converts s to Unicode uppercase.
func ToUpper(s string) string { return strings.ToUpper(s) }

// ToLower converts s to Unicode lowercase.
func ToLower(s string) string { return strings.ToLower(s) }
