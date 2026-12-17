package core

import (
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
)

const RedactedPlaceholder = "[REDACTED]"

var (
	sensitiveKeyNames = []string{
		"password", "passwd", "secret", "private_key", "privkey",
		"bearer", "authorization", "cookie", "set-cookie", "signature",
		"access_token", "refresh_token", "api_key", "apikey", "token",
	}
	bearerPattern   = regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._\-+/=]+`)
	pemKeyPattern   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	kvSecretPattern = regexp.MustCompile(`(?i)\b(password|passwd|secret|private_key|access_token|refresh_token|api_key|token|cookie|set-cookie|authorization|signature)\s*[:=]\s*([^\s,;]+)`)
)

// RedactString strips secret tokens, PEM private keys, and sensitive key=value pairs.
func RedactString(s string) string {
	out := pemKeyPattern.ReplaceAllString(s, RedactedPlaceholder)
	out = bearerPattern.ReplaceAllString(out, "Bearer "+RedactedPlaceholder)
	out = kvSecretPattern.ReplaceAllString(out, "$1="+RedactedPlaceholder)
	return out
}

// RedactFields returns a new map with sensitive keys redacted before serialization.
func RedactFields(fields map[string]string) map[string]string {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		if IsSensitiveKey(k) {
			out[k] = RedactedPlaceholder
		} else {
			out[k] = RedactString(v)
		}
	}
	return out
}

// IsSensitiveKey reports whether key is a secret-bearing field name per Section 12.1.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, s := range sensitiveKeyNames {
		if lower == s || strings.Contains(lower, s) {
			return true
		}
	}
	return false
}

// LogEntry represents one structured, redacted log event.
type LogEntry struct {
	Timestamp string            `json:"timestamp"`
	Level     string            `json:"level"`
	Message   string            `json:"message"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// StructuredLogger emits redacted JSON log lines to an optional io.Writer.
type StructuredLogger struct {
	mu      sync.Mutex
	writer  io.Writer
	entries []LogEntry
}

// NewStructuredLogger constructs a StructuredLogger writing to w (may be nil).
func NewStructuredLogger(w io.Writer) *StructuredLogger {
	return &StructuredLogger{writer: w}
}

// Log records a redacted structured entry.
func (l *StructuredLogger) Log(level, msg string, fields map[string]string) LogEntry {
	entry := LogEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     strings.ToUpper(level),
		Message:   RedactString(msg),
		Fields:    RedactFields(fields),
	}
	if l == nil {
		return entry
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, entry)
	if l.writer != nil {
		b, _ := json.Marshal(entry)
		_, _ = l.writer.Write(append(b, '\n'))
	}
	return entry
}

// Entries returns a copy of logged entries.
func (l *StructuredLogger) Entries() []LogEntry {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make([]LogEntry, len(l.entries))
	copy(cp, l.entries)
	return cp
}
