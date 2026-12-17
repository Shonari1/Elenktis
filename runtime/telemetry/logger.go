package telemetry

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"elenktis/stdlib/core"
)

var (
	jwtPattern       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b`)
	urlUserInfoRegex = regexp.MustCompile(`(?i)(https?://)([^/@\s]+):([^/@\s]+)@`)
	sigInputPattern  = regexp.MustCompile(`(?i)\b(signature-input|x-signature|sig1)\s*[:=]\s*([^\s,;]+)`)
)

// RedactText applies core secret redaction plus JWT, URL userinfo, and HTTP signature scrubbing.
func RedactText(s string) string {
	if s == "" {
		return ""
	}
	out := core.RedactString(s)
	out = urlUserInfoRegex.ReplaceAllString(out, "${1}"+core.RedactedPlaceholder+"@")
	out = jwtPattern.ReplaceAllString(out, core.RedactedPlaceholder)
	out = sigInputPattern.ReplaceAllString(out, "$1="+core.RedactedPlaceholder)
	return out
}

// PseudonymizeSubject hashes an authenticated subject ID with an optional instance salt
// so audit logs can correlate subjects without writing raw identifiers or tokens.
func PseudonymizeSubject(subject, salt string) string {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return ""
	}
	h := sha512.Sum512([]byte(salt + "\x00" + subject))
	return "sub_" + hex.EncodeToString(h[:8])
}

// LogRecord is a structured, pre-redacted JSON log entry emitted to telemetry writers.
type LogRecord struct {
	Timestamp string            `json:"timestamp"`
	Level     string            `json:"level"`
	Component string            `json:"component,omitempty"`
	Event     string            `json:"event"`
	RequestID string            `json:"request_id,omitempty"`
	TraceID   string            `json:"trace_id,omitempty"`
	SpanID    string            `json:"span_id,omitempty"`
	Message   string            `json:"message,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
}

// Logger writes single-line redacted JSON records and keeps an optional bounded in-memory ring.
type Logger struct {
	mu         sync.Mutex
	writer     io.Writer
	component  string
	maxEntries int
	entries    []LogRecord
}

// NewLogger constructs a structured redacted JSON logger. Zero maxEntries disables buffering.
func NewLogger(component string, w io.Writer, maxEntries int) *Logger {
	if maxEntries < 0 {
		maxEntries = 0
	}
	return &Logger{
		component:  strings.TrimSpace(component),
		writer:     w,
		maxEntries: maxEntries,
	}
}

// Emit scrubs sensitive values before serialization and writes one JSON line to the configured writer.
func (l *Logger) Emit(level, event, reqID, traceID, spanID, msg string, fields map[string]string) LogRecord {
	rec := LogRecord{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Level:     strings.ToUpper(strings.TrimSpace(level)),
		Event:     strings.TrimSpace(event),
		RequestID: strings.TrimSpace(reqID),
		TraceID:   strings.TrimSpace(traceID),
		SpanID:    strings.TrimSpace(spanID),
		Message:   RedactText(msg),
	}
	if rec.Level == "" {
		rec.Level = "INFO"
	}
	if l != nil {
		rec.Component = l.component
	}
	if len(fields) > 0 {
		clean := make(map[string]string, len(fields))
		for k, v := range fields {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "" || lk == "body" || lk == "raw_body" || core.IsSensitiveKey(lk) {
				if lk != "" {
					clean[k] = core.RedactedPlaceholder
				}
				continue
			}
			clean[k] = RedactText(v)
		}
		rec.Fields = clean
	}

	if l == nil {
		return rec
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxEntries > 0 {
		if len(l.entries) >= l.maxEntries {
			copy(l.entries, l.entries[1:])
			l.entries[len(l.entries)-1] = rec
		} else {
			l.entries = append(l.entries, rec)
		}
	}
	if l.writer != nil {
		b, err := json.Marshal(rec)
		if err == nil {
			_, _ = l.writer.Write(append(b, '\n'))
		}
	}
	return rec
}

// EmitStruct scrubs sensitive string fields inside any JSON-serializable struct and writes it as a JSON line.
func (l *Logger) EmitStruct(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	scrubJSONMap(m)
	clean, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if l == nil || l.writer == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.writer.Write(append(clean, '\n'))
	return err
}

func scrubJSONMap(m map[string]any) {
	for k, v := range m {
		if k == "body" || k == "raw_body" || core.IsSensitiveKey(k) {
			m[k] = core.RedactedPlaceholder
			continue
		}
		switch tv := v.(type) {
		case string:
			m[k] = RedactText(tv)
		case map[string]any:
			scrubJSONMap(tv)
		}
	}
}

// Entries returns buffered LogRecords in chronological order when buffering is enabled.
func (l *Logger) Entries() []LogRecord {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make([]LogRecord, len(l.entries))
	copy(cp, l.entries)
	return cp
}
