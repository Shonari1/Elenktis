// Package source provides UTF-8 source file representation, byte/line/column
// spans, and structured compiler diagnostics matching Section 11 of the spec.
package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// DefaultMaxDiagnostics bounds diagnostic accumulation on malformed input.
const DefaultMaxDiagnostics = 256

var (
	// ErrInvalidUTF8 indicates source bytes are not valid UTF-8.
	ErrInvalidUTF8 = errors.New("source content is not valid UTF-8")
	// ErrSourceTooLarge indicates source exceeds configured maximum byte size.
	ErrSourceTooLarge = errors.New("source file exceeds maximum allowed size")
)

// Severity identifies the severity level of a compiler or CLI diagnostic.
type Severity string

const (
	SeverityError   Severity = "ERROR"
	SeverityWarning Severity = "WARNING"
	SeverityNote    Severity = "NOTE"
)

// Position represents a 1-based line/column and 0-based byte offset in a source file.
type Position struct {
	Offset int  `json:"offset"`
	Line   uint `json:"line"`
	Column uint `json:"column"`
}

// Span represents a half-open range [Start, End) in a named source file.
type Span struct {
	File  string   `json:"file"`
	Start Position `json:"start"`
	End   Position `json:"end"`
}

// DiagnosticNote attaches supplemental context to a Diagnostic.
type DiagnosticNote struct {
	Message     string `json:"message"`
	File        string `json:"file,omitempty"`
	StartLine   uint   `json:"start_line,omitempty"`
	StartColumn uint   `json:"start_column,omitempty"`
	EndLine     uint   `json:"end_line,omitempty"`
	EndColumn   uint   `json:"end_column,omitempty"`
}

// Diagnostic implements the normative Section 11 compiler diagnostic contract.
type Diagnostic struct {
	Code        string           `json:"code"`
	Severity    Severity         `json:"severity"`
	Message     string           `json:"message"`
	File        string           `json:"file"`
	StartLine   uint             `json:"start_line"`
	StartColumn uint             `json:"start_column"`
	EndLine     uint             `json:"end_line"`
	EndColumn   uint             `json:"end_column"`
	Notes       []DiagnosticNote `json:"notes"`
	Help        *string          `json:"help"`
}

// NewDiagnostic constructs a Diagnostic from a code, severity, message, and span.
func NewDiagnostic(code string, severity Severity, message string, span Span) Diagnostic {
	return Diagnostic{
		Code:        code,
		Severity:    severity,
		Message:     message,
		File:        span.File,
		StartLine:   span.Start.Line,
		StartColumn: span.Start.Column,
		EndLine:     span.End.Line,
		EndColumn:   span.End.Column,
		Notes:       []DiagnosticNote{},
		Help:        nil,
	}
}

// WithHelp attaches an optional remediation hint to the diagnostic.
func (d Diagnostic) WithHelp(help string) Diagnostic {
	h := help
	d.Help = &h
	return d
}

// WithNote appends a supplemental note to the diagnostic.
func (d Diagnostic) WithNote(note DiagnosticNote) Diagnostic {
	notes := make([]DiagnosticNote, len(d.Notes)+1)
	copy(notes, d.Notes)
	notes[len(d.Notes)] = note
	d.Notes = notes
	return d
}

// FormatText renders the diagnostic in deterministic human-readable form.
func (d Diagnostic) FormatText() string {
	var b strings.Builder
	if d.File != "" && d.StartLine > 0 {
		fmt.Fprintf(&b, "%s:%d:%d: ", d.File, d.StartLine, d.StartColumn)
	} else if d.File != "" {
		fmt.Fprintf(&b, "%s: ", d.File)
	}
	fmt.Fprintf(&b, "%s[%s]: %s", d.Severity, d.Code, d.Message)
	for _, note := range d.Notes {
		if note.File != "" && note.StartLine > 0 {
			fmt.Fprintf(&b, "\n  note (%s:%d:%d): %s", note.File, note.StartLine, note.StartColumn, note.Message)
		} else {
			fmt.Fprintf(&b, "\n  note: %s", note.Message)
		}
	}
	if d.Help != nil && *d.Help != "" {
		fmt.Fprintf(&b, "\n  help: %s", *d.Help)
	}
	return b.String()
}

// SourceFile stores validated UTF-8 source bytes and precomputed line start offsets.
type SourceFile struct {
	Path       string
	Content    []byte
	lineStarts []int
}

// NewSourceFile validates UTF-8 and optional size limits, indexing line offsets.
func NewSourceFile(path string, content []byte, maxBytes int) (*SourceFile, error) {
	if maxBytes > 0 && len(content) > maxBytes {
		return nil, ErrSourceTooLarge
	}
	if !utf8.Valid(content) {
		return nil, ErrInvalidUTF8
	}
	copied := make([]byte, len(content))
	copy(copied, content)

	starts := []int{0}
	for i, b := range copied {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}

	return &SourceFile{
		Path:       path,
		Content:    copied,
		lineStarts: starts,
	}, nil
}

// PositionAt converts a 0-based byte offset into a 1-based line and column Position.
func (sf *SourceFile) PositionAt(offset int) Position {
	if offset < 0 {
		offset = 0
	}
	if offset > len(sf.Content) {
		offset = len(sf.Content)
	}
	lineIdx := sort.Search(len(sf.lineStarts), func(i int) bool {
		return sf.lineStarts[i] > offset
	}) - 1
	if lineIdx < 0 {
		lineIdx = 0
	}
	lineStart := sf.lineStarts[lineIdx]
	col := uint(utf8.RuneCount(sf.Content[lineStart:offset])) + 1
	return Position{
		Offset: offset,
		Line:   uint(lineIdx + 1),
		Column: col,
	}
}

// SpanFromOffsets constructs a Span covering [startOffset, endOffset) in the file.
func (sf *SourceFile) SpanFromOffsets(startOffset, endOffset int) Span {
	if endOffset < startOffset {
		endOffset = startOffset
	}
	return Span{
		File:  sf.Path,
		Start: sf.PositionAt(startOffset),
		End:   sf.PositionAt(endOffset),
	}
}

// DiagnosticBag collects bounded diagnostics safely across compiler stages.
type DiagnosticBag struct {
	mu        sync.Mutex
	maxCount  int
	truncated bool
	items     []Diagnostic
}

// NewDiagnosticBag creates a bounded DiagnosticBag.
func NewDiagnosticBag(maxCount int) *DiagnosticBag {
	if maxCount <= 0 {
		maxCount = DefaultMaxDiagnostics
	}
	return &DiagnosticBag{
		maxCount: maxCount,
		items:    make([]Diagnostic, 0),
	}
}

// Add appends a diagnostic unless the bounded limit has been reached.
func (b *DiagnosticBag) Add(d Diagnostic) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d.Notes == nil {
		d.Notes = []DiagnosticNote{}
	}
	if len(b.items) >= b.maxCount {
		b.truncated = true
		return
	}
	b.items = append(b.items, d)
}

// HasErrors reports whether any recorded diagnostic has ERROR severity.
func (b *DiagnosticBag) HasErrors() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range b.items {
		if d.Severity == SeverityError {
			return true
		}
	}
	return false
}

// Truncated reports whether additional diagnostics were dropped due to the cap.
func (b *DiagnosticBag) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// Diagnostics returns a deterministically ordered copy of all diagnostics.
func (b *DiagnosticBag) Diagnostics() []Diagnostic {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Diagnostic, len(b.items))
	copy(out, b.items)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].StartLine != out[j].StartLine {
			return out[i].StartLine < out[j].StartLine
		}
		if out[i].StartColumn != out[j].StartColumn {
			return out[i].StartColumn < out[j].StartColumn
		}
		if out[i].Severity != out[j].Severity {
			return out[i].Severity < out[j].Severity
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// MarshalJSON serializes the diagnostics slice as deterministic JSON.
func (b *DiagnosticBag) MarshalJSON() ([]byte, error) {
	return json.Marshal(b.Diagnostics())
}
