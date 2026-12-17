package source

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSourceFileValidUTF8AndPositions(t *testing.T) {
	content := []byte("module demo\nlet x = \"αβ\"\nreturn x\n")
	sf, err := NewSourceFile("demo.elen", content, 1024)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	pos := sf.PositionAt(0)
	if pos.Line != 1 || pos.Column != 1 || pos.Offset != 0 {
		t.Fatalf("unexpected start position: %+v", pos)
	}
	// Offset after "module demo\nlet x = \"" (21 bytes) -> line 2, column 10
	idx := strings.Index(string(content), "α")
	p2 := sf.PositionAt(idx)
	if p2.Line != 2 || p2.Column != 10 {
		t.Fatalf("expected line 2 col 10, got %+v", p2)
	}
	// After 2-byte rune 'α', column must advance by 1 rune, not 2 bytes.
	p3 := sf.PositionAt(idx + len("α"))
	if p3.Line != 2 || p3.Column != 11 {
		t.Fatalf("expected line 2 col 11, got %+v", p3)
	}
}

func TestSourceFileRejectsInvalidUTF8AndOversized(t *testing.T) {
	if _, err := NewSourceFile("bad.elen", []byte{0xff, 0xfe}, 100); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8, got %v", err)
	}
	if _, err := NewSourceFile("big.elen", []byte("123456"), 5); !errors.Is(err, ErrSourceTooLarge) {
		t.Fatalf("expected ErrSourceTooLarge, got %v", err)
	}
}

func TestDiagnosticJSONAndBagOrderingAndLimit(t *testing.T) {
	bag := NewDiagnosticBag(2)
	d1 := NewDiagnostic("ELEN-TYP-0002", SeverityError, "type mismatch", Span{
		File:  "b.elen",
		Start: Position{Line: 10, Column: 3},
		End:   Position{Line: 10, Column: 8},
	}).WithHelp("use Int").WithNote(DiagnosticNote{Message: "expected Int"})

	d2 := NewDiagnostic("ELEN-LEX-0001", SeverityWarning, "unused", Span{
		File:  "a.elen",
		Start: Position{Line: 1, Column: 1},
		End:   Position{Line: 1, Column: 4},
	})
	d3 := NewDiagnostic("ELEN-LEX-0002", SeverityError, "overflow cap", Span{
		File:  "c.elen",
		Start: Position{Line: 1, Column: 1},
		End:   Position{Line: 1, Column: 2},
	})

	bag.Add(d1)
	bag.Add(d2)
	bag.Add(d3)

	if !bag.Truncated() {
		t.Fatal("expected bag to be truncated at cap 2")
	}
	if !bag.HasErrors() {
		t.Fatal("expected HasErrors() to be true")
	}

	items := bag.Diagnostics()
	if len(items) != 2 {
		t.Fatalf("expected 2 diagnostics, got %d", len(items))
	}
	if items[0].File != "a.elen" || items[1].File != "b.elen" {
		t.Fatalf("unexpected sort order: %+v", items)
	}

	raw, err := json.Marshal(items[1])
	if err != nil {
		t.Fatalf("json marshal failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json unmarshal failed: %v", err)
	}
	required := []string{"code", "severity", "message", "file", "start_line", "start_column", "end_line", "end_column", "notes", "help"}
	for _, k := range required {
		if _, ok := decoded[k]; !ok {
			t.Fatalf("missing required diagnostic JSON field %q in %s", k, string(raw))
		}
	}
}
