package lexer

import (
	"strings"
	"testing"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func lexText(t *testing.T, src string, limits token.SourceLimits) (Result, *source.DiagnosticBag) {
	t.Helper()
	sf, err := source.NewSourceFile("test.elen", []byte(src), 1024*1024)
	if err != nil {
		t.Fatalf("NewSourceFile failed: %v", err)
	}
	bag := source.NewDiagnosticBag(64)
	res := Tokenize(sf, limits, bag)
	return res, bag
}

func TestLexerTokensAndLineContinuation(t *testing.T) {
	src := `module demo
/// doc comment
/* block /* non-nesting */
let x = (
    1 +
    2
)
let y = 1 +
    2
let z = &mut x
let raw = b"ok\n"
let dur = 250ms
let sz = 16KiB
`
	res, bag := lexText(t, src, token.DefaultSourceLimits())
	if bag.HasErrors() {
		t.Fatalf("unexpected lexer errors: %+v", bag.Diagnostics())
	}
	if len(res.Comments) != 2 {
		t.Fatalf("expected 2 comments (doc + block), got %d", len(res.Comments))
	}

	var kinds []token.Kind
	for _, tok := range res.Tokens {
		kinds = append(kinds, tok.Kind)
	}

	// Ensure &mut, BytesLit, DurationLit, SizeLit are present and non-nesting block comment terminated cleanly.
	foundAmpMut, foundBytes, foundDur, foundSize := false, false, false, false
	for _, k := range kinds {
		switch k {
		case token.AmpMut:
			foundAmpMut = true
		case token.BytesLit:
			foundBytes = true
		case token.DurationLit:
			foundDur = true
		case token.SizeLit:
			foundSize = true
		}
	}
	if !foundAmpMut || !foundBytes || !foundDur || !foundSize {
		t.Fatalf("missing expected tokens: ampMut=%v bytes=%v dur=%v size=%v", foundAmpMut, foundBytes, foundDur, foundSize)
	}
}

func TestLexerRejectsMalformedInputsAndEnforcesLimits(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{"unicode ident", "module m\nlet α = 1", "ELEN-LEX-0001"},
		{"bad int underscore", "module m\nlet x = 1__0", "ELEN-LEX-0002"},
		{"bad float", "module m\nlet x = 1.", "ELEN-LEX-0002"},
		{"bad escape", `module m` + "\n" + `let s = "a\q"`, "ELEN-LEX-0003"},
		{"unterminated string", "module m\nlet s = \"abc\nlet y = 1", "ELEN-LEX-0004"},
		{"unterminated block comment", "module m\n/* oops", "ELEN-LEX-0005"},
		{"bad duration unit", "module m\nlet d = 10yr", "ELEN-LEX-0006"},
	}

	for _, tc := range cases {
		_, bag := lexText(t, tc.src, token.DefaultSourceLimits())
		if !bag.HasErrors() {
			t.Fatalf("%s: expected lexer error", tc.name)
		}
		diags := bag.Diagnostics()
		if diags[0].Code != tc.code {
			t.Fatalf("%s: got diagnostic %s, want %s (%s)", tc.name, diags[0].Code, tc.code, diags[0].Message)
		}
	}

	// Token limit check.
	limits := token.DefaultSourceLimits()
	limits.MaxTokens = 5
	_, bag := lexText(t, "module a.b.c.d.e.f", limits)
	if !bag.HasErrors() || bag.Diagnostics()[0].Code != "ELEN-LEX-0007" {
		t.Fatalf("expected ELEN-LEX-0007 on token cap overflow, got %+v", bag.Diagnostics())
	}

	// Nesting limit check.
	limits = token.DefaultSourceLimits()
	limits.MaxNestingDepth = 3
	_, bag = lexText(t, "module m\nlet x = ((((1))))", limits)
	if !bag.HasErrors() || !strings.Contains(bag.Diagnostics()[0].Code, "ELEN-LEX-0009") {
		t.Fatalf("expected ELEN-LEX-0009 on nesting overflow, got %+v", bag.Diagnostics())
	}
}
