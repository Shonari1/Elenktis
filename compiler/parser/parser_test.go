package parser

import (
	"strings"
	"testing"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func parseSrc(t *testing.T, src string, limits token.SourceLimits) (*ast.File, *source.DiagnosticBag) {
	t.Helper()
	sf, err := source.NewSourceFile("test.elen", []byte(src), 1024*1024)
	if err != nil {
		t.Fatalf("NewSourceFile failed: %v", err)
	}
	bag := source.NewDiagnosticBag(64)
	f := Parse(sf, limits, bag)
	return f, bag
}

func TestParserPrecedenceAndASTStructure(t *testing.T) {
	src := `module math_demo

pub fn calc(a: Int, b: Int) -> Int {
    return a + b * 2
}
`
	f, bag := parseSrc(t, src, token.DefaultSourceLimits())
	if bag.HasErrors() {
		t.Fatalf("unexpected parse errors: %+v", bag.Diagnostics())
	}
	if f.Module == nil || len(f.Module.Name.Parts) != 1 || f.Module.Name.Parts[0] != "math_demo" {
		t.Fatalf("unexpected module decl: %+v", f.Module)
	}
	fn := f.Decls[0].(*ast.FuncDecl)
	ret := fn.Body.Stmts[0].(*ast.ReturnStmt)
	add := ret.Value.(*ast.BinaryExpr)
	if add.Op != token.Plus {
		t.Fatalf("expected top-level BinaryExpr '+', got %s", add.Op)
	}
	mul, ok := add.Right.(*ast.BinaryExpr)
	if !ok || mul.Op != token.Star {
		t.Fatalf("expected right child to be '*', got %T", add.Right)
	}
}

func TestParserRejectsInvalidConstructsAndRecovers(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{"missing module", "fn main() -> Int { return 0 }", "ELEN-PAR-0001"},
		{"duplicate module", "module a\nmodule b\nfn f() -> Int { return 0 }", "ELEN-PAR-0002"},
		{"chained comparison", "module a\nfn f() -> Bool { return 1 < 2 < 3 }", "ELEN-PAR-0003"},
		{"chained equality", "module a\nfn f() -> Bool { return 1 == 2 == true }", "ELEN-PAR-0003"},
		{"assign in expr", "module a\nfn f() -> Int { var y = 0\n let x = (y = 1)\n return x }", "ELEN-PAR-0004"},
		{"missing brace", "module a\nfn f(c: Bool) -> Int { if c return 1\n return 0 }", "ELEN-PAR-0005"},
		{"empty generic", "module a\nfn f<>() -> Int { return 0 }", "ELEN-PAR-0006"},
		{"bad proxy", "module a\nproxy P\n listen = \"0.0.0.0:9000\"", "ELEN-PAR-0007"},
	}

	for _, tc := range cases {
		_, bag := parseSrc(t, tc.src, token.DefaultSourceLimits())
		if !bag.HasErrors() {
			t.Fatalf("%s: expected parse error", tc.name)
		}
		found := false
		for _, d := range bag.Diagnostics() {
			if d.Code == tc.code {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s: expected diagnostic %s, got %+v", tc.name, tc.code, bag.Diagnostics())
		}
	}

	// Nesting depth enforcement.
	limits := token.DefaultSourceLimits()
	limits.MaxNestingDepth = 5
	deep := "module a\nfn f() -> Int { return " + strings.Repeat("(", 12) + "1" + strings.Repeat(")", 12) + " }"
	_, bag := parseSrc(t, deep, limits)
	if !bag.HasErrors() {
		t.Fatal("expected nesting depth error")
	}
}
