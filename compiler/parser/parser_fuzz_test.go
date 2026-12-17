package parser

import (
	"testing"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func FuzzParser(f *testing.F) {
	seeds := []string{
		"module hello\npub fn main() -> Int { return 0 }",
		"module p\nproxy P { limits { max_body_bytes = 64KB } request R { method = POST\n body { name: String } } }",
		"module bad\nif a < b < c { let x = (y = 1) }",
		"module deep\nfn f() { {{{{{{{{{{{}}}}}}}}}}} }",
		"module match_test\nfn f(x: Int) -> Int { return match x { 1 | 2 if x > 0 => 3, _ => 4 } }",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	limits := token.SourceLimits{
		MaxFileBytes:    64 * 1024,
		MaxTokens:       4096,
		MaxNestingDepth: 32,
		MaxStringBytes:  16 * 1024,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		sf, err := source.NewSourceFile("fuzz.elen", data, limits.MaxFileBytes)
		if err != nil {
			return
		}
		bag := source.NewDiagnosticBag(32)
		file := Parse(sf, limits, bag)
		if file == nil {
			t.Fatal("Parse must never return nil *ast.File")
		}
	})
}
