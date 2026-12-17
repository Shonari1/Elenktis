package lexer

import (
	"testing"
	"unicode/utf8"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func FuzzLexer(f *testing.F) {
	seeds := []string{
		"module hello\npub fn main() -> Int { return 0 }",
		"let x = 0xDEAD_BEEF + 3.14e-2",
		`let s = "esc\n\t\u{1F600}"`,
		"/* unclosed",
		"let bad = 1__0 + αβ",
		"((((((((()))))))))",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	limits := token.SourceLimits{
		MaxFileBytes:    64 * 1024,
		MaxTokens:       4096,
		MaxNestingDepth: 64,
		MaxStringBytes:  16 * 1024,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		sf, err := source.NewSourceFile("fuzz.elen", data, limits.MaxFileBytes)
		if err != nil {
			if utf8.Valid(data) && len(data) <= limits.MaxFileBytes {
				t.Fatalf("unexpected NewSourceFile error on valid input: %v", err)
			}
			return
		}
		bag := source.NewDiagnosticBag(32)
		res := Tokenize(sf, limits, bag)
		if len(res.Tokens) == 0 || res.Tokens[len(res.Tokens)-1].Kind != token.EOF {
			t.Fatalf("lexer must always terminate with EOF token")
		}
	})
}
