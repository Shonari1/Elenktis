package token

import "testing"

func TestKeywordAndTerminalLookup(t *testing.T) {
	kws := []string{
		"module", "import", "as", "pub", "async", "fn", "type", "struct", "enum",
		"const", "let", "var", "mut", "return", "if", "else", "while", "for", "in",
		"match", "break", "continue", "defer", "await", "where", "true", "false", "null",
		"backend", "proxy", "limits", "request", "body", "query", "headers",
		"authorize", "replay_protection", "hook",
	}
	for _, kw := range kws {
		k := LookupIdent(kw)
		if k == Ident || !k.IsKeyword() {
			t.Fatalf("expected keyword for %q, got %s", kw, k)
		}
		if k.String() != kw {
			t.Fatalf("Kind(%s).String() = %q, want %q", kw, k.String(), kw)
		}
		if tk, ok := LookupTerminal(kw); !ok || tk != k {
			t.Fatalf("LookupTerminal(%q) = (%s, %v), want (%s, true)", kw, tk, ok, k)
		}
	}

	nonKws := []string{"foo", "AccountService", "snake_case_1", "NaN", "Infinity"}
	for _, id := range nonKws {
		if k := LookupIdent(id); k != Ident {
			t.Fatalf("expected Ident for %q, got %s", id, k)
		}
	}
}

func TestTokenClassifications(t *testing.T) {
	if !KwBackend.IsProxyKeyword() || !KwHook.IsProxyKeyword() {
		t.Fatal("expected backend and hook to be proxy keywords")
	}
	if KwFn.IsProxyKeyword() {
		t.Fatal("fn must not be classified as proxy-only keyword")
	}
	if !LineComment.IsTrivia() || !BlockComment.IsTrivia() || !DocComment.IsTrivia() {
		t.Fatal("expected comments to be trivia")
	}
	if !IntLit.IsLiteral() || !DurationLit.IsLiteral() || !SizeLit.IsLiteral() || !KwNull.IsLiteral() {
		t.Fatal("expected literal tokens to report IsLiteral() == true")
	}
	if !Plus.IsLineContinuationSuffix() || !LParen.IsLineContinuationSuffix() || !Comma.IsLineContinuationSuffix() {
		t.Fatal("expected continuation operators/openers to report IsLineContinuationSuffix() == true")
	}
	if RParen.IsLineContinuationSuffix() || Semicolon.IsLineContinuationSuffix() {
		t.Fatal("closing paren and semicolon must not force line continuation")
	}
}
