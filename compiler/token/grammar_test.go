package token

import "testing"

func TestValidateNormativeGrammar(t *testing.T) {
	prods, err := ValidateNormativeGrammar()
	if err != nil {
		t.Fatalf("normative grammar validation failed: %v", err)
	}
	if len(prods) < 60 {
		t.Fatalf("expected full normative production set, got %d", len(prods))
	}
}

func TestParseEBNFRejectsMalformedRules(t *testing.T) {
	badGrammars := []string{
		`missing_eq "a" ;`,
		`bad = "a"`,
		`dup = "a" ; dup = "b" ;`,
		`bad = ( "a" ] ;`,
		`bad = "unterminated ;`,
		`bad = "" ;`,
	}
	for _, g := range badGrammars {
		if _, err := ParseEBNF(g); err == nil {
			t.Fatalf("expected ParseEBNF to reject %q", g)
		}
	}
}
