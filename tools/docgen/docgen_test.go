package docgen_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"elenktis/tools/docgen"
)

func TestDocgenExtractsPublicDocsAndExcludesPrivate(t *testing.T) {
	dir := t.TempDir()
	src := `/// Account utilities module.
module accounts

/// Public user profile model.
pub type Profile struct {
    pub id: String
}

/// Validates and greets a user.
pub fn greet(name: String) -> String {
    return "hello " + name
}

/// Private secret helper must never appear in docs.
fn internal_secret_helper() -> Int {
    return 7
}
`
	if err := os.WriteFile(filepath.Join(dir, "accounts.elen"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "docs")
	written, err := docgen.WriteDirectory(dir, outDir)
	if err != nil {
		t.Fatalf("WriteDirectory failed: %v", err)
	}
	if len(written) != 2 {
		t.Fatalf("expected INDEX.md + accounts.md, got %v", written)
	}

	idxBytes, err := os.ReadFile(filepath.Join(outDir, "INDEX.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idxBytes), "accounts") || !strings.Contains(string(idxBytes), "Account utilities module.") {
		t.Fatalf("unexpected INDEX.md:\n%s", idxBytes)
	}

	modBytes, err := os.ReadFile(filepath.Join(outDir, "accounts.md"))
	if err != nil {
		t.Fatal(err)
	}
	md := string(modBytes)
	for _, want := range []string{
		"# Module `accounts`",
		"Account utilities module.",
		"pub fn greet(name: String) -> String",
		"Validates and greets a user.",
		"pub type Profile struct { ... }",
		"Public user profile model.",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in accounts.md:\n%s", want, md)
		}
	}
	if strings.Contains(md, "internal_secret_helper") || strings.Contains(md, "Private secret helper") {
		t.Fatalf("private function leaked into public docs:\n%s", md)
	}
}
