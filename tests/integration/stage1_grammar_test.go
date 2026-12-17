package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func TestNormativeEBNFMatchesDocsFile(t *testing.T) {
	root := repoRoot(t)
	ebnfBytes, err := os.ReadFile(filepath.Join(root, "docs", "grammar", "elenktis.ebnf"))
	if err != nil {
		t.Fatalf("failed to read docs/grammar/elenktis.ebnf: %v", err)
	}
	if string(ebnfBytes) != token.NormativeEBNF {
		t.Fatal("docs/grammar/elenktis.ebnf drifted from token.NormativeEBNF")
	}
}

func TestFixtureCorpusCoversAllNormativeProductions(t *testing.T) {
	root := repoRoot(t)
	prods, err := token.ValidateNormativeGrammar()
	if err != nil {
		t.Fatalf("normative grammar invalid: %v", err)
	}

	covered := make(map[string]bool)
	validDirs := []string{
		filepath.Join(root, "tests", "lexer", "valid"),
		filepath.Join(root, "tests", "parser", "valid"),
	}
	for _, dir := range validDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s failed: %v", dir, err)
		}
		if len(entries) == 0 {
			t.Fatalf("expected valid fixtures in %s", dir)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".elen") {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatalf("read %s failed: %v", fullPath, err)
			}
			if _, err := source.NewSourceFile(fullPath, raw, token.DefaultSourceLimits().MaxFileBytes); err != nil {
				t.Fatalf("valid fixture %s failed UTF-8/size check: %v", fullPath, err)
			}
			content := string(raw)
			if !strings.Contains(content, "// FIXTURE: valid") {
				t.Fatalf("valid fixture %s missing '// FIXTURE: valid' header", fullPath)
			}
			for _, line := range strings.Split(content, "\n") {
				if strings.HasPrefix(line, "// COVERS:") {
					list := strings.TrimPrefix(line, "// COVERS:")
					for _, item := range strings.Split(list, ",") {
						name := strings.TrimSpace(item)
						if name != "" {
							covered[name] = true
						}
					}
				}
			}
		}
	}

	for _, p := range prods {
		if !covered[p.Name] {
			t.Errorf("normative grammar production %q is not covered by any valid fixture in tests/{lexer,parser}/valid", p.Name)
		}
	}
}

func TestInvalidFixtureCorpusHasExpectations(t *testing.T) {
	root := repoRoot(t)
	invalidDirs := []string{
		filepath.Join(root, "tests", "lexer", "invalid"),
		filepath.Join(root, "tests", "parser", "invalid"),
	}
	for _, dir := range invalidDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s failed: %v", dir, err)
		}
		if len(entries) == 0 {
			t.Fatalf("expected invalid fixtures in %s", dir)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".elen") {
				continue
			}
			fullPath := filepath.Join(dir, entry.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatalf("read %s failed: %v", fullPath, err)
			}
			content := string(raw)
			if !strings.Contains(content, "// FIXTURE: invalid") || !strings.Contains(content, "// EXPECT_ERROR:") {
				t.Fatalf("invalid fixture %s must declare '// FIXTURE: invalid' and '// EXPECT_ERROR:'", fullPath)
			}
		}
	}
}

func TestExampleSourcesValidUTF8(t *testing.T) {
	root := repoRoot(t)
	examples := []string{
		filepath.Join(root, "examples", "hello", "main.elen"),
		filepath.Join(root, "examples", "account-proxy", "proxy.elen"),
	}
	for _, ex := range examples {
		raw, err := os.ReadFile(ex)
		if err != nil {
			t.Fatalf("failed to read example %s: %v", ex, err)
		}
		if _, err := source.NewSourceFile(ex, raw, token.DefaultSourceLimits().MaxFileBytes); err != nil {
			t.Fatalf("example %s failed source check: %v", ex, err)
		}
	}
}
