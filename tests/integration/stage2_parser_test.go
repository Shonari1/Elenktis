package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"elenktis/compiler/parser"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func TestAllValidFixturesAndExamplesParseCleanly(t *testing.T) {
	root := repoRoot(t)
	paths := []string{}
	for _, dir := range []string{
		filepath.Join(root, "tests", "lexer", "valid"),
		filepath.Join(root, "tests", "parser", "valid"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".elen") {
				paths = append(paths, filepath.Join(dir, e.Name()))
			}
		}
	}
	paths = append(paths,
		filepath.Join(root, "examples", "hello", "main.elen"),
		filepath.Join(root, "examples", "account-proxy", "proxy.elen"),
	)

	limits := token.DefaultSourceLimits()
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		sf, err := source.NewSourceFile(p, raw, limits.MaxFileBytes)
		if err != nil {
			t.Fatalf("NewSourceFile(%s): %v", p, err)
		}
		bag := source.NewDiagnosticBag(64)
		astFile := parser.Parse(sf, limits, bag)
		if bag.HasErrors() {
			t.Fatalf("valid fixture %s failed to parse cleanly:\n%+v", p, bag.Diagnostics())
		}
		if astFile == nil || astFile.Module == nil {
			t.Fatalf("valid fixture %s produced nil file or module", p)
		}
		if len(astFile.Decls) == 0 {
			t.Fatalf("valid fixture %s produced zero declarations", p)
		}
	}
}

func TestAllInvalidFixturesProduceExpectedDiagnostics(t *testing.T) {
	root := repoRoot(t)
	limits := token.DefaultSourceLimits()

	for _, dir := range []string{
		filepath.Join(root, "tests", "lexer", "invalid"),
		filepath.Join(root, "tests", "parser", "invalid"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".elen") {
				continue
			}
			fullPath := filepath.Join(dir, e.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil {
				t.Fatalf("read %s: %v", fullPath, err)
			}
			expectedCode := ""
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "// EXPECT_ERROR:") {
					fields := strings.Fields(strings.TrimPrefix(line, "// EXPECT_ERROR:"))
					if len(fields) > 0 {
						expectedCode = fields[0]
					}
					break
				}
			}
			if expectedCode == "" {
				t.Fatalf("fixture %s missing expected error code", fullPath)
			}

			sf, err := source.NewSourceFile(fullPath, raw, limits.MaxFileBytes)
			if err != nil {
				t.Fatalf("NewSourceFile(%s): %v", fullPath, err)
			}
			bag := source.NewDiagnosticBag(64)
			_ = parser.Parse(sf, limits, bag)
			if !bag.HasErrors() {
				t.Fatalf("invalid fixture %s unexpectedly parsed without errors", fullPath)
			}
			matched := false
			for _, d := range bag.Diagnostics() {
				if d.Code == expectedCode {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("invalid fixture %s: expected code %s, got %+v", fullPath, expectedCode, bag.Diagnostics())
			}
		}
	}
}
