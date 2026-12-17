package integration

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func TestStage4ValidTypeFixturesAndExamples(t *testing.T) {
	root := repoRoot(t)

	// Run all valid fixtures under tests/types/valid.
	validPattern := filepath.Join(root, "tests", "types", "valid", "*.elen")
	matches, err := filepath.Glob(validPattern)
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected valid fixtures matching %s, got err=%v count=%d", validPattern, err, len(matches))
	}
	sort.Strings(matches)

	for _, path := range matches {
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("read %s: %v", path, readErr)
		}
		bag := source.NewDiagnosticBag(64)
		units, loadErr := resolver.LoadInputs([]resolver.SourceInput{
			{Path: filepath.Base(path), Content: raw},
		}, token.DefaultSourceLimits(), bag)
		if loadErr != nil {
			t.Fatalf("load %s: %v", path, loadErr)
		}
		resolved := resolver.Resolve(units, bag)
		semantic.Validate(resolved, bag)
		_ = types.Check(resolved, types.DefaultConfig(), bag)
		if bag.HasErrors() {
			t.Fatalf("expected valid type fixture %s to pass, got errors: %+v", path, bag.Diagnostics())
		}
	}

	// Verify examples/hello compiles cleanly through Stage 4.
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadDirectory(filepath.Join(root, "examples", "hello"), token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		t.Fatalf("LoadDirectory(examples/hello): %v", err)
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	_ = types.Check(resolved, types.DefaultConfig(), bag)
	if bag.HasErrors() {
		t.Fatalf("examples/hello failed Stage 4: %+v", bag.Diagnostics())
	}

	// Verify examples/account-proxy/proxy.elen + properly typed hook passes Stage 4.
	proxyBytes, err := os.ReadFile(filepath.Join(root, "examples", "account-proxy", "proxy.elen"))
	if err != nil {
		t.Fatalf("read proxy.elen: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "proxy.elen"), proxyBytes, 0o600); err != nil {
		t.Fatalf("write proxy.elen: %v", err)
	}
	hookSrc := `module account_proxy
import proxy
pub fn validate_profile(ctx: HookContext, body: ValidatedBody) -> Result<HookDecision, Error> {
    return Ok(proxy.allow())
}
`
	if err := os.WriteFile(filepath.Join(tmpDir, "hooks.elen"), []byte(hookSrc), 0o600); err != nil {
		t.Fatalf("write hooks.elen: %v", err)
	}
	bag2 := source.NewDiagnosticBag(64)
	units2, err := resolver.LoadDirectory(tmpDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag2)
	if err != nil {
		t.Fatalf("LoadDirectory(tmpDir): %v", err)
	}
	resolved2 := resolver.Resolve(units2, bag2)
	semantic.Validate(resolved2, bag2)
	_ = types.Check(resolved2, types.DefaultConfig(), bag2)
	if bag2.HasErrors() {
		t.Fatalf("account-proxy with hook failed Stage 4: %+v", bag2.Diagnostics())
	}
}

func TestStage4InvalidTypeFixtures(t *testing.T) {
	root := repoRoot(t)
	invalidPattern := filepath.Join(root, "tests", "types", "invalid", "*.elen")
	matches, err := filepath.Glob(invalidPattern)
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected invalid fixtures matching %s, got err=%v count=%d", invalidPattern, err, len(matches))
	}
	sort.Strings(matches)

	for _, path := range matches {
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("read %s: %v", path, readErr)
		}
		firstLine := strings.SplitN(string(raw), "\n", 2)[0]
		wantCode := strings.TrimSpace(strings.TrimPrefix(firstLine, "// expect-error:"))
		if wantCode == "" {
			t.Fatalf("fixture %s missing '// expect-error: CODE' header", path)
		}

		bag := source.NewDiagnosticBag(64)
		units, loadErr := resolver.LoadInputs([]resolver.SourceInput{
			{Path: filepath.Base(path), Content: raw},
		}, token.DefaultSourceLimits(), bag)
		if loadErr != nil {
			t.Fatalf("load %s: %v", path, loadErr)
		}
		resolved := resolver.Resolve(units, bag)
		semantic.Validate(resolved, bag)
		_ = types.Check(resolved, types.DefaultConfig(), bag)
		if !bag.HasErrors() {
			t.Fatalf("expected fixture %s to fail with %s, got no errors", path, wantCode)
		}
		found := false
		for _, d := range bag.Diagnostics() {
			if d.Code == wantCode {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("fixture %s: expected diagnostic %s, got %+v", path, wantCode, bag.Diagnostics())
		}
	}
}
