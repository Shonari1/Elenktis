package integration

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func TestStage5ValidOwnershipFixturesAndExamples(t *testing.T) {
	root := repoRoot(t)

	validPattern := filepath.Join(root, "tests", "ownership", "valid", "*.elen")
	matches, err := filepath.Glob(validPattern)
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected valid ownership fixtures matching %s, got err=%v count=%d", validPattern, err, len(matches))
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
		typed := types.Check(resolved, types.DefaultConfig(), bag)
		_ = ownership.Check(typed, bag)
		if bag.HasErrors() {
			t.Fatalf("expected valid ownership fixture %s to pass, got errors: %+v", path, bag.Diagnostics())
		}
	}

	// examples/hello must pass Stages 1..5 cleanly.
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadDirectory(filepath.Join(root, "examples", "hello"), token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		t.Fatalf("LoadDirectory(examples/hello): %v", err)
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	_ = ownership.Check(typed, bag)
	if bag.HasErrors() {
		t.Fatalf("examples/hello failed Stage 5: %+v", bag.Diagnostics())
	}

	// examples/account-proxy + hook implementation must pass Stages 1..5 cleanly.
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
	typed2 := types.Check(resolved2, types.DefaultConfig(), bag2)
	_ = ownership.Check(typed2, bag2)
	if bag2.HasErrors() {
		t.Fatalf("account-proxy failed Stage 5: %+v", bag2.Diagnostics())
	}
}

func TestStage5InvalidOwnershipFixtures(t *testing.T) {
	root := repoRoot(t)
	invalidPattern := filepath.Join(root, "tests", "ownership", "invalid", "*.elen")
	matches, err := filepath.Glob(invalidPattern)
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected invalid ownership fixtures matching %s, got err=%v count=%d", invalidPattern, err, len(matches))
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
		typed := types.Check(resolved, types.DefaultConfig(), bag)
		_ = ownership.Check(typed, bag)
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
