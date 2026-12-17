package integration

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"elenktis/compiler/artifact"
	"elenktis/compiler/bytecode"
	"elenktis/compiler/hir"
	"elenktis/compiler/mir"
	"elenktis/compiler/optimize"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/compiler/verifier"
)

func compileUnitsToArtifact(t *testing.T, name string, units []*resolver.ModuleUnit) ([]byte, *artifact.DecodedArtifact) {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	if !verifier.VerifyModule(mod, verifier.DefaultConfig(), bag) || bag.HasErrors() {
		t.Fatalf("%s failed Stage 6 compilation/verification: %+v", name, bag.Diagnostics())
	}

	raw, err := artifact.Encode(mod, artifact.DefaultEncodeConfig())
	if err != nil {
		t.Fatalf("%s artifact.Encode: %v", name, err)
	}
	art, err := artifact.DecodeAndVerify(raw, artifact.DefaultDecodeConfig(), verifier.DefaultConfig(), bag)
	if err != nil {
		t.Fatalf("%s artifact.DecodeAndVerify: %v (%+v)", name, err, bag.Diagnostics())
	}
	return raw, art
}

func TestStage6FullPipelineDeterminismAndArtifacts(t *testing.T) {
	root := repoRoot(t)

	// 1. All valid ownership fixtures compile through HIR -> MIR -> Optimize -> Bytecode -> Verifier -> Artifact.
	validPattern := filepath.Join(root, "tests", "ownership", "valid", "*.elen")
	matches, err := filepath.Glob(validPattern)
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected valid ownership fixtures matching %s, got err=%v", validPattern, err)
	}
	sort.Strings(matches)
	for _, path := range matches {
		rawSrc, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("read %s: %v", path, readErr)
		}
		compileOnce := func() []byte {
			bag := source.NewDiagnosticBag(64)
			units, loadErr := resolver.LoadInputs([]resolver.SourceInput{
				{Path: filepath.Base(path), Content: rawSrc},
			}, token.DefaultSourceLimits(), bag)
			if loadErr != nil || bag.HasErrors() {
				t.Fatalf("load %s: err=%v diags=%+v", path, loadErr, bag.Diagnostics())
			}
			b, art := compileUnitsToArtifact(t, filepath.Base(path), units)
			if art.Header.Kind != artifact.KindELBC {
				t.Fatalf("%s expected .elbc artifact, got %s", path, art.Header.Kind)
			}
			return b
		}
		b1 := compileOnce()
		b2 := compileOnce()
		if !bytes.Equal(b1, b2) {
			t.Fatalf("fixture %s produced non-deterministic artifact bytes", path)
		}
	}

	// 2. examples/hello must compile deterministically into a verified .elbc executable artifact.
	compileHello := func() ([]byte, *artifact.DecodedArtifact) {
		bag := source.NewDiagnosticBag(64)
		units, err := resolver.LoadDirectory(filepath.Join(root, "examples", "hello"), token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
		if err != nil || bag.HasErrors() {
			t.Fatalf("LoadDirectory(examples/hello): err=%v diags=%+v", err, bag.Diagnostics())
		}
		return compileUnitsToArtifact(t, "examples/hello", units)
	}
	h1, hArt := compileHello()
	h2, _ := compileHello()
	if !bytes.Equal(h1, h2) {
		t.Fatalf("examples/hello produced non-deterministic .elbc bytes")
	}
	if hArt.Header.Kind != artifact.KindELBC || hArt.Module.EntryPoint < 0 {
		t.Fatalf("examples/hello unexpected artifact kind=%s entry=%d", hArt.Header.Kind, hArt.Module.EntryPoint)
	}

	// 3. examples/account-proxy + hook must compile deterministically into a verified .elrp artifact.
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
	compileProxy := func() ([]byte, *artifact.DecodedArtifact) {
		bag := source.NewDiagnosticBag(64)
		units, err := resolver.LoadDirectory(tmpDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
		if err != nil || bag.HasErrors() {
			t.Fatalf("LoadDirectory(account-proxy): err=%v diags=%+v", err, bag.Diagnostics())
		}
		return compileUnitsToArtifact(t, "account-proxy", units)
	}
	p1, pArt := compileProxy()
	p2, _ := compileProxy()
	if !bytes.Equal(p1, p2) {
		t.Fatalf("examples/account-proxy produced non-deterministic .elrp bytes")
	}
	if pArt.Header.Kind != artifact.KindELRP {
		t.Fatalf("expected .elrp artifact for proxy bundle, got %s", pArt.Header.Kind)
	}
	manifestStr := string(pArt.Module.ProxyManifest)
	if !strings.Contains(manifestStr, "AccountProxy") || !strings.Contains(manifestStr, "UpdateProfile") || !strings.Contains(manifestStr, "after_schema_validation") {
		t.Fatalf("expected proxy manifest entries in .elrp, got %s", manifestStr)
	}
}
