package integration

import (
	"bytes"
	"encoding/json"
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
	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
)

func compileProxyUnits(t *testing.T, units []*resolver.ModuleUnit) ([]byte, *source.DiagnosticBag) {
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
		return nil, bag
	}
	raw, err := artifact.Encode(mod, artifact.DefaultEncodeConfig())
	if err != nil {
		t.Fatalf("artifact.Encode failed: %v", err)
	}
	return raw, bag
}

func TestStage10ValidProxyFixturesAndExamples(t *testing.T) {
	root := repoRoot(t)

	// 1. Valid fixtures compile to verified .elrp and load through proxy/artifacts & proxy/blueprint.
	matches, err := filepath.Glob(filepath.Join(root, "tests", "proxy", "valid", "*.elen"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected valid proxy fixtures, got err=%v count=%d", err, len(matches))
	}
	sort.Strings(matches)
	for _, path := range matches {
		rawSrc, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		bag := source.NewDiagnosticBag(64)
		units, err := resolver.LoadInputs([]resolver.SourceInput{{Path: filepath.Base(path), Content: rawSrc}}, token.DefaultSourceLimits(), bag)
		if err != nil || bag.HasErrors() {
			t.Fatalf("load %s failed: err=%v diags=%+v", path, err, bag.Diagnostics())
		}
		elrpBytes, compBag := compileProxyUnits(t, units)
		if compBag.HasErrors() {
			t.Fatalf("compile %s failed: %+v", path, compBag.Diagnostics())
		}
		bundle, err := artifacts.LoadBytes(elrpBytes, artifacts.DefaultLoadConfig())
		if err != nil {
			t.Fatalf("proxy/artifacts.LoadBytes(%s): %v", path, err)
		}
		cr, params, ok := bundle.Registry.MatchRoute("AccountEdge", "GET", "/v1/accounts/me")
		if !ok || cr.Request.ID != "accounts.me.v1" || len(params) != 0 {
			t.Fatalf("unexpected route match in %s: ok=%v cr=%+v", path, ok, cr)
		}
		cr, params, ok = bundle.Registry.MatchRoute("AccountEdge", "GET", "/v1/accounts/acc_123")
		if !ok || cr.Request.ID != "accounts.get.v1" || params["id"] != "acc_123" {
			t.Fatalf("unexpected param route match in %s: ok=%v cr=%+v params=%v", path, ok, cr, params)
		}
	}

	// 2. End-to-end CLI workflow on examples/account-proxy + hooks.elen.
	_, bin := buildStage8CLI(t)
	tmp := t.TempDir()
	proxySrc, err := os.ReadFile(filepath.Join(root, "examples", "account-proxy", "proxy.elen"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(tmp, "proxy.elen"), proxySrc, 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "hooks.elen"), []byte(`module account_proxy
import proxy
pub fn validate_profile(ctx: HookContext, body: ValidatedBody) -> Result<HookDecision, Error> {
    return Ok(proxy.allow())
}
`), 0o644)

	if out, code := runCLI(t, bin, root, "proxy", "validate", tmp, "--json"); code != 0 {
		t.Fatalf("elen proxy validate failed (%d):\n%s", code, out)
	}

	elrpOut := filepath.Join(tmp, "build", "account.elrp")
	manOut := filepath.Join(tmp, "build", "account.manifest.json")
	if out, code := runCLI(t, bin, root, "proxy", "build", tmp, "-o", elrpOut, "--manifest", manOut); code != 0 {
		t.Fatalf("elen proxy build failed (%d):\n%s", code, out)
	}

	elrpOut2 := filepath.Join(tmp, "build", "account2.elrp")
	if out, code := runCLI(t, bin, root, "proxy", "build", tmp, "-o", elrpOut2); code != 0 {
		t.Fatalf("elen proxy build second pass failed (%d):\n%s", code, out)
	}
	b1, _ := os.ReadFile(elrpOut)
	b2, _ := os.ReadFile(elrpOut2)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("expected deterministic .elrp build output")
	}

	manBytes, err := os.ReadFile(manOut)
	if err != nil {
		t.Fatalf("missing manifest output: %v", err)
	}
	var pub blueprint.PublicManifest
	if err := json.Unmarshal(manBytes, &pub); err != nil {
		t.Fatalf("invalid public manifest JSON: %v", err)
	}
	if pub.SchemaVersion != blueprint.PublicManifestSchemaVersion || len(pub.Routes) != 1 || pub.Routes[0].ID != "account.update_profile.v1" {
		t.Fatalf("unexpected public manifest: %+v", pub)
	}
	for _, secretTerm := range []string{"account.internal", "0.0.0.0:9000", "validate_profile", "forward_to", "subject.id", "clock_skew_ns"} {
		if strings.Contains(string(manBytes), secretTerm) {
			t.Fatalf("public manifest exposed internal proxy field %q:\n%s", secretTerm, string(manBytes))
		}
	}

	inspectOut, code := runCLI(t, bin, root, "proxy", "inspect", elrpOut, "--json")
	if code != 0 {
		t.Fatalf("elen proxy inspect --json failed (%d):\n%s", code, inspectOut)
	}
	if !strings.Contains(inspectOut, `"account.update_profile.v1"`) || !strings.Contains(inspectOut, `"validate_profile"`) {
		t.Fatalf("unexpected inspect output:\n%s", inspectOut)
	}

	pubInspectOut, code := runCLI(t, bin, root, "proxy", "inspect", elrpOut, "--public-manifest")
	if code != 0 || pubInspectOut != string(manBytes) {
		t.Fatalf("proxy inspect --public-manifest mismatch (code=%d)", code)
	}
}

func TestStage10InvalidProxyFixturesRejected(t *testing.T) {
	root := repoRoot(t)
	_, bin := buildStage8CLI(t)
	matches, err := filepath.Glob(filepath.Join(root, "tests", "proxy", "invalid", "*.elen"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected invalid proxy fixtures, got err=%v count=%d", err, len(matches))
	}
	sort.Strings(matches)

	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		firstLine := strings.SplitN(string(raw), "\n", 2)[0]
		expectedCode := strings.TrimSpace(strings.TrimPrefix(firstLine, "// expect-error:"))
		if expectedCode == "" {
			t.Fatalf("fixture %s missing // expect-error: header", path)
		}

		out, code := runCLI(t, bin, root, "proxy", "validate", path)
		if code == 0 {
			t.Fatalf("fixture %s unexpectedly succeeded `proxy validate`:\n%s", path, out)
		}
		if !strings.Contains(out, expectedCode) {
			t.Fatalf("fixture %s expected %s, got output:\n%s", path, expectedCode, out)
		}
	}
}
