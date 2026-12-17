package integration

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"elenktis/compiler/artifact"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/vm/capabilities"
	"elenktis/vm/engine"
	"elenktis/vm/memory"
)

func TestStage7VMExecutionOfExamplesAndFixtures(t *testing.T) {
	root := repoRoot(t)

	// 1. examples/hello: compile -> verify -> artifact -> load -> RunMain -> verify exit code & log!
	bag := source.NewDiagnosticBag(64)
	helloUnits, err := resolver.LoadDirectory(filepath.Join(root, "examples", "hello"), token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil || bag.HasErrors() {
		t.Fatalf("LoadDirectory(examples/hello): err=%v diags=%+v", err, bag.Diagnostics())
	}
	helloBytes, _ := compileUnitsToArtifact(t, "examples/hello", helloUnits)

	cfg := engine.DefaultConfig()
	helloProg, err := engine.LoadArtifact(helloBytes, cfg)
	if err != nil {
		t.Fatalf("LoadArtifact(hello): %v", err)
	}
	vmHello, err := engine.New(helloProg, cfg)
	if err != nil {
		t.Fatalf("New(hello): %v", err)
	}
	exitVal, err := vmHello.RunMain(context.Background())
	if err != nil {
		t.Fatalf("RunMain(hello) failed: %v", err)
	}
	if exitVal.Kind != memory.ValInt || exitVal.Int != 0 {
		t.Fatalf("expected exit 0 from hello/main.elen, got %+v", exitVal)
	}
	logs := vmHello.LogSink.Snapshot()
	if len(logs) != 1 || !strings.Contains(logs[0].Message, "hello from Elenktis 1.0") {
		t.Fatalf("expected hello log output, got %+v", logs)
	}

	// 2. Ownership fixture 01_valid_ownership_and_cleanup.elen: borrow, mut push, struct fields, move, async call/await!
	rawOwn, err := os.ReadFile(filepath.Join(root, "tests", "ownership", "valid", "01_valid_ownership_and_cleanup.elen"))
	if err != nil {
		t.Fatalf("read 01_valid_ownership_and_cleanup.elen: %v", err)
	}
	bagOwn := source.NewDiagnosticBag(64)
	ownUnits, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "01_valid_ownership_and_cleanup.elen", Content: rawOwn},
	}, token.DefaultSourceLimits(), bagOwn)
	if err != nil || bagOwn.HasErrors() {
		t.Fatalf("LoadInputs(01_valid): err=%v diags=%+v", err, bagOwn.Diagnostics())
	}
	ownBytes, _ := compileUnitsToArtifact(t, "01_valid", ownUnits)
	ownProg, err := engine.LoadArtifact(ownBytes, engine.DefaultConfig())
	if err != nil {
		t.Fatalf("LoadArtifact(01_valid): %v", err)
	}
	vmOwn, err := engine.New(ownProg, engine.DefaultConfig())
	if err != nil {
		t.Fatalf("New(01_valid): %v", err)
	}
	// tag(1) + sz("owned".len() == 5) + list.len()(3) == 9
	resOwn, err := vmOwn.Call(context.Background(), "run_valid_ownership")
	if err != nil {
		t.Fatalf("run_valid_ownership failed: %v", err)
	}
	if resOwn.Kind != memory.ValInt || resOwn.Int != 9 {
		t.Fatalf("expected run_valid_ownership() == 9, got %+v", resOwn)
	}
	// run_scoped_lock_and_cleanup: await helper_async() -> 42 + "session".len() == 49
	resAsync, err := vmOwn.Call(context.Background(), "run_scoped_lock_and_cleanup", memory.UnitVal())
	if err != nil {
		t.Fatalf("run_scoped_lock_and_cleanup failed: %v", err)
	}
	if resAsync.Kind != memory.ValInt || resAsync.Int != 49 {
		t.Fatalf("expected run_scoped_lock_and_cleanup() == 49, got %+v", resAsync)
	}

	// 3. Account proxy hook execution in restricted HookSandboxConfig!
	proxyBytes, err := os.ReadFile(filepath.Join(root, "examples", "account-proxy", "proxy.elen"))
	if err != nil {
		t.Fatalf("read proxy.elen: %v", err)
	}
	tmpDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmpDir, "proxy.elen"), proxyBytes, 0o600)
	_ = os.WriteFile(filepath.Join(tmpDir, "hooks.elen"), []byte(`module account_proxy
import proxy
pub fn validate_profile(ctx: HookContext, body: ValidatedBody) -> Result<HookDecision, Error> {
    return Ok(proxy.allow())
}
`), 0o600)
	bagProxy := source.NewDiagnosticBag(64)
	proxyUnits, err := resolver.LoadDirectory(tmpDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bagProxy)
	if err != nil || bagProxy.HasErrors() {
		t.Fatalf("LoadDirectory(account-proxy): err=%v diags=%+v", err, bagProxy.Diagnostics())
	}
	elrpBytes, _ := compileUnitsToArtifact(t, "account-proxy", proxyUnits)
	hookCfg := engine.HookSandboxConfig()
	proxyProg, err := engine.LoadArtifact(elrpBytes, hookCfg)
	if err != nil {
		t.Fatalf("LoadArtifact(.elrp): %v", err)
	}
	if proxyProg.Artifact.Header.Kind != artifact.KindELRP {
		t.Fatalf("expected .elrp artifact kind")
	}
	vmHook, err := engine.New(proxyProg, hookCfg)
	if err != nil {
		t.Fatalf("New(hook): %v", err)
	}
	hookOut, err := vmHook.Call(context.Background(), "validate_profile",
		memory.ProxyObjVal("HookContext", nil),
		memory.ProxyObjVal("ValidatedBody", nil),
	)
	if err != nil {
		t.Fatalf("validate_profile hook failed: %v", err)
	}
	if hookOut.Kind != memory.ValResult || !hookOut.IsOk || hookOut.Inner == nil ||
		hookOut.Inner.Struct == nil || !hookOut.Inner.Struct.Fields["allowed"].Bool {
		t.Fatalf("expected Ok(HookDecision{allowed: true}), got %+v", hookOut)
	}

	// 4. Default-deny capability rejection at LoadArtifact when policy denies core.logging.info!
	denyCfg := engine.DefaultConfig()
	denyCfg.Policy = capabilities.NewPolicy() // empty default-deny!
	if _, err := engine.LoadArtifact(helloBytes, denyCfg); err == nil {
		t.Fatalf("expected LoadArtifact to reject module when capability policy denies core.logging.info")
	}
}
