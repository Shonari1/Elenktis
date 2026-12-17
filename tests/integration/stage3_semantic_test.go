package integration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func TestStage3ExamplesAndMultiModuleDirectory(t *testing.T) {
	root := repoRoot(t)

	// 1. examples/hello must load, resolve, and pass semantic validation cleanly.
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, err := resolver.LoadDirectory(filepath.Join(root, "examples", "hello"), token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		t.Fatalf("LoadDirectory(examples/hello) failed: %v", err)
	}
	prog := resolver.Resolve(units, bag)
	semantic.Validate(prog, bag)
	if bag.HasErrors() {
		t.Fatalf("expected examples/hello to pass Stage 3 with zero errors, got: %+v", bag.Diagnostics())
	}
	if len(prog.TopoOrder) != 1 || prog.TopoOrder[0] != "hello" {
		t.Fatalf("expected TopoOrder [hello], got %v", prog.TopoOrder)
	}

	// 2. examples/account-proxy/proxy.elen combined with its referenced hook implementation
	// in the same module must resolve and validate cleanly across split module files.
	proxyBytes, err := os.ReadFile(filepath.Join(root, "examples", "account-proxy", "proxy.elen"))
	if err != nil {
		t.Fatalf("read examples/account-proxy/proxy.elen failed: %v", err)
	}
	tmpProxyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpProxyDir, "proxy.elen"), proxyBytes, 0o600); err != nil {
		t.Fatalf("write proxy.elen failed: %v", err)
	}
	hooksSrc := `module account_proxy

import proxy

pub fn validate_profile(ctx: proxy.HookContext) -> proxy.HookDecision {
    return proxy.allow()
}
`
	if err := os.WriteFile(filepath.Join(tmpProxyDir, "hooks.elen"), []byte(hooksSrc), 0o600); err != nil {
		t.Fatalf("write hooks.elen failed: %v", err)
	}

	bag2 := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units2, err := resolver.LoadDirectory(tmpProxyDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag2)
	if err != nil {
		t.Fatalf("LoadDirectory(tmpProxyDir) failed: %v", err)
	}
	prog2 := resolver.Resolve(units2, bag2)
	semantic.Validate(prog2, bag2)
	if bag2.HasErrors() {
		t.Fatalf("expected account_proxy with hook fn to pass Stage 3 cleanly, got: %+v", bag2.Diagnostics())
	}
}

func TestStage3RejectsSymlinkEscapeAndCycles(t *testing.T) {
	// Reject symlink pointing outside project root.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.elen")
	if err := os.WriteFile(outsideFile, []byte("module secret\npub fn x() -> Int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write outside file failed: %v", err)
	}

	projDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(projDir, "main.elen"), []byte("module main\npub fn main() -> Int { return 0 }\n"), 0o600); err != nil {
		t.Fatalf("write main.elen failed: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(projDir, "escape.elen")); err != nil {
		t.Fatalf("create symlink failed: %v", err)
	}

	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	if _, err := resolver.LoadDirectory(projDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag); err == nil || !strings.Contains(err.Error(), "path traversal") {
		t.Fatalf("expected path traversal rejection for escaping symlink, got err=%v", err)
	}

	// Reject 3-module import cycle A -> B -> C -> A.
	cycleInputs := []resolver.SourceInput{
		{Path: "a.elen", Content: []byte("module a\nimport b\npub fn fa() -> Int { return 1 }\n")},
		{Path: "b.elen", Content: []byte("module b\nimport c\npub fn fb() -> Int { return 2 }\n")},
		{Path: "c.elen", Content: []byte("module c\nimport a\npub fn fc() -> Int { return 3 }\n")},
	}
	cycleBag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	cycleUnits, err := resolver.LoadInputs(cycleInputs, token.DefaultSourceLimits(), cycleBag)
	if err != nil {
		t.Fatalf("LoadInputs failed: %v", err)
	}
	cycleProg := resolver.Resolve(cycleUnits, cycleBag)
	semantic.Validate(cycleProg, cycleBag)
	if !cycleBag.HasErrors() {
		t.Fatalf("expected cyclic import error, got none")
	}
	hasCycleDiag := false
	for _, d := range cycleBag.Diagnostics() {
		if d.Code == "ELEN-RES-0003" {
			hasCycleDiag = true
			break
		}
	}
	if !hasCycleDiag {
		t.Fatalf("expected ELEN-RES-0003 cycle diagnostic, got %+v", cycleBag.Diagnostics())
	}
}
