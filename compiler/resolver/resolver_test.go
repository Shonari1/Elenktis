package resolver

import (
	"testing"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func resolveSources(t *testing.T, files map[string]string) (*ResolvedProgram, *source.DiagnosticBag) {
	t.Helper()
	var inputs []SourceInput
	for path, body := range files {
		inputs = append(inputs, SourceInput{Path: path, Content: []byte(body)})
	}
	bag := source.NewDiagnosticBag(64)
	units, err := LoadInputs(inputs, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs failed: %v", err)
	}
	prog := Resolve(units, bag)
	return prog, bag
}

func TestResolveMultiModuleValidAndTopoOrder(t *testing.T) {
	prog, bag := resolveSources(t, map[string]string{
		"models.elen": `module models
pub type User struct {
    pub id: UUID
    pub name: String
}
pub fn make_id() -> Int {
    return 1
}
`,
		"app.elen": `module app
import models
import core.logging

pub fn run() -> Int {
    let u = models.User { id: make_uuid(), name: "ada" }
    logging.info("ok")
    return models.make_id()
}

fn make_uuid() -> UUID {
    return 0
}
`,
	})
	if bag.HasErrors() {
		t.Fatalf("unexpected resolver errors: %+v", bag.Diagnostics())
	}
	if len(prog.TopoOrder) != 2 || prog.TopoOrder[0] != "models" || prog.TopoOrder[1] != "app" {
		t.Fatalf("expected TopoOrder [models, app], got %v", prog.TopoOrder)
	}
}

func TestResolveRejectsNegativeCases(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		code  string
	}{
		{
			name: "missing import",
			files: map[string]string{
				"a.elen": "module a\nimport does.not.exist\npub fn f() -> Int { return 0 }",
			},
			code: "ELEN-RES-0001",
		},
		{
			name: "self import",
			files: map[string]string{
				"a.elen": "module a\nimport a\npub fn f() -> Int { return 0 }",
			},
			code: "ELEN-RES-0002",
		},
		{
			name: "import cycle",
			files: map[string]string{
				"a.elen": "module a\nimport b\npub fn fa() -> Int { return 0 }",
				"b.elen": "module b\nimport a\npub fn fb() -> Int { return 0 }",
			},
			code: "ELEN-RES-0003",
		},
		{
			name: "duplicate import alias",
			files: map[string]string{
				"a.elen": "module a\nimport core.time as t\nimport core.math as t",
			},
			code: "ELEN-RES-0004",
		},
		{
			name: "duplicate top-level function",
			files: map[string]string{
				"a.elen": "module a\nfn f() -> Int { return 1 }\nfn f() -> Int { return 2 }",
			},
			code: "ELEN-RES-0005",
		},
		{
			name: "duplicate local in same block",
			files: map[string]string{
				"a.elen": "module a\nfn f() -> Int { let x = 1\n let x = 2\n return x }",
			},
			code: "ELEN-RES-0005",
		},
		{
			name: "private function cross-module",
			files: map[string]string{
				"secret.elen": "module secret\nfn hidden() -> Int { return 7 }",
				"main.elen":   "module main\nimport secret\nfn f() -> Int { return secret.hidden() }",
			},
			code: "ELEN-RES-0006",
		},
		{
			name: "private struct field cross-module",
			files: map[string]string{
				"secret.elen": "module secret\npub type Box struct { key: Int }",
				"main.elen":   "module main\nimport secret\nfn f() -> secret.Box { return secret.Box { key: 1 } }",
			},
			code: "ELEN-RES-0006",
		},
		{
			name: "undefined identifier",
			files: map[string]string{
				"a.elen": "module a\nfn f() -> Int { return missing_var }",
			},
			code: "ELEN-RES-0007",
		},
		{
			name: "wrong symbol kind for backend",
			files: map[string]string{
				"a.elen": "module a\nfn not_backend() -> Int { return 1 }\nproxy P { use_backend = not_backend }",
			},
			code: "ELEN-RES-0008",
		},
	}

	for _, tc := range cases {
		_, bag := resolveSources(t, tc.files)
		if !bag.HasErrors() {
			t.Fatalf("%s: expected error %s, got none", tc.name, tc.code)
		}
		found := false
		for _, d := range bag.Diagnostics() {
			if d.Code == tc.code {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s: expected diagnostic %s, got %+v", tc.name, tc.code, bag.Diagnostics())
		}
	}
}
