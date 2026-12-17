package semantic

import (
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func checkSemantic(t *testing.T, src string) *source.DiagnosticBag {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "test.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs failed: %v", err)
	}
	prog := resolver.Resolve(units, bag)
	Validate(prog, bag)
	return bag
}

func TestSemanticValidProgram(t *testing.T) {
	src := `module demo

pub type Item struct {
    pub id: Int
    pub note: String?
}

pub async fn process(items: List<Int>) -> Int {
    var sum: Int = 0
    for x in items {
        if x == 0 {
            continue
        }
        if x < 0 {
            break
        }
        sum += x
    }
    let item = Item { id: sum, note: null }
    let r = await helper(item.id)
    return r
}

async fn helper(n: Int) -> Int {
    return n + 1
}
`
	bag := checkSemantic(t, src)
	if bag.HasErrors() {
		t.Fatalf("expected valid program, got errors: %+v", bag.Diagnostics())
	}
}

func TestSemanticRejectsInvalidConstructs(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{
			name: "break outside loop",
			src:  "module m\nfn f() { break }",
			code: "ELEN-SEM-0001",
		},
		{
			name: "continue outside loop",
			src:  "module m\nfn f() { continue }",
			code: "ELEN-SEM-0001",
		},
		{
			name: "await in sync fn",
			src:  "module m\nasync fn g() -> Int { return 1 }\nfn f() -> Int { return await g() }",
			code: "ELEN-SEM-0002",
		},
		{
			name: "assign to immutable let",
			src:  "module m\nfn f() -> Int { let x = 1\n x = 2\n return x }",
			code: "ELEN-SEM-0003",
		},
		{
			name: "assign to const",
			src:  "module m\nconst C: Int = 1\nfn f() { C = 2 }",
			code: "ELEN-SEM-0003",
		},
		{
			name: "invalid assign target call",
			src:  "module m\nfn g() -> Int { return 1 }\nfn f() { g() = 2 }",
			code: "ELEN-SEM-0004",
		},
		{
			name: "assign directly to function identifier",
			src:  "module m\nfn g() -> Int { return 1 }\nfn f() { g = 2 }",
			code: "ELEN-SEM-0004",
		},
		{
			name: "duplicate struct literal field",
			src:  "module m\ntype P struct { x: Int }\nfn f() -> P { return P { x: 1, x: 2 } }",
			code: "ELEN-SEM-0006",
		},
		{
			name: "unknown struct literal field",
			src:  "module m\ntype P struct { x: Int }\nfn f() -> P { return P { x: 1, y: 2 } }",
			code: "ELEN-SEM-0007",
		},
		{
			name: "missing struct literal field",
			src:  "module m\ntype P struct { x: Int\n y: Int? }\nfn f() -> P { return P { x: 1 } }",
			code: "ELEN-SEM-0008",
		},
		{
			name: "missing return on non-void path",
			src:  "module m\nfn f(b: Bool) -> Int { if b { return 1 } }",
			code: "ELEN-SEM-0009",
		},
		{
			name: "missing return on non-void lambda",
			src:  "module m\nfn f() -> Int { let cb = |b: Bool| -> Int { if b { return 1 } }\n return 0 }",
			code: "ELEN-SEM-0009",
		},
		{
			name: "invalid hook stage",
			src:  "module m\nfn h() -> Int { return 0 }\nproxy P { hook before_nothing = h }",
			code: "ELEN-SEM-0011",
		},
		{
			name: "impure authorize block",
			src:  "module m\nproxy P { request R { authorize { while true { break } } } }",
			code: "ELEN-SEM-0012",
		},
	}

	for _, tc := range cases {
		bag := checkSemantic(t, tc.src)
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
			t.Fatalf("%s: expected code %s, got %+v", tc.name, tc.code, bag.Diagnostics())
		}
	}
}
