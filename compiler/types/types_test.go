package types

import (
	"strings"
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func checkPipeline(t *testing.T, files map[string]string, cfg Config) (*TypedProgram, *source.DiagnosticBag) {
	t.Helper()
	inputs := make([]resolver.SourceInput, 0, len(files))
	for p, body := range files {
		inputs = append(inputs, resolver.SourceInput{Path: p, Content: []byte(body)})
	}
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs(inputs, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs failed: %v", err)
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := Check(resolved, cfg, bag)
	return typed, bag
}

func assertDiagCode(t *testing.T, bag *source.DiagnosticBag, wantCode string) {
	t.Helper()
	if !bag.HasErrors() {
		t.Fatalf("expected error %s, got none", wantCode)
	}
	for _, d := range bag.Diagnostics() {
		if d.Code == wantCode {
			return
		}
	}
	t.Fatalf("expected error code %s, got %+v", wantCode, bag.Diagnostics())
}

func TestTypesValidPrimitivesInferenceGenericsEnumsAndProxy(t *testing.T) {
	src := `module demo

import proxy

pub type Box<T> struct {
    pub val: T
}

pub type Outcome enum {
    Empty,
    Value(Int),
}

pub fn id<T>(x: T) -> T {
    return x
}

pub fn describe(o: Outcome) -> String {
    match o {
        Outcome.Empty => { return "empty" }
        Outcome.Value => { return "value" }
    }
    return "unreachable"
}

pub fn compute() -> Result<Int, Error> {
    let a: U8 = 255
    let b: I8 = -128
    let empty_arr: [Int] = []
    let empty_map: Map<String, Int> = {}
    let opt: String? = null
    if opt == null || null == opt {
        let box = Box { val: id(42) }
        let ok_res: Result<Int, Error> = Ok(box.val + length("abc") + empty_arr.len() + empty_map.len())
        let extracted = ok_res?
        return Ok(extracted)
    }
    return Ok(0)
}

pub fn hook_fn(ctx: HookContext, body: ValidatedBody) -> Result<HookDecision, Error> {
    return Ok(proxy.allow())
}
`
	typed, bag := checkPipeline(t, map[string]string{"demo.elen": src}, DefaultConfig())
	if bag.HasErrors() {
		t.Fatalf("expected valid program to pass type checker, got: %+v", bag.Diagnostics())
	}
	if _, ok := typed.InstantiationCache["demo.Box<Int>"]; !ok {
		t.Fatalf("expected cached monomorph demo.Box<Int>, got %+v", typed.InstantiationCache)
	}
	if _, ok := typed.InstantiationCache["demo.id<Int>"]; !ok {
		t.Fatalf("expected cached monomorph demo.id<Int>, got %+v", typed.InstantiationCache)
	}
}

func TestTypesRejectNegativeCases(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{
			name: "cyclic type alias",
			src:  "module m\ntype A = B\ntype B = A\nfn f() { }",
			code: "ELEN-TYP-0002",
		},
		{
			name: "no implicit widening I32 to Int",
			src:  "module m\nfn f() -> Int { let a: I32 = 5\n return a }",
			code: "ELEN-TYP-0003",
		},
		{
			name: "null into non-optional",
			src:  "module m\nfn f() -> String { return null }",
			code: "ELEN-TYP-0003",
		},
		{
			name: "int literal overflow U8",
			src:  "module m\nfn f() { let x: U8 = 256 }",
			code: "ELEN-TYP-0004",
		},
		{
			name: "negative literal into unsigned U8",
			src:  "module m\nfn f() { let x: U8 = -1 }",
			code: "ELEN-TYP-0004",
		},
		{
			name: "empty array without annotation",
			src:  "module m\nfn f() { let x = [] }",
			code: "ELEN-TYP-0005",
		},
		{
			name: "empty map without annotation",
			src:  "module m\nfn f() { let m = {} }",
			code: "ELEN-TYP-0005",
		},
		{
			name: "ambiguous generic inference competing types",
			src:  "module m\nfn same<T>(a: T, b: T) -> T { return a }\nfn f() -> Int { return same(1, \"two\") }",
			code: "ELEN-TYP-0006",
		},
		{
			name: "float cannot be Map key (not Hash)",
			src:  "module m\nfn f(m: Map<F64, Int>) { }",
			code: "ELEN-TYP-0007",
		},
		{
			name: "unmet generic bound Hash",
			src:  "module m\ntype Table<K: Hash + Eq> struct { pub dummy: Int }\nfn f(t: Table<F64>) { }",
			code: "ELEN-TYP-0007",
		},
		{
			name: "string indexing prohibited",
			src:  "module m\nfn f(s: String) -> Char { return s[0] }",
			code: "ELEN-TYP-0011",
		},
		{
			name: "try operator in non-Result function",
			src:  "module m\nfn work(r: Result<Int, Error>) -> Int { return r? }",
			code: "ELEN-TYP-0012",
		},
		{
			name: "unused Result error discarded",
			src:  "module m\nfn make_res() -> Result<Int, Error> { let e: Result<Int, Error> = Ok(1)\n return e }\nfn f() { make_res() }",
			code: "ELEN-TYP-0013",
		},
		{
			name: "non-exhaustive enum match",
			src:  "module m\ntype Color enum { Red, Green, Blue }\nfn f(c: Color) -> Int {\n match c {\n Color.Red => { return 1 }\n Color.Green => { return 2 }\n }\n return 0\n}",
			code: "ELEN-TYP-0014",
		},
		{
			name: "await non-Task",
			src:  "module m\nasync fn f() -> Int { return await 42 }",
			code: "ELEN-TYP-0015",
		},
		{
			name: "invalid proxy hook signature",
			src:  "module m\nfn bad_hook(x: Int) -> Int { return x }\nproxy P { hook before_forward = bad_hook }",
			code: "ELEN-TYP-0017",
		},
	}

	for _, tc := range cases {
		_, bag := checkPipeline(t, map[string]string{"test.elen": tc.src}, DefaultConfig())
		assertDiagCode(t, bag, tc.code)
		if tc.name == "ambiguous generic inference competing types" {
			foundCompeting := false
			for _, d := range bag.Diagnostics() {
				if d.Code == "ELEN-TYP-0006" && strings.Contains(d.Message, "Int") && strings.Contains(d.Message, "String") {
					foundCompeting = true
				}
			}
			if !foundCompeting {
				t.Fatalf("expected diagnostic showing competing types Int vs String, got %+v", bag.Diagnostics())
			}
		}
	}
}

func TestGenericInstantiationDepthLimit(t *testing.T) {
	// Nested type arguments exceeding configured limit (depth 3).
	src := `module lim
type Box<T> struct {
    pub inner: T
}
fn deep(x: Box<Box<Box<Box<Int>>>>) -> Int {
    return 0
}
`
	cfg := Config{MaxInstantiationDepth: 3}
	_, bag := checkPipeline(t, map[string]string{"lim.elen": src}, cfg)
	assertDiagCode(t, bag, "ELEN-TYP-0016")

	// Polymorphic recursion on generic struct fields must terminate with ELEN-TYP-0016 instead of overflowing stack.
	polySrc := `module poly
type Loop<T> struct {
    pub next: Loop<[T]>?
}
fn use_loop(x: Loop<Int>) -> Int {
    return 0
}
`
	_, polyBag := checkPipeline(t, map[string]string{"poly.elen": polySrc}, Config{MaxInstantiationDepth: 4})
	assertDiagCode(t, polyBag, "ELEN-TYP-0016")
}
