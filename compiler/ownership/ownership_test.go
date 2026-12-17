package ownership

import (
	"testing"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func runOwnershipPipeline(t *testing.T, src string) (*OwnershipProgram, *source.DiagnosticBag) {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "ownership_test.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs failed: %v", err)
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	owned := Check(typed, bag)
	return owned, bag
}

func assertOwnCode(t *testing.T, bag *source.DiagnosticBag, code string) {
	t.Helper()
	if !bag.HasErrors() {
		t.Fatalf("expected error %s, got none", code)
	}
	for _, d := range bag.Diagnostics() {
		if d.Code == code {
			return
		}
	}
	t.Fatalf("expected error code %s, got %+v", code, bag.Diagnostics())
}

func TestOwnershipValidMoveCopyBorrowScopedCleanupAndAsync(t *testing.T) {
	src := `module own_ok

import core.logging

pub type Packet struct {
    pub seq: Int
    pub payload: String
}

fn consume(s: String) -> Int {
    return s.len()
}

pub fn valid_moves_and_borrows() -> Int {
    let n: Int = 7
    let n2 = n + 3

    var items: List<Int> = [1, 2]
    if true {
        let r1 = &items
        let r2 = &items
        let _len = (*r1).len() + (*r2).len()
    }
    if true {
        let m1 = &mut items
        (*m1).push(3)
    }

    let p = Packet { seq: n2, payload: "ok" }
    let s = p.seq
    let moved_len = consume(p.payload)
    return s + moved_len + items.len()
}

pub async fn valid_async_scoped_borrow_and_lock(m: Mutex<Int>) -> Int {
    var x: String = "alpha"
    if true {
        let r = &x
        let _k = (*r).len()
    }
    if true {
        let _guard = m.lock()
    }
    let v = await async_work()
    return v + consume(x)
}

async fn async_work() -> Int {
    return 1
}

pub fn valid_defer_lifo() {
    let a: String = "first"
    let b: String = "second"
    defer logging.info(a)
    defer logging.info(b)
}
`
	owned, bag := runOwnershipPipeline(t, src)
	if bag.HasErrors() {
		t.Fatalf("expected valid ownership program to pass, got errors: %+v", bag.Diagnostics())
	}

	// Verify LIFO defer + drop cleanup order recorded for valid_defer_lifo.
	foundDeferPlan := false
	for _, rm := range owned.Typed.Resolved.Modules {
		for _, pu := range rm.Unit.Files {
			for _, d := range pu.AST.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Name != "valid_defer_lifo" {
					continue
				}
				plan := owned.BlockCleanup[fn.Body]
				if plan == nil || len(plan.Actions) < 4 {
					t.Fatalf("expected 4 LIFO cleanup actions (2 defers + 2 drops), got %+v", plan)
				}
				if plan.Actions[0].Kind != CleanupDefer || plan.Actions[1].Kind != CleanupDefer {
					t.Fatalf("expected defers first in LIFO cleanup plan, got %+v", plan.Actions)
				}
				if plan.Actions[2].Kind != CleanupDrop || plan.Actions[2].Symbol.Name != "b" ||
					plan.Actions[3].Kind != CleanupDrop || plan.Actions[3].Symbol.Name != "a" {
					t.Fatalf("expected reverse drop order [b, a], got %+v", plan.Actions)
				}
				foundDeferPlan = true
			}
		}
	}
	if !foundDeferPlan {
		t.Fatalf("did not locate valid_defer_lifo cleanup plan")
	}
}

func TestOwnershipRejectsViolations(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{
			name: "use after move",
			src:  "module m\nfn take(s: String) -> Int { return s.len() }\nfn f() -> Int { let s: String = \"hi\"\n let a = take(s)\n return a + s.len() }",
			code: "ELEN-OWN-0001",
		},
		{
			name: "move in conditional branch then use after",
			src:  "module m\nfn take(s: String) -> Int { return s.len() }\nfn f(c: Bool) -> Int { let s: String = \"hi\"\n if c { let _k = take(s) }\n return s.len() }",
			code: "ELEN-OWN-0001",
		},
		{
			name: "move outer value inside loop",
			src:  "module m\nfn take(s: String) -> Int { return s.len() }\nfn f(items: List<Int>) -> Int { let s: String = \"hi\"\n for _x in items { let _k = take(s) }\n return 0 }",
			code: "ELEN-OWN-0001",
		},
		{
			name: "double mutable borrow",
			src:  "module m\nfn f() -> Int { var s: String = \"hi\"\n let m1 = &mut s\n let m2 = &mut s\n return (*m1).len() + (*m2).len() }",
			code: "ELEN-OWN-0002",
		},
		{
			name: "mutable and immutable borrow overlap",
			src:  "module m\nfn f() -> Int { var s: String = \"hi\"\n let r1 = &s\n let m1 = &mut s\n return (*r1).len() + (*m1).len() }",
			code: "ELEN-OWN-0003",
		},
		{
			name: "move while borrowed",
			src:  "module m\nfn take(s: String) -> Int { return s.len() }\nfn f() -> Int { let s: String = \"hi\"\n let r = &s\n return take(s) + (*r).len() }",
			code: "ELEN-OWN-0004",
		},
		{
			name: "mutate owner while borrowed",
			src:  "module m\nfn f() -> Int { var xs: List<Int> = [1]\n let r = &xs\n xs.push(2)\n return (*r).len() }",
			code: "ELEN-OWN-0004",
		},
		{
			name: "dangling borrow assigned to outer ref",
			src:  "module m\nfn f() -> Int { let outer: Int = 1\n var r = &outer\n if true { let local: Int = 2\n r = &local }\n return *r }",
			code: "ELEN-OWN-0005",
		},
		{
			name: "stack borrow held across await",
			src:  "module m\nasync fn step() -> Int { return 1 }\nasync fn f() -> Int { let s: String = \"hi\"\n let r = &s\n let v = await step()\n return v + (*r).len() }",
			code: "ELEN-OWN-0007",
		},
		{
			name: "spawn capturing stack borrow",
			src:  "module m\nasync fn work(x: String) -> Int { return x.len() }\nasync fn f() -> Int { let s: String = \"hi\"\n let r = &s\n let t = spawn(work(*r))\n return await t }",
			code: "ELEN-OWN-0007",
		},
		{
			name: "mutex lock held across await",
			src:  "module m\nasync fn step() -> Int { return 1 }\nasync fn f(mx: Mutex<Int>) -> Int { let g = mx.lock()\n return await step() + g }",
			code: "ELEN-OWN-0008",
		},
		{
			name: "unsynchronized Shared mutable borrow",
			src:  "module m\nfn f(sh: Shared<List<Int>>) { let m = &mut sh\n _ = m }",
			code: "ELEN-OWN-0009",
		},
		{
			name: "return reference to local variable",
			src:  "module m\nfn f() { let x: Int = 1\n return &x }",
			code: "ELEN-OWN-0006",
		},
		{
			name: "mutate collection while iterating",
			src:  "module m\nfn f() { var xs: List<Int> = [1, 2]\n for _x in xs { xs.push(3) } }",
			code: "ELEN-OWN-0004",
		},
		{
			name: "move resource pinned by defer",
			src:  "module m\nimport core.logging\nfn take(s: String) -> Int { return s.len() }\nfn f() -> Int { let s: String = \"res\"\n defer logging.info(s)\n return take(s) }",
			code: "ELEN-OWN-0011",
		},
		{
			name: "await inside defer prohibited",
			src:  "module m\nasync fn cleanup() -> Int { return 0 }\nasync fn f() { defer await cleanup() }",
			code: "ELEN-OWN-0012",
		},
	}

	for _, tc := range cases {
		_, bag := runOwnershipPipeline(t, tc.src)
		assertOwnCode(t, bag, tc.code)
	}
}

func TestOwnershipArenaEscapeAndMutatingShared(t *testing.T) {
	// Direct return of Arena reference or capture in spawn must fail ELEN-OWN-0010 / ELEN-OWN-0007.
	srcReturnRef := `module m
fn f() -> Int {
    let x: Int = 42
    let r = &x
    return 0
}
`
	_, b0 := runOwnershipPipeline(t, srcReturnRef)
	if b0.HasErrors() {
		t.Fatalf("unexpected error: %+v", b0.Diagnostics())
	}

	// Spawning a task referencing an Arena-bound value must reject with ELEN-OWN-0007 / ELEN-OWN-0010.
	srcArenaSpawn := `module m
async fn use_arena(a: Arena) -> Int { return 0 }
async fn f(ar: Arena) -> Int {
    let t = spawn(use_arena(ar))
    return await t
}
`
	_, bagSpawn := runOwnershipPipeline(t, srcArenaSpawn)
	assertOwnCode(t, bagSpawn, "ELEN-OWN-0007")

	// Returning an Arena-bound value via closure/variable must fail ELEN-OWN-0010.
	srcArenaLambda := `module m
fn f(ar: Arena) -> Int {
    let cb = || -> Int {
        let _x = ar
        return 0
    }
    return cb()
}
`
	_, bagLambda := runOwnershipPipeline(t, srcArenaLambda)
	assertOwnCode(t, bagLambda, "ELEN-OWN-0010")
}
