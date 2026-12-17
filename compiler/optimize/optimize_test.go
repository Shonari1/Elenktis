package optimize

import (
	"testing"

	"elenktis/compiler/hir"
	"elenktis/compiler/mir"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func buildMIRFromSource(t *testing.T, src string) (*mir.Program, *source.DiagnosticBag) {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "test.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs: %v", err)
	}
	res := resolver.Resolve(units, bag)
	semantic.Validate(res, bag)
	typed := types.Check(res, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	if bag.HasErrors() {
		t.Fatalf("unexpected compile diagnostics before optimize: %v", bag.Diagnostics())
	}
	return mp, bag
}

func TestOptimizeFoldsConstantsAndPrunesDeadBranch(t *testing.T) {
	src := `module main

fn compute() -> Int {
    let x = 2 + 3 * 4
    if true {
        return x
    } else {
        return 999
    }
}
`
	mp, bag := buildMIRFromSource(t, src)
	beforeBlocks := len(mp.Functions[0].Blocks)
	optProg, stats := Optimize(mp, DefaultConfig(), bag)
	if bag.HasErrors() {
		t.Fatalf("unexpected post-optimize errors: %v", bag.Diagnostics())
	}
	if stats.ConstantsFolded == 0 || stats.BranchesFolded == 0 || stats.BlocksRemoved == 0 {
		t.Fatalf("expected folding and block removal, got stats %+v", stats)
	}
	if len(optProg.Functions[0].Blocks) >= beforeBlocks {
		t.Fatalf("expected fewer blocks after DCE: before=%d after=%d", beforeBlocks, len(optProg.Functions[0].Blocks))
	}
	if errs := mir.Verify(optProg); len(errs) > 0 {
		t.Fatalf("post-optimize MIR failed verification: %v", errs)
	}
}

func TestOptimizePreservesDivByZero(t *testing.T) {
	src := `module main

fn bad_div() -> Int {
    return 10 / 0
}
`
	mp, bag := buildMIRFromSource(t, src)
	optProg, stats := Optimize(mp, DefaultConfig(), bag)
	if bag.HasErrors() {
		t.Fatalf("unexpected errors: %v", bag.Diagnostics())
	}
	if stats.ConstantsFolded != 0 {
		t.Fatalf("division by zero must NOT be constant folded, got stats %+v", stats)
	}
	foundDiv := false
	for _, b := range optProg.Functions[0].Blocks {
		for _, st := range b.Stmts {
			if as, ok := st.(*mir.AssignStmt); ok {
				if bin, ok := as.Value.(*mir.BinaryRvalue); ok && bin.Op == token.Slash {
					foundDiv = true
				}
			}
		}
	}
	if !foundDiv {
		t.Fatalf("expected division by zero instruction to remain in MIR")
	}
}

func TestOptimizeUnaryAndStringCompare(t *testing.T) {
	src := `module main

fn same() -> Bool {
    return "hello" == "hello" && !false
}

fn neg() -> Int {
    let x = 42
    return -x
}
`
	mp, bag := buildMIRFromSource(t, src)
	optProg, stats := Optimize(mp, DefaultConfig(), bag)
	if bag.HasErrors() {
		t.Fatalf("unexpected errors: %v", bag.Diagnostics())
	}
	if stats.ConstantsFolded < 2 {
		t.Fatalf("expected at least 2 folded constants, got %d", stats.ConstantsFolded)
	}
	if errs := mir.Verify(optProg); len(errs) > 0 {
		t.Fatalf("MIR verification errors: %v", errs)
	}
}
