package mir

import (
	"testing"

	"elenktis/compiler/hir"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func buildMIR(t *testing.T, src string) (*Program, *source.DiagnosticBag) {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "test.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs: %v", err)
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := Lower(hp, bag)
	return mp, bag
}

func TestMIRLoweringControlFlowCleanupAndTry(t *testing.T) {
	src := `module flow

import core.logging

fn parse(flag: Bool) -> Result<Int, Error> {
    return Ok(10)
}

pub fn run_test(items: [Int], cond: Bool) -> Result<Int, Error> {
    defer logging.info("cleanup")
    var sum = 0
    for x in items {
        if x == 0 {
            continue
        }
        sum += x
    }
    let v = parse(cond)?
    if cond && v > 0 {
        return Ok(sum + v)
    }
    return Ok(sum)
}
`
	mp, bag := buildMIR(t, src)
	if bag.HasErrors() {
		t.Fatalf("MIR lowering/verification failed: %+v", bag.Diagnostics())
	}
	if len(mp.Functions) != 2 {
		t.Fatalf("expected 2 MIR functions, got %d", len(mp.Functions))
	}
	runFn := mp.Functions[1]
	deferHostCalls := 0
	for _, bb := range runFn.Blocks {
		for _, st := range bb.Stmts {
			if as, ok := st.(*AssignStmt); ok {
				if hc, ok := as.Value.(*HostCallRvalue); ok && hc.Module == "core.logging" {
					deferHostCalls++
				}
			}
		}
	}
	// Defer cleanup should be emitted along try early return, conditional return, and final return.
	if deferHostCalls < 2 {
		t.Fatalf("expected LIFO defer cleanup emitted on multiple exits, got %d", deferHostCalls)
	}
}

func TestMIRVerifierRejectsMalformedCFGAndUninitializedRead(t *testing.T) {
	bad := &Program{
		Functions: []*Function{
			{
				ID:   0,
				Name: "bad_jump",
				Blocks: []*BasicBlock{
					{
						ID:   0,
						Term: &TermGoto{Target: 99},
					},
				},
			},
			{
				ID:   1,
				Name: "uninit_read",
				Locals: []Local{
					{ID: 0, Name: "x", Type: types.TypInt},
				},
				Blocks: []*BasicBlock{
					{
						ID:   0,
						Term: &TermReturn{Value: &Operand{Kind: OpCopy, Local: 0}},
					},
				},
			},
		},
	}
	diags := Verify(bad)
	hasJumpErr := false
	hasUninitErr := false
	for _, d := range diags {
		if d.Code == "ELEN-MIR-0003" {
			hasJumpErr = true
		}
		if d.Code == "ELEN-MIR-0005" {
			hasUninitErr = true
		}
	}
	if !hasJumpErr || !hasUninitErr {
		t.Fatalf("expected ELEN-MIR-0003 and ELEN-MIR-0005, got %+v", diags)
	}
}
