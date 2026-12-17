package hir

import (
	"testing"

	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func buildHIR(t *testing.T, src string) (*Program, *source.DiagnosticBag) {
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
	if bag.HasErrors() {
		t.Fatalf("unexpected pre-HIR errors: %+v", bag.Diagnostics())
	}
	hp := Lower(own, bag)
	return hp, bag
}

func TestHIRLoweringPreservesStructureTypesAndCleanups(t *testing.T) {
	src := `module sample

import core.logging

pub fn compute(n: Int) -> Result<Int, Error> {
    var acc = 0
    for i in [1, 2, 3] {
        acc += i
    }
    defer logging.info("done")
    if acc > 0 {
        return Ok(acc + n)
    }
    return Ok(0)
}
`
	hp, bag := buildHIR(t, src)
	if bag.HasErrors() {
		t.Fatalf("HIR lowering/verification failed: %+v", bag.Diagnostics())
	}
	if len(hp.Modules) != 1 || len(hp.Modules[0].Functions) != 1 {
		t.Fatalf("expected 1 module and 1 function, got %+v", hp.Modules)
	}
	fn := hp.Modules[0].Functions[0]
	if fn.Name != "compute" || fn.Body == nil || len(fn.Body.Defers) != 1 {
		t.Fatalf("expected compute function with 1 defer in block cleanup, got %+v", fn)
	}
}

func TestHIRVerifierRejectsMalformedFunction(t *testing.T) {
	bad := &Program{
		Modules: []*Module{
			{
				Name: "bad",
				Functions: []*Function{
					{Name: "broken", ReturnType: nil},
				},
			},
		},
	}
	diags := bad.Verify()
	if len(diags) == 0 || diags[0].Code != "ELEN-HIR-0003" {
		t.Fatalf("expected ELEN-HIR-0003 diagnostic, got %+v", diags)
	}
}
