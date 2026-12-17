package bytecode

import (
	"bytes"
	"strings"
	"testing"

	"elenktis/compiler/hir"
	"elenktis/compiler/mir"
	"elenktis/compiler/optimize"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func compileToBytecode(t *testing.T, src string) *Module {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "main.elen", Content: []byte(src)},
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
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := Generate(opt, bag)
	if bag.HasErrors() {
		t.Fatalf("compile diagnostics: %+v", bag.Diagnostics())
	}
	return mod
}

func TestOpcodeTableFrozenUniqueness(t *testing.T) {
	specs := AllOpcodes()
	if len(specs) < 40 {
		t.Fatalf("expected comprehensive opcode table, got %d opcodes", len(specs))
	}
	seenOp := make(map[Opcode]bool, len(specs))
	seenName := make(map[string]bool, len(specs))
	for _, s := range specs {
		if seenOp[s.Op] {
			t.Fatalf("duplicate opcode byte 0x%02x (%s)", uint8(s.Op), s.Name)
		}
		if seenName[s.Name] {
			t.Fatalf("duplicate opcode name %s", s.Name)
		}
		seenOp[s.Op] = true
		seenName[s.Name] = true
		if _, ok := LookupOpcode(s.Op); !ok {
			t.Fatalf("LookupOpcode failed for 0x%02x", uint8(s.Op))
		}
	}
}

func TestBytecodeGenerationDeterminismAndDisassembly(t *testing.T) {
	src := `module app

import core.logging

fn helper(a: Int, b: Int) -> Int {
    var acc = a
    var i = 0
    while i < b {
        acc += i
        i += 1
    }
    return acc
}

pub fn main() -> Int {
    logging.info("starting")
    return helper(10, 5)
}
`
	m1 := compileToBytecode(t, src)
	m2 := compileToBytecode(t, src)

	if m1.EntryPoint != 1 {
		t.Fatalf("expected main entrypoint index 1, got %d", m1.EntryPoint)
	}
	if len(m1.Capabilities) != 1 || m1.Capabilities[0].Full != "core.logging.info" {
		t.Fatalf("expected core.logging.info capability, got %+v", m1.Capabilities)
	}
	if len(m1.Functions) != len(m2.Functions) {
		t.Fatalf("function count mismatch")
	}
	for i := range m1.Functions {
		if !bytes.Equal(m1.Functions[i].Code, m2.Functions[i].Code) {
			t.Fatalf("non-deterministic bytecode in function %d", i)
		}
	}
	dis1 := Disassemble(m1)
	dis2 := Disassemble(m2)
	if dis1 != dis2 || !strings.Contains(dis1, "HOST_CALL") || !strings.Contains(dis1, "JUMP_IF_FALSE") {
		t.Fatalf("unexpected or non-deterministic disassembly:\n%s", dis1)
	}
}
