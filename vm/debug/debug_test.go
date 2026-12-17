package debug

import (
	"testing"

	"elenktis/compiler/bytecode"
)

func TestResolveLocationAndBoundedTracer(t *testing.T) {
	fn := &bytecode.FuncChunk{
		Name: "main",
		SourceMap: []bytecode.LineEntry{
			{PC: 0, File: "a.elen", Line: 3, Col: 1},
			{PC: 8, File: "a.elen", Line: 5, Col: 5},
			{PC: 16, File: "a.elen", Line: 9, Col: 2},
		},
	}
	loc, ok := ResolveLocation(fn, 10)
	if !ok || loc.Line != 5 || loc.Column != 5 {
		t.Fatalf("expected line 5 col 5 for PC=10, got %+v ok=%v", loc, ok)
	}
	if _, ok := ResolveLocation(nil, 0); ok {
		t.Fatalf("expected false for nil FuncChunk")
	}

	off := NewTracer(false, 4)
	off.Record("main", 0, bytecode.OpLoadUnit, 1)
	if len(off.Events()) != 0 {
		t.Fatalf("disabled tracer must not record events")
	}

	on := NewTracer(true, 3)
	on.Record("main", 0, bytecode.OpLoadUnit, 1)
	on.Record("main", 1, bytecode.OpLoadTrue, 2)
	on.Record("main", 2, bytecode.OpPop, 3)
	on.Record("main", 3, bytecode.OpReturnUnit, 4)
	ev := on.Events()
	if len(ev) != 3 || ev[0].PC != 1 || ev[2].Opcode != "RETURN_UNIT" {
		t.Fatalf("unexpected bounded tracer ring events: %+v", ev)
	}
}
