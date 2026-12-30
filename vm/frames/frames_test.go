package frames

import (
	"testing"

	"elenktis/compiler/bytecode"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

func TestCallStackAndOperandLimits(t *testing.T) {
	q := limits.DefaultQuotas()
	q.MaxCallDepth = 2
	q.MaxStackSlots = 3
	cs := NewCallStack(limits.NewMeter(q))

	if _, err := cs.Pop(); err == nil {
		t.Fatalf("expected underflow on empty Pop")
	}
	if _, err := cs.Peek(); err == nil {
		t.Fatalf("expected empty stack error on Peek")
	}
	if err := cs.Push(memory.IntVal(10)); err != nil {
		t.Fatalf("Push(10): %v", err)
	}
	if err := cs.Push(memory.IntVal(20)); err != nil {
		t.Fatalf("Push(20): %v", err)
	}
	fn := &bytecode.FuncChunk{
		ID:         0,
		Module:     "mod",
		Name:       "alpha",
		ParamTypes: []bytecode.TypeTag{bytecode.TypeInt},
		LocalTypes: []bytecode.TypeTag{bytecode.TypeInt, bytecode.TypeString},
	}
	fr, err := cs.PushFrame(fn, []memory.Value{memory.IntVal(7)})
	if err != nil {
		t.Fatalf("PushFrame alpha: %v", err)
	}
	if len(fr.Locals) != 2 || fr.Locals[0].Int != 7 || !fr.LocalInit[0] || fr.LocalInit[1] {
		t.Fatalf("unexpected initialized frame locals: %+v", fr)
	}

	// Only 1 stack slot remains (2 already pushed, max 3).
	if err := cs.Push(memory.IntVal(30)); err != nil {
		t.Fatalf("Push(30): %v", err)
	}
	if err := cs.Push(memory.IntVal(40)); err == nil {
		t.Fatalf("expected stack overflow at slot 4 > 3")
	}

	vals, err := cs.PopN(1)
	if err != nil || len(vals) != 1 || vals[0].Int != 30 {
		t.Fatalf("unexpected PopN(1): %+v, err=%v", vals, err)
	}
	if _, err := cs.PopN(5); err == nil {
		t.Fatalf("expected PopN underflow")
	}

	// Missing, excessive, and wrongly typed arguments must all trap in PushFrame.
	if _, err := cs.PushFrame(fn, nil); err == nil {
		t.Fatalf("expected arity error for missing argument")
	}
	if _, err := cs.PushFrame(fn, []memory.Value{memory.IntVal(1), memory.IntVal(2)}); err == nil {
		t.Fatalf("expected arity error for excessive arguments")
	}
	if _, err := cs.PushFrame(fn, []memory.Value{memory.StringVal("bad")}); err == nil {
		t.Fatalf("expected type mismatch error for wrong argument type")
	}

	if _, err := cs.PushFrame(fn, []memory.Value{memory.IntVal(9)}); err != nil {
		t.Fatalf("PushFrame depth 2: %v", err)
	}
	if _, err := cs.PushFrame(fn, []memory.Value{memory.IntVal(10)}); err == nil {
		t.Fatalf("expected call depth overflow at depth 3 > 2")
	}
	trace := cs.Trace(5)
	if len(trace) != 2 || trace[0].Name != "alpha" {
		t.Fatalf("unexpected frame trace: %+v", trace)
	}
	if _, err := cs.PopFrame(); err != nil {
		t.Fatalf("PopFrame(2): %v", err)
	}
	if _, err := cs.PopFrame(); err != nil {
		t.Fatalf("PopFrame(1): %v", err)
	}
	if cs.Depth() != 0 {
		t.Fatalf("expected Depth=0, got %d", cs.Depth())
	}
}
