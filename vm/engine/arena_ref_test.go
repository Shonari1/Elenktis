package engine

import (
	"context"
	"strings"
	"testing"

	"elenktis/compiler/bytecode"
	"elenktis/internal/version"
	"elenktis/vm/frames"
	"elenktis/vm/memory"
)

func TestVMRefRevocationAndArenaRuntimeTraps(t *testing.T) {
	fn := &bytecode.FuncChunk{
		ID:         0,
		Name:       "ops",
		ReturnType: bytecode.TypeAny,
		LocalTypes: []bytecode.TypeTag{bytecode.TypeAny, bytecode.TypeAny},
		MaxStack:   8,
		Code:       []byte{byte(bytecode.OpReturnUnit)},
	}
	mod := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		EntryPoint:      0,
		Constants:       []bytecode.ConstEntry{{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "f"}},
		Globals:         []bytecode.GlobalDef{{Name: "g", Type: bytecode.TypeAny}},
		Functions:       []*bytecode.FuncChunk{fn},
	}
	vm, err := New(&LoadedProgram{Module: mod}, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer vm.Close()

	cs := frames.NewCallStack(vm.meter)
	fr, err := cs.PushFrame(fn, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Store local 0, borrow mut ref, drop local 0 -> OpDeref and OpStoreDeref MUST trap.
	_ = cs.Push(memory.IntVal(10))
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpStoreLocal, Operands: []uint32{0}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpBorrowMut, Operands: []uint32{0}}); err != nil {
		t.Fatal(err)
	}
	refVal, _ := cs.Pop()
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpDropLocal, Operands: []uint32{0}}); err != nil {
		t.Fatal(err)
	}
	_ = cs.Push(refVal)
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpDeref}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired ref trap on OpDeref, got %v", err)
	}
	_ = cs.Push(refVal)
	_ = cs.Push(memory.IntVal(99))
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpStoreDeref}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired ref trap on OpStoreDeref, got %v", err)
	}

	// Enter arena 0, allocate arena-tagged list, verify escapes trap at runtime.
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpArenaEnter, Operands: []uint32{0}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpNewList, Operands: []uint32{0}}); err != nil {
		t.Fatal(err)
	}
	arenaList, _ := cs.Pop()
	if arenaList.ArenaID == 0 {
		t.Fatal("expected list allocated inside arena to carry non-zero ArenaID")
	}

	// Store arena value into global MUST trap.
	_ = cs.Push(arenaList)
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpStoreGlobal, Operands: []uint32{0}}); err == nil || !strings.Contains(err.Error(), "arena") {
		t.Fatalf("expected arena global escape trap, got %v", err)
	}

	// Return arena value MUST trap.
	_ = cs.Push(arenaList)
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpReturn}); err == nil || !strings.Contains(err.Error(), "arena") {
		t.Fatalf("expected arena return escape trap, got %v", err)
	}

	// Non-arena struct receiving arena value via OpSetField MUST trap.
	outer := memory.StructVal("Box", map[string]memory.Value{"f": memory.NullVal()})
	_ = cs.Push(outer)
	_ = cs.Push(arenaList)
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpSetField, Operands: []uint32{0}}); err == nil || !strings.Contains(err.Error(), "arena") {
		t.Fatalf("expected arena struct escape trap, got %v", err)
	}

	// Mismatched OpArenaExit local ID MUST trap.
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpArenaExit, Operands: []uint32{1}}); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected arena exit mismatch trap, got %v", err)
	}

	// Store unpromoted arena list in local 1, exit arena 0, then OpLoadLocal 1 MUST trap.
	_ = cs.Push(arenaList)
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpStoreLocal, Operands: []uint32{1}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpArenaExit, Operands: []uint32{0}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpLoadLocal, Operands: []uint32{1}}); err == nil || !strings.Contains(err.Error(), "exited arena") {
		t.Fatalf("expected exited arena read trap, got %v", err)
	}
}
