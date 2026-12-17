package engine

import (
	"context"
	"encoding/binary"
	"testing"

	"elenktis/compiler/bytecode"
	"elenktis/internal/version"
	"elenktis/vm/memory"
)

func TestVMOpSetFieldTrapsOnImmutableProxyObj(t *testing.T) {
	var code []byte
	emit := func(op bytecode.Opcode, ops ...uint32) {
		code = append(code, byte(op))
		spec, ok := bytecode.LookupOpcode(op)
		if !ok {
			t.Fatalf("unknown op %v", op)
		}
		for i, w := range spec.OperandWidths {
			var b [4]byte
			switch w {
			case 1:
				code = append(code, byte(ops[i]))
			case 2:
				binary.BigEndian.PutUint16(b[:2], uint16(ops[i]))
				code = append(code, b[:2]...)
			case 4:
				binary.BigEndian.PutUint32(b[:4], ops[i])
				code = append(code, b[:4]...)
			}
		}
	}

	emit(bytecode.OpLoadLocal, 0)
	emit(bytecode.OpLoadConst, 0)
	emit(bytecode.OpSetField, 1)
	emit(bytecode.OpReturnUnit)

	fn := &bytecode.FuncChunk{
		ID:         0,
		Name:       "mutate_ctx",
		Pub:        true,
		MaxStack:   8,
		ParamTypes: []bytecode.TypeTag{bytecode.TypeProxy},
		ReturnType: bytecode.TypeUnit,
		LocalTypes: []bytecode.TypeTag{bytecode.TypeProxy},
		Code:       code,
	}

	mod := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		ModuleName:      "test.immut",
		EntryPoint:      -1,
		Constants: []bytecode.ConstEntry{
			{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "tampered"},
			{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "route_id"},
		},
		Functions: []*bytecode.FuncChunk{fn},
	}

	prog, err := LoadModule(mod, HookSandboxConfig())
	if err != nil {
		t.Fatalf("LoadModule failed: %v", err)
	}
	vm, err := New(prog, HookSandboxConfig())
	if err != nil {
		t.Fatalf("VM New failed: %v", err)
	}
	defer vm.Close()

	_, callErr := vm.CallFuncID(context.Background(), 0, memory.ProxyObjVal("HookContext", map[string]memory.Value{
		"route_id": memory.StringVal("orig.route"),
	}))
	if callErr == nil {
		t.Fatalf("expected OpSetField on ValProxyObj to trap fail-closed at runtime")
	}
}
