// Package bytecode defines the frozen Elenktis 1.0 typed bytecode instruction
// set, operand encodings, constant/capability tables, and MIR-to-bytecode codegen.
package bytecode

import (
	"encoding/binary"
	"fmt"
)

// Opcode identifies a frozen Elenktis 1.0 VM instruction byte.
// Numeric assignments are fixed for BytecodeVersion == 1 and must never be reused.
type Opcode uint8

const (
	OpNop Opcode = 0x00

	// 1. Constants and local/global loads & stores (0x01 - 0x0F).
	OpLoadConst   Opcode = 0x01 // [u32 const_idx] -> push 1
	OpLoadUnit    Opcode = 0x02 // [] -> push 1 Unit
	OpLoadNull    Opcode = 0x03 // [] -> push 1 Null
	OpLoadTrue    Opcode = 0x04 // [] -> push 1 Bool
	OpLoadFalse   Opcode = 0x05 // [] -> push 1 Bool
	OpLoadLocal   Opcode = 0x06 // [u16 local_idx] -> push 1
	OpStoreLocal  Opcode = 0x07 // [u16 local_idx] -> pop 1
	OpLoadGlobal  Opcode = 0x08 // [u32 global_idx] -> push 1
	OpStoreGlobal Opcode = 0x09 // [u32 global_idx] -> pop 1
	OpPop         Opcode = 0x0A // [] -> pop 1
	OpDup         Opcode = 0x0B // [] -> pop 1, push 2

	// 2. Move, copy, and borrow operations (0x10 - 0x1F).
	OpMoveLocal    Opcode = 0x10 // [u16 local_idx] -> push 1
	OpCopyLocal    Opcode = 0x11 // [u16 local_idx] -> push 1
	OpBorrowShared Opcode = 0x12 // [u16 local_idx] -> push 1 Ref
	OpBorrowMut    Opcode = 0x13 // [u16 local_idx] -> push 1 MutRef
	OpDeref        Opcode = 0x14 // [] -> pop 1 Ref, push 1
	OpStoreDeref   Opcode = 0x15 // [] -> pop 2 (ref, val)
	OpDropLocal    Opcode = 0x16 // [u16 local_idx] -> release local slot

	// 3. Arithmetic, logical, and comparison operations (0x20 - 0x2F).
	OpAdd Opcode = 0x20
	OpSub Opcode = 0x21
	OpMul Opcode = 0x22
	OpDiv Opcode = 0x23
	OpMod Opcode = 0x24
	OpNeg Opcode = 0x25
	OpNot Opcode = 0x26
	OpAnd Opcode = 0x27
	OpOr  Opcode = 0x28
	OpEq  Opcode = 0x29
	OpNeq Opcode = 0x2A
	OpLt  Opcode = 0x2B
	OpLte Opcode = 0x2C
	OpGt  Opcode = 0x2D
	OpGte Opcode = 0x2E

	// 4. Branches and jumps (0x30 - 0x3F).
	OpJump        Opcode = 0x30 // [u32 target_pc]
	OpJumpIfFalse Opcode = 0x31 // [u32 target_pc] -> pop 1 Bool
	OpJumpIfTrue  Opcode = 0x32 // [u32 target_pc] -> pop 1 Bool

	// 5. Function calls and closures (0x40 - 0x4F).
	OpCall        Opcode = 0x40 // [u32 func_idx, u8 argc] -> pop argc, push 1
	OpCallClosure Opcode = 0x41 // [u8 argc] -> pop argc+1, push 1
	OpMakeClosure Opcode = 0x42 // [u32 func_idx, u16 cap_count] -> pop cap_count, push 1
	OpMethodCall  Opcode = 0x43 // [u32 method_name_const, u8 argc] -> pop argc, push 1

	// 6. Struct/enum construction and field access (0x50 - 0x5F).
	OpNewStruct   Opcode = 0x50 // [u32 type_const, u16 field_count] -> pop 2*field_count, push 1
	OpGetField    Opcode = 0x51 // [u32 field_const] -> pop 1, push 1
	OpSetField    Opcode = 0x52 // [u32 field_const] -> pop 2 (target, val)
	OpNewEnum     Opcode = 0x53 // [u32 type_const, u16 tag, u8 argc] -> pop argc, push 1
	OpTestVariant Opcode = 0x54 // [u32 variant_const] -> pop 1, push 1 Bool
	OpUnwrap      Opcode = 0x55 // [] -> pop 1, push 1

	// 7. Collection operations (0x60 - 0x6F).
	OpNewArray Opcode = 0x60 // [u16 count] -> pop count, push 1
	OpNewList  Opcode = 0x61 // [u16 count] -> pop count, push 1
	OpNewMap   Opcode = 0x62 // [u16 pair_count] -> pop 2*pair_count, push 1
	OpIndexGet Opcode = 0x63 // [] -> pop 2, push 1
	OpIndexSet Opcode = 0x64 // [] -> pop 3
	OpLen      Opcode = 0x65 // [] -> pop 1, push 1

	// 8. Error/Option/Result operations (0x70 - 0x7F).
	OpMakeSome Opcode = 0x70 // [] -> pop 1, push 1 Option
	OpMakeNone Opcode = 0x71 // [] -> push 1 Option
	OpMakeOk   Opcode = 0x72 // [] -> pop 1, push 1 Result
	OpMakeErr  Opcode = 0x73 // [] -> pop 1, push 1 Result

	// 9. Task creation, await, and cancellation checks (0x80 - 0x8F).
	OpSpawn       Opcode = 0x80 // [] -> pop 1, push 1 Task
	OpAwait       Opcode = 0x81 // [] -> pop 1 Task, push 1
	OpYield       Opcode = 0x82 // [] -> push 1 Unit
	OpCheckCancel Opcode = 0x83 // [] -> push 1 Bool

	// 10. Channel & synchronization operations (0x90 - 0x9F).
	OpNewChannel Opcode = 0x90 // [u32 capacity] -> push 1 Channel
	OpChanSend   Opcode = 0x91 // [] -> pop 2, push 1
	OpChanRecv   Opcode = 0x92 // [] -> pop 1, push 1
	OpChanClose  Opcode = 0x93 // [] -> pop 1
	OpLock       Opcode = 0x94 // [] -> pop 1
	OpUnlock     Opcode = 0x95 // [] -> pop 1

	// 11. Host capability calls (0xA0 - 0xAF).
	OpHostCall Opcode = 0xA0 // [u32 cap_idx, u8 argc] -> pop argc, push 1

	// 12. Arena allocation/release (0xB0 - 0xBF).
	OpArenaEnter   Opcode = 0xB0 // [u16 local_idx]
	OpArenaExit    Opcode = 0xB1 // [u16 local_idx]
	OpArenaPromote Opcode = 0xB2 // [u16 local_idx] -> pop 1, push 1

	// 13. Defer registration and cleanup (0xC0 - 0xCF).
	OpDeferPush Opcode = 0xC0 // [u32 func_idx]
	OpDeferRun  Opcode = 0xC1 // []

	// 14. Return / trap (0xD0 - 0xDF).
	OpReturn     Opcode = 0xD0 // [] -> pop 1
	OpReturnUnit Opcode = 0xD1 // []
	OpTrap       Opcode = 0xD2 // [u32 msg_const]
)

// OpcodeSpec describes fixed operand layout and stack behavior for an Opcode.
type OpcodeSpec struct {
	Op            Opcode
	Name          string
	OperandWidths []int
	BasePop       int
	BasePush      int
	Terminates    bool
}

var opcodeSpecs = []OpcodeSpec{
	{OpNop, "NOP", nil, 0, 0, false},
	{OpLoadConst, "LOAD_CONST", []int{4}, 0, 1, false},
	{OpLoadUnit, "LOAD_UNIT", nil, 0, 1, false},
	{OpLoadNull, "LOAD_NULL", nil, 0, 1, false},
	{OpLoadTrue, "LOAD_TRUE", nil, 0, 1, false},
	{OpLoadFalse, "LOAD_FALSE", nil, 0, 1, false},
	{OpLoadLocal, "LOAD_LOCAL", []int{2}, 0, 1, false},
	{OpStoreLocal, "STORE_LOCAL", []int{2}, 1, 0, false},
	{OpLoadGlobal, "LOAD_GLOBAL", []int{4}, 0, 1, false},
	{OpStoreGlobal, "STORE_GLOBAL", []int{4}, 1, 0, false},
	{OpPop, "POP", nil, 1, 0, false},
	{OpDup, "DUP", nil, 1, 2, false},

	{OpMoveLocal, "MOVE_LOCAL", []int{2}, 0, 1, false},
	{OpCopyLocal, "COPY_LOCAL", []int{2}, 0, 1, false},
	{OpBorrowShared, "BORROW_SHARED", []int{2}, 0, 1, false},
	{OpBorrowMut, "BORROW_MUT", []int{2}, 0, 1, false},
	{OpDeref, "DEREF", nil, 1, 1, false},
	{OpStoreDeref, "STORE_DEREF", nil, 2, 0, false},
	{OpDropLocal, "DROP_LOCAL", []int{2}, 0, 0, false},

	{OpAdd, "ADD", nil, 2, 1, false},
	{OpSub, "SUB", nil, 2, 1, false},
	{OpMul, "MUL", nil, 2, 1, false},
	{OpDiv, "DIV", nil, 2, 1, false},
	{OpMod, "MOD", nil, 2, 1, false},
	{OpNeg, "NEG", nil, 1, 1, false},
	{OpNot, "NOT", nil, 1, 1, false},
	{OpAnd, "AND", nil, 2, 1, false},
	{OpOr, "OR", nil, 2, 1, false},
	{OpEq, "EQ", nil, 2, 1, false},
	{OpNeq, "NEQ", nil, 2, 1, false},
	{OpLt, "LT", nil, 2, 1, false},
	{OpLte, "LTE", nil, 2, 1, false},
	{OpGt, "GT", nil, 2, 1, false},
	{OpGte, "GTE", nil, 2, 1, false},

	{OpJump, "JUMP", []int{4}, 0, 0, true},
	{OpJumpIfFalse, "JUMP_IF_FALSE", []int{4}, 1, 0, false},
	{OpJumpIfTrue, "JUMP_IF_TRUE", []int{4}, 1, 0, false},

	{OpCall, "CALL", []int{4, 1}, 0, 1, false},
	{OpCallClosure, "CALL_CLOSURE", []int{1}, 1, 1, false},
	{OpMakeClosure, "MAKE_CLOSURE", []int{4, 2}, 0, 1, false},
	{OpMethodCall, "METHOD_CALL", []int{4, 1}, 0, 1, false},

	{OpNewStruct, "NEW_STRUCT", []int{4, 2}, 0, 1, false},
	{OpGetField, "GET_FIELD", []int{4}, 1, 1, false},
	{OpSetField, "SET_FIELD", []int{4}, 2, 0, false},
	{OpNewEnum, "NEW_ENUM", []int{4, 2, 1}, 0, 1, false},
	{OpTestVariant, "TEST_VARIANT", []int{4}, 1, 1, false},
	{OpUnwrap, "UNWRAP", nil, 1, 1, false},

	{OpNewArray, "NEW_ARRAY", []int{2}, 0, 1, false},
	{OpNewList, "NEW_LIST", []int{2}, 0, 1, false},
	{OpNewMap, "NEW_MAP", []int{2}, 0, 1, false},
	{OpIndexGet, "INDEX_GET", nil, 2, 1, false},
	{OpIndexSet, "INDEX_SET", nil, 3, 0, false},
	{OpLen, "LEN", nil, 1, 1, false},

	{OpMakeSome, "MAKE_SOME", nil, 1, 1, false},
	{OpMakeNone, "MAKE_NONE", nil, 0, 1, false},
	{OpMakeOk, "MAKE_OK", nil, 1, 1, false},
	{OpMakeErr, "MAKE_ERR", nil, 1, 1, false},

	{OpSpawn, "SPAWN", nil, 1, 1, false},
	{OpAwait, "AWAIT", nil, 1, 1, false},
	{OpYield, "YIELD", nil, 0, 1, false},
	{OpCheckCancel, "CHECK_CANCEL", nil, 0, 1, false},

	{OpNewChannel, "NEW_CHANNEL", []int{4}, 0, 1, false},
	{OpChanSend, "CHAN_SEND", nil, 2, 1, false},
	{OpChanRecv, "CHAN_RECV", nil, 1, 1, false},
	{OpChanClose, "CHAN_CLOSE", nil, 1, 0, false},
	{OpLock, "LOCK", nil, 1, 0, false},
	{OpUnlock, "UNLOCK", nil, 1, 0, false},

	{OpHostCall, "HOST_CALL", []int{4, 1}, 0, 1, false},

	{OpArenaEnter, "ARENA_ENTER", []int{2}, 0, 0, false},
	{OpArenaExit, "ARENA_EXIT", []int{2}, 0, 0, false},
	{OpArenaPromote, "ARENA_PROMOTE", []int{2}, 1, 1, false},

	{OpDeferPush, "DEFER_PUSH", []int{4}, 0, 0, false},
	{OpDeferRun, "DEFER_RUN", nil, 0, 0, false},

	{OpReturn, "RETURN", nil, 1, 0, true},
	{OpReturnUnit, "RETURN_UNIT", nil, 0, 0, true},
	{OpTrap, "TRAP", []int{4}, 0, 0, true},
}

var opcodeMap = func() map[Opcode]OpcodeSpec {
	m := make(map[Opcode]OpcodeSpec, len(opcodeSpecs))
	for _, s := range opcodeSpecs {
		m[s.Op] = s
	}
	return m
}()

// AllOpcodes returns a copy of the frozen opcode specification table.
func AllOpcodes() []OpcodeSpec {
	out := make([]OpcodeSpec, len(opcodeSpecs))
	copy(out, opcodeSpecs)
	return out
}

// LookupOpcode returns the frozen specification for op if defined.
func LookupOpcode(op Opcode) (OpcodeSpec, bool) {
	s, ok := opcodeMap[op]
	return s, ok
}

// StackEffect returns (popCount, pushCount) for an instruction with decoded operands.
func StackEffect(op Opcode, operands []uint32) (int, int) {
	s, ok := opcodeMap[op]
	if !ok {
		return 0, 0
	}
	pop := s.BasePop
	switch op {
	case OpCall, OpMethodCall, OpHostCall:
		if len(operands) >= 2 {
			pop += int(operands[1])
		}
	case OpCallClosure:
		if len(operands) >= 1 {
			pop += int(operands[0])
		}
	case OpMakeClosure, OpNewStruct:
		if len(operands) >= 2 {
			mul := 1
			if op == OpNewStruct {
				mul = 2
			}
			pop += int(operands[1]) * mul
		}
	case OpNewEnum:
		if len(operands) >= 3 {
			pop += int(operands[2])
		}
	case OpNewArray, OpNewList:
		if len(operands) >= 1 {
			pop += int(operands[0])
		}
	case OpNewMap:
		if len(operands) >= 1 {
			pop += int(operands[0]) * 2
		}
	}
	return pop, s.BasePush
}

// DecodedInst represents one decoded instruction at PC.
type DecodedInst struct {
	PC       int
	Op       Opcode
	Spec     OpcodeSpec
	Operands []uint32
	Size     int
}

// DecodeInstruction decodes the instruction starting at code[pc].
func DecodeInstruction(code []byte, pc int) (DecodedInst, error) {
	if pc < 0 || pc >= len(code) {
		return DecodedInst{}, fmt.Errorf("pc %d out of range [0, %d)", pc, len(code))
	}
	op := Opcode(code[pc])
	spec, ok := LookupOpcode(op)
	if !ok {
		return DecodedInst{}, fmt.Errorf("unknown opcode 0x%02x at pc %d", uint8(op), pc)
	}
	offset := pc + 1
	ops := make([]uint32, len(spec.OperandWidths))
	for i, w := range spec.OperandWidths {
		if offset+w > len(code) {
			return DecodedInst{}, fmt.Errorf("truncated operand for %s at pc %d", spec.Name, pc)
		}
		switch w {
		case 1:
			ops[i] = uint32(code[offset])
		case 2:
			ops[i] = uint32(binary.BigEndian.Uint16(code[offset : offset+2]))
		case 4:
			ops[i] = binary.BigEndian.Uint32(code[offset : offset+4])
		default:
			return DecodedInst{}, fmt.Errorf("unsupported operand width %d for %s", w, spec.Name)
		}
		offset += w
	}
	return DecodedInst{
		PC:       pc,
		Op:       op,
		Spec:     spec,
		Operands: ops,
		Size:     offset - pc,
	}, nil
}
