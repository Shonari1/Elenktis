package verifier

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
)

func verifyOperandsStatic(mod *bytecode.Module, fn *bytecode.FuncChunk, inst bytecode.DecodedInst, validPC map[int]bytecode.DecodedInst, bag *source.DiagnosticBag) {
	checkConst := func(idx uint32, needString bool) {
		if int(idx) >= len(mod.Constants) {
			bag.Add(verDiag("ELEN-VER-0010", fmt.Sprintf("pc %d constant index %d out of bounds", inst.PC, idx), fn.Name))
			return
		}
		if needString && mod.Constants[idx].Kind != bytecode.ConstString {
			bag.Add(verDiag("ELEN-VER-0010", fmt.Sprintf("pc %d constant #%d must be string", inst.PC, idx), fn.Name))
		}
	}
	checkLocal := func(idx uint32) {
		if int(idx) >= len(fn.LocalTypes) {
			bag.Add(verDiag("ELEN-VER-0011", fmt.Sprintf("pc %d local index %d out of bounds", inst.PC, idx), fn.Name))
		}
	}

	switch inst.Op {
	case bytecode.OpLoadConst:
		checkConst(inst.Operands[0], false)
	case bytecode.OpGetField, bytecode.OpSetField, bytecode.OpTestVariant, bytecode.OpMethodCall, bytecode.OpNewStruct, bytecode.OpNewEnum, bytecode.OpTrap:
		checkConst(inst.Operands[0], true)
	case bytecode.OpLoadLocal, bytecode.OpStoreLocal, bytecode.OpMoveLocal, bytecode.OpCopyLocal,
		bytecode.OpBorrowShared, bytecode.OpBorrowMut, bytecode.OpDropLocal,
		bytecode.OpArenaEnter, bytecode.OpArenaExit, bytecode.OpArenaPromote:
		checkLocal(inst.Operands[0])
	case bytecode.OpLoadGlobal, bytecode.OpStoreGlobal:
		if int(inst.Operands[0]) >= len(mod.Globals) {
			bag.Add(verDiag("ELEN-VER-0012", fmt.Sprintf("pc %d global index %d out of bounds", inst.PC, inst.Operands[0]), fn.Name))
		}
	case bytecode.OpCall:
		fid := int(inst.Operands[0])
		if fid < 0 || fid >= len(mod.Functions) {
			bag.Add(verDiag("ELEN-VER-0013", fmt.Sprintf("pc %d call target %d out of bounds", inst.PC, fid), fn.Name))
		} else {
			callee := mod.Functions[fid]
			expectedArgs := len(callee.ParamTypes) - int(callee.CaptureCount)
			if int(inst.Operands[1]) != expectedArgs {
				bag.Add(verDiag("ELEN-VER-0013", fmt.Sprintf("pc %d call argc %d does not match callee %q arity %d",
					inst.PC, inst.Operands[1], callee.Name, expectedArgs), fn.Name))
			}
		}
	case bytecode.OpMakeClosure:
		fid := int(inst.Operands[0])
		if fid < 0 || fid >= len(mod.Functions) {
			bag.Add(verDiag("ELEN-VER-0013", fmt.Sprintf("pc %d closure func %d out of bounds", inst.PC, fid), fn.Name))
		} else if uint16(inst.Operands[1]) != mod.Functions[fid].CaptureCount {
			bag.Add(verDiag("ELEN-VER-0013", fmt.Sprintf("pc %d closure capture count %d mismatch", inst.PC, inst.Operands[1]), fn.Name))
		}
	case bytecode.OpDeferPush:
		if int(inst.Operands[0]) >= len(mod.Functions) {
			bag.Add(verDiag("ELEN-VER-0013", fmt.Sprintf("pc %d defer func %d out of bounds", inst.PC, inst.Operands[0]), fn.Name))
		}
	case bytecode.OpHostCall:
		if int(inst.Operands[0]) >= len(mod.Capabilities) {
			bag.Add(verDiag("ELEN-VER-0014", fmt.Sprintf("pc %d capability index %d out of bounds", inst.PC, inst.Operands[0]), fn.Name))
		}
	case bytecode.OpJump, bytecode.OpJumpIfFalse, bytecode.OpJumpIfTrue:
		target := int(inst.Operands[0])
		if _, ok := validPC[target]; !ok {
			bag.Add(verDiag("ELEN-VER-0015", fmt.Sprintf("pc %d jump target %d is not a valid instruction boundary", inst.PC, target), fn.Name))
		}
	}
}
