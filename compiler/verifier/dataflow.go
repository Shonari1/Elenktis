package verifier

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
)

type absState struct {
	stack      []bytecode.TypeTag
	init       []bool
	arenaDepth int
	lockDepth  int
}

func (s absState) clone() absState {
	st := make([]bytecode.TypeTag, len(s.stack))
	copy(st, s.stack)
	in := make([]bool, len(s.init))
	copy(in, s.init)
	return absState{
		stack:      st,
		init:       in,
		arenaDepth: s.arenaDepth,
		lockDepth:  s.lockDepth,
	}
}

func verifyFunctionCode(mod *bytecode.Module, fn *bytecode.FuncChunk, cfg Config, bag *source.DiagnosticBag) {
	insts := make(map[int]bytecode.DecodedInst)
	var ordered []bytecode.DecodedInst
	pc := 0
	for pc < len(fn.Code) {
		inst, err := bytecode.DecodeInstruction(fn.Code, pc)
		if err != nil {
			bag.Add(verDiag("ELEN-VER-0009", fmt.Sprintf("function %q decode failure: %v", fn.Name, err), fn.Name))
			return
		}
		insts[pc] = inst
		ordered = append(ordered, inst)
		pc += inst.Size
	}
	if len(ordered) == 0 {
		return
	}
	if !ordered[len(ordered)-1].Spec.Terminates {
		bag.Add(verDiag("ELEN-VER-0016", fmt.Sprintf("function %q falls off end without terminator", fn.Name), fn.Name))
		return
	}

	preErrs := countErrors(bag)
	for _, inst := range ordered {
		verifyOperandsStatic(mod, fn, inst, insts, bag)
	}
	if countErrors(bag) > preErrs {
		return
	}

	runDataflow(mod, fn, insts, bag)
}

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

func runDataflow(mod *bytecode.Module, fn *bytecode.FuncChunk, insts map[int]bytecode.DecodedInst, bag *source.DiagnosticBag) {
	states := make(map[int]absState)
	initMap := make([]bool, len(fn.LocalTypes))
	for i := 0; i < len(fn.ParamTypes) && i < len(initMap); i++ {
		initMap[i] = true
	}
	states[0] = absState{init: initMap}
	queue := []int{0}
	inQueue := map[int]bool{0: true}

	enqueue := func(targetPC int, next absState) {
		prev, seen := states[targetPC]
		if !seen {
			states[targetPC] = next.clone()
			if !inQueue[targetPC] {
				queue = append(queue, targetPC)
				inQueue[targetPC] = true
			}
			return
		}
		if len(prev.stack) != len(next.stack) {
			bag.Add(verDiag("ELEN-VER-0017", fmt.Sprintf("stack height mismatch at pc %d (%d vs %d)",
				targetPC, len(prev.stack), len(next.stack)), fn.Name))
			return
		}
		if prev.arenaDepth != next.arenaDepth || prev.lockDepth != next.lockDepth {
			bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("arena/lock depth mismatch at pc %d", targetPC), fn.Name))
			return
		}
		changed := false
		for i := range prev.stack {
			if prev.stack[i] != next.stack[i] {
				if prev.stack[i] == bytecode.TypeAny {
					continue
				}
				if next.stack[i] == bytecode.TypeAny {
					prev.stack[i] = bytecode.TypeAny
					changed = true
					continue
				}
				bag.Add(verDiag("ELEN-VER-0017", fmt.Sprintf("stack slot #%d type mismatch at pc %d (%s vs %s)",
					i, targetPC, prev.stack[i], next.stack[i]), fn.Name))
				return
			}
		}
		for i := range prev.init {
			if prev.init[i] && !next.init[i] {
				prev.init[i] = false
				changed = true
			}
		}
		if changed {
			states[targetPC] = prev
			if !inQueue[targetPC] {
				queue = append(queue, targetPC)
				inQueue[targetPC] = true
			}
		}
	}

	for len(queue) > 0 {
		pc := queue[0]
		queue = queue[1:]
		delete(inQueue, pc)

		st := states[pc].clone()
		inst := insts[pc]
		succs, ok := stepInstruction(mod, fn, inst, &st, bag)
		if !ok {
			return
		}
		for _, targetPC := range succs {
			enqueue(targetPC, st)
		}
	}
}

func stepInstruction(mod *bytecode.Module, fn *bytecode.FuncChunk, inst bytecode.DecodedInst, st *absState, bag *source.DiagnosticBag) ([]int, bool) {
	popCount, _ := bytecode.StackEffect(inst.Op, inst.Operands)
	if len(st.stack) < popCount {
		bag.Add(verDiag("ELEN-VER-0019", fmt.Sprintf("stack underflow at pc %d (%s): need %d, have %d",
			inst.PC, inst.Spec.Name, popCount, len(st.stack)), fn.Name))
		return nil, false
	}

	popped := make([]bytecode.TypeTag, popCount)
	copy(popped, st.stack[len(st.stack)-popCount:])
	st.stack = st.stack[:len(st.stack)-popCount]

	push := func(tag bytecode.TypeTag) bool {
		if len(st.stack)+1 > int(fn.MaxStack) {
			bag.Add(verDiag("ELEN-VER-0020", fmt.Sprintf("stack overflow at pc %d (%s): limit %d",
				inst.PC, inst.Spec.Name, fn.MaxStack), fn.Name))
			return false
		}
		st.stack = append(st.stack, tag)
		return true
	}

	nextPC := inst.PC + inst.Size
	switch inst.Op {
	case bytecode.OpLoadConst:
		push(mod.Constants[inst.Operands[0]].Type)
	case bytecode.OpLoadUnit, bytecode.OpYield:
		push(bytecode.TypeUnit)
	case bytecode.OpLoadNull:
		push(bytecode.TypeAny)
	case bytecode.OpLoadTrue, bytecode.OpLoadFalse, bytecode.OpNot, bytecode.OpAnd, bytecode.OpOr,
		bytecode.OpEq, bytecode.OpNeq, bytecode.OpLt, bytecode.OpLte, bytecode.OpGt, bytecode.OpGte,
		bytecode.OpTestVariant, bytecode.OpCheckCancel:
		push(bytecode.TypeBool)
	case bytecode.OpLoadLocal, bytecode.OpCopyLocal:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d reads uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		push(fn.LocalTypes[lid])
	case bytecode.OpMoveLocal:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d moves uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		st.init[lid] = false
		push(fn.LocalTypes[lid])
	case bytecode.OpBorrowShared:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d borrows uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		push(bytecode.TypeRef)
	case bytecode.OpBorrowMut:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d borrows mutably uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		push(bytecode.TypeMutRef)
	case bytecode.OpStoreLocal:
		lid := inst.Operands[0]
		if !compatibleType(popped[0], fn.LocalTypes[lid]) {
			bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d store local #%d type mismatch: %s vs %s",
				inst.PC, lid, popped[0], fn.LocalTypes[lid]), fn.Name))
			return nil, false
		}
		st.init[lid] = true
	case bytecode.OpDropLocal:
		st.init[inst.Operands[0]] = false
	case bytecode.OpLoadGlobal:
		push(mod.Globals[inst.Operands[0]].Type)
	case bytecode.OpStoreGlobal:
		gid := inst.Operands[0]
		if !compatibleType(popped[0], mod.Globals[gid].Type) {
			bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d store global #%d type mismatch", inst.PC, gid), fn.Name))
			return nil, false
		}
	case bytecode.OpDup:
		push(popped[0])
		push(popped[0])
	case bytecode.OpAdd, bytecode.OpSub, bytecode.OpMul, bytecode.OpDiv, bytecode.OpMod, bytecode.OpNeg:
		res := popped[0]
		if len(popped) == 2 && popped[0] == bytecode.TypeAny {
			res = popped[1]
		}
		push(res)
	case bytecode.OpJump:
		return []int{int(inst.Operands[0])}, true
	case bytecode.OpJumpIfFalse, bytecode.OpJumpIfTrue:
		if !compatibleType(popped[0], bytecode.TypeBool) {
			bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d branch requires Bool, got %s", inst.PC, popped[0]), fn.Name))
			return nil, false
		}
		return []int{int(inst.Operands[0]), nextPC}, true
	case bytecode.OpCall:
		callee := mod.Functions[inst.Operands[0]]
		if callee.Async {
			push(bytecode.TypeTask)
		} else {
			push(callee.ReturnType)
		}
	case bytecode.OpCallClosure, bytecode.OpMethodCall, bytecode.OpHostCall, bytecode.OpGetField, bytecode.OpIndexGet, bytecode.OpDeref, bytecode.OpUnwrap:
		push(bytecode.TypeAny)
	case bytecode.OpMakeClosure:
		push(bytecode.TypeClosure)
	case bytecode.OpNewStruct:
		push(bytecode.TypeStruct)
	case bytecode.OpNewEnum:
		push(bytecode.TypeEnum)
	case bytecode.OpNewArray:
		push(bytecode.TypeArray)
	case bytecode.OpNewList:
		push(bytecode.TypeList)
	case bytecode.OpNewMap:
		push(bytecode.TypeMap)
	case bytecode.OpLen:
		push(bytecode.TypeInt)
	case bytecode.OpMakeSome, bytecode.OpMakeNone, bytecode.OpChanRecv:
		push(bytecode.TypeOption)
	case bytecode.OpMakeOk, bytecode.OpMakeErr, bytecode.OpChanSend:
		push(bytecode.TypeResult)
	case bytecode.OpSpawn:
		push(bytecode.TypeTask)
	case bytecode.OpAwait:
		if !fn.Async {
			bag.Add(verDiag("ELEN-VER-0023", fmt.Sprintf("pc %d await forbidden in non-async function %q", inst.PC, fn.Name), fn.Name))
			return nil, false
		}
		if st.lockDepth > 0 {
			bag.Add(verDiag("ELEN-VER-0023", fmt.Sprintf("pc %d await forbidden while holding %d lock(s)", inst.PC, st.lockDepth), fn.Name))
			return nil, false
		}
		push(bytecode.TypeAny)
	case bytecode.OpNewChannel:
		push(bytecode.TypeChannel)
	case bytecode.OpLock:
		st.lockDepth++
	case bytecode.OpUnlock:
		if st.lockDepth == 0 {
			bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("pc %d unlock without held lock", inst.PC), fn.Name))
			return nil, false
		}
		st.lockDepth--
	case bytecode.OpArenaEnter:
		st.arenaDepth++
	case bytecode.OpArenaExit:
		if st.arenaDepth == 0 {
			bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("pc %d unbalanced arena_exit", inst.PC), fn.Name))
			return nil, false
		}
		st.arenaDepth--
	case bytecode.OpArenaPromote:
		push(popped[0])
	case bytecode.OpReturn:
		if !compatibleType(popped[0], fn.ReturnType) {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d return type %s incompatible with %s",
				inst.PC, popped[0], fn.ReturnType), fn.Name))
			return nil, false
		}
		if st.arenaDepth != 0 || st.lockDepth != 0 {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d return with active arena (%d) or lock (%d)",
				inst.PC, st.arenaDepth, st.lockDepth), fn.Name))
			return nil, false
		}
		return nil, true
	case bytecode.OpReturnUnit:
		if !compatibleType(bytecode.TypeUnit, fn.ReturnType) {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d unit return incompatible with %s", inst.PC, fn.ReturnType), fn.Name))
			return nil, false
		}
		if st.arenaDepth != 0 || st.lockDepth != 0 {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d unit return with active arena or lock", inst.PC), fn.Name))
			return nil, false
		}
		return nil, true
	case bytecode.OpTrap:
		return nil, true
	}

	if len(st.stack) > int(fn.MaxStack) {
		bag.Add(verDiag("ELEN-VER-0020", fmt.Sprintf("stack overflow at pc %d", inst.PC), fn.Name))
		return nil, false
	}
	return []int{nextPC}, true
}

func compatibleType(actual, expected bytecode.TypeTag) bool {
	if actual == expected || actual == bytecode.TypeAny || expected == bytecode.TypeAny {
		return true
	}
	return false
}
