package verifier

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
)

type absState struct {
	stack      []bytecode.TypeTag
	stackFn    []int
	stackArena []int
	init       []bool
	localArena []int
	arenaStack []uint16
	lockDepth  int
}

func (s absState) clone() absState {
	st := append([]bytecode.TypeTag(nil), s.stack...)
	sf := append([]int(nil), s.stackFn...)
	sa := append([]int(nil), s.stackArena...)
	in := append([]bool(nil), s.init...)
	la := append([]int(nil), s.localArena...)
	as := append([]uint16(nil), s.arenaStack...)
	return absState{stack: st, stackFn: sf, stackArena: sa, init: in, localArena: la, arenaStack: as, lockDepth: s.lockDepth}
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

func runDataflow(mod *bytecode.Module, fn *bytecode.FuncChunk, insts map[int]bytecode.DecodedInst, bag *source.DiagnosticBag) {
	states := make(map[int]absState)
	initMap := make([]bool, len(fn.LocalTypes))
	for i := 0; i < len(fn.ParamTypes) && i < len(initMap); i++ {
		initMap[i] = true
	}
	states[0] = absState{init: initMap, localArena: make([]int, len(fn.LocalTypes))}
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
		if !arenaStacksEqual(prev.arenaStack, next.arenaStack) || prev.lockDepth != next.lockDepth {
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
		for i := range prev.stackArena {
			if i < len(next.stackArena) && next.stackArena[i] > prev.stackArena[i] {
				prev.stackArena[i] = next.stackArena[i]
				changed = true
			}
		}
		for i := range prev.init {
			if prev.init[i] && !next.init[i] {
				prev.init[i] = false
				changed = true
			}
			if i < len(prev.localArena) && i < len(next.localArena) && next.localArena[i] > prev.localArena[i] {
				prev.localArena[i] = next.localArena[i]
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
	var poppedFn []int
	if len(st.stackFn) >= popCount {
		poppedFn = append([]int(nil), st.stackFn[len(st.stackFn)-popCount:]...)
		st.stackFn = st.stackFn[:len(st.stackFn)-popCount]
	}

	var poppedArena []int
	if len(st.stackArena) >= popCount {
		poppedArena = append([]int(nil), st.stackArena[len(st.stackArena)-popCount:]...)
		st.stackArena = st.stackArena[:len(st.stackArena)-popCount]
	}

	pushFull := func(tag bytecode.TypeTag, fid, arenaLvl int) bool {
		if len(st.stack)+1 > int(fn.MaxStack) {
			bag.Add(verDiag("ELEN-VER-0020", fmt.Sprintf("stack overflow at pc %d (%s): limit %d",
				inst.PC, inst.Spec.Name, fn.MaxStack), fn.Name))
			return false
		}
		st.stack = append(st.stack, tag)
		st.stackFn = append(st.stackFn, fid)
		st.stackArena = append(st.stackArena, arenaLvl)
		return true
	}
	pushArena := func(tag bytecode.TypeTag, arenaLvl int) bool { return pushFull(tag, -1, arenaLvl) }
	push := func(tag bytecode.TypeTag) bool { return pushFull(tag, -1, 0) }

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
		pushArena(fn.LocalTypes[lid], st.localArena[lid])
	case bytecode.OpMoveLocal:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d moves uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		st.init[lid] = false
		pushArena(fn.LocalTypes[lid], st.localArena[lid])
	case bytecode.OpBorrowShared:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d borrows uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		pushArena(bytecode.TypeRef, maxInt(st.localArena[lid], len(st.arenaStack)))
	case bytecode.OpBorrowMut:
		lid := inst.Operands[0]
		if !st.init[lid] {
			bag.Add(verDiag("ELEN-VER-0021", fmt.Sprintf("pc %d borrows mutably uninitialized local #%d", inst.PC, lid), fn.Name))
			return nil, false
		}
		pushArena(bytecode.TypeMutRef, maxInt(st.localArena[lid], len(st.arenaStack)))
	case bytecode.OpStoreLocal:
		lid := inst.Operands[0]
		if !compatibleType(popped[0], fn.LocalTypes[lid]) {
			bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d store local #%d type mismatch: %s vs %s",
				inst.PC, lid, popped[0], fn.LocalTypes[lid]), fn.Name))
			return nil, false
		}
		st.init[lid] = true
		st.localArena[lid] = maxIntSlice(poppedArena)
	case bytecode.OpDropLocal:
		st.init[inst.Operands[0]] = false
		st.localArena[inst.Operands[0]] = 0
	case bytecode.OpLoadGlobal:
		push(mod.Globals[inst.Operands[0]].Type)
	case bytecode.OpStoreGlobal:
		gid := inst.Operands[0]
		if !compatibleType(popped[0], mod.Globals[gid].Type) {
			bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d store global #%d type mismatch", inst.PC, gid), fn.Name))
			return nil, false
		}
		if !rejectArenaEscape(fn, inst, maxIntSlice(poppedArena), "global store", bag) {
			return nil, false
		}
	case bytecode.OpDup:
		aLvl := maxIntSlice(poppedArena)
		pushArena(popped[0], aLvl)
		pushArena(popped[0], aLvl)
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
	case bytecode.OpCallClosure:
		fid := -1
		if len(poppedFn) > 0 {
			fid = poppedFn[0]
		}
		retType, ok := verifyClosureCall(mod, fn, inst, popped, fid, bag)
		if !ok {
			return nil, false
		}
		push(retType)
	case bytecode.OpMethodCall, bytecode.OpHostCall, bytecode.OpGetField, bytecode.OpIndexGet, bytecode.OpDeref, bytecode.OpUnwrap:
		push(bytecode.TypeAny)
	case bytecode.OpMakeClosure:
		pushFull(bytecode.TypeClosure, int(inst.Operands[0]), maxInt(len(st.arenaStack), maxIntSlice(poppedArena)))
	case bytecode.OpNewStruct:
		pushArena(bytecode.TypeStruct, maxInt(len(st.arenaStack), maxIntSlice(poppedArena)))
	case bytecode.OpNewEnum:
		pushArena(bytecode.TypeEnum, maxInt(len(st.arenaStack), maxIntSlice(poppedArena)))
	case bytecode.OpNewArray:
		pushArena(bytecode.TypeArray, maxInt(len(st.arenaStack), maxIntSlice(poppedArena)))
	case bytecode.OpNewList:
		pushArena(bytecode.TypeList, maxInt(len(st.arenaStack), maxIntSlice(poppedArena)))
	case bytecode.OpNewMap:
		pushArena(bytecode.TypeMap, maxInt(len(st.arenaStack), maxIntSlice(poppedArena)))
	case bytecode.OpLen:
		push(bytecode.TypeInt)
	case bytecode.OpMakeSome, bytecode.OpMakeNone, bytecode.OpChanRecv:
		pushArena(bytecode.TypeOption, maxIntSlice(poppedArena))
	case bytecode.OpMakeOk, bytecode.OpMakeErr:
		pushArena(bytecode.TypeResult, maxIntSlice(poppedArena))
	case bytecode.OpChanSend:
		if !rejectArenaEscape(fn, inst, maxIntSlice(poppedArena), "channel send", bag) {
			return nil, false
		}
		push(bytecode.TypeResult)
	case bytecode.OpSpawn:
		if !rejectArenaEscape(fn, inst, maxIntSlice(poppedArena), "task spawn", bag) {
			return nil, false
		}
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
		st.arenaStack = append(st.arenaStack, uint16(inst.Operands[0]))
	case bytecode.OpArenaExit:
		if !checkArenaExit(fn, inst, st, bag) {
			return nil, false
		}
	case bytecode.OpArenaPromote:
		outerLvl, ok := checkArenaPromote(fn, inst, st, popped, bag)
		if !ok {
			return nil, false
		}
		pushArena(popped[0], outerLvl)
	case bytecode.OpReturn:
		if !compatibleType(popped[0], fn.ReturnType) {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d return type %s incompatible with %s", inst.PC, popped[0], fn.ReturnType), fn.Name))
			return nil, false
		}
		if len(st.arenaStack) != 0 || st.lockDepth != 0 {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d return with active arena (%d) or lock (%d)", inst.PC, len(st.arenaStack), st.lockDepth), fn.Name))
			return nil, false
		}
		if !rejectArenaEscape(fn, inst, maxIntSlice(poppedArena), "return", bag) {
			return nil, false
		}
		return nil, true
	case bytecode.OpReturnUnit:
		if !compatibleType(bytecode.TypeUnit, fn.ReturnType) {
			bag.Add(verDiag("ELEN-VER-0024", fmt.Sprintf("pc %d unit return incompatible with %s", inst.PC, fn.ReturnType), fn.Name))
			return nil, false
		}
		if len(st.arenaStack) != 0 || st.lockDepth != 0 {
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
