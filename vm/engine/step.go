package engine

import (
	"context"
	"net/http"

	"elenktis/compiler/bytecode"
	"elenktis/runtime/errors"
	"elenktis/vm/debug"
	"elenktis/vm/frames"
	"elenktis/vm/memory"
)

func (vm *VM) step(ctx context.Context, cs *frames.CallStack, fr *frames.Frame, inst bytecode.DecodedInst) (memory.Value, bool, error) {
	mod := vm.prog.Module
	switch inst.Op {
	case bytecode.OpNop:
		return memory.Value{}, false, nil
	case bytecode.OpLoadConst:
		return memory.Value{}, false, cs.Push(constToValue(mod.Constants[inst.Operands[0]]))
	case bytecode.OpLoadUnit:
		return memory.Value{}, false, cs.Push(memory.UnitVal())
	case bytecode.OpLoadNull:
		return memory.Value{}, false, cs.Push(memory.NullVal())
	case bytecode.OpLoadTrue:
		return memory.Value{}, false, cs.Push(memory.BoolVal(true))
	case bytecode.OpLoadFalse:
		return memory.Value{}, false, cs.Push(memory.BoolVal(false))
	case bytecode.OpLoadLocal, bytecode.OpCopyLocal:
		lid := inst.Operands[0]
		if int(lid) >= len(fr.Locals) || !fr.LocalInit[lid] {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "attempted to read uninitialized local")
		}
		v := fr.Locals[lid]
		if err := vm.heap.CheckValueAlive(v); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(v)
	case bytecode.OpMoveLocal:
		lid := inst.Operands[0]
		if int(lid) >= len(fr.Locals) || !fr.LocalInit[lid] {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "attempted to move uninitialized local")
		}
		v := fr.Locals[lid]
		if err := vm.heap.CheckValueAlive(v); err != nil {
			return memory.Value{}, false, err
		}
		fr.LocalInit[lid] = false
		fr.InvalidateLocal(lid)
		return memory.Value{}, false, cs.Push(v)
	case bytecode.OpStoreLocal:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		lid := inst.Operands[0]
		if int(lid) >= len(fr.Locals) {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "local index out of bounds")
		}
		if err := vm.heap.CheckValueAlive(v); err != nil {
			return memory.Value{}, false, err
		}
		fr.RefreshLocalAlive(lid)
		fr.Locals[lid] = v
		fr.LocalInit[lid] = true
		return memory.Value{}, false, nil
	case bytecode.OpLoadGlobal:
		gid := inst.Operands[0]
		vm.gMu.RLock()
		if int(gid) >= len(vm.globals) {
			vm.gMu.RUnlock()
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "global index out of bounds")
		}
		v := vm.globals[gid]
		vm.gMu.RUnlock()
		if err := vm.heap.CheckValueAlive(v); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(v)
	case bytecode.OpStoreGlobal:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if memory.MaxArenaID(v) != 0 {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot store arena-scoped value into global")
		}
		gid := inst.Operands[0]
		vm.gMu.Lock()
		if int(gid) >= len(vm.globals) {
			vm.gMu.Unlock()
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "global index out of bounds")
		}
		vm.globals[gid] = v
		vm.gMu.Unlock()
		return memory.Value{}, false, nil
	case bytecode.OpPop:
		_, err := cs.Pop()
		return memory.Value{}, false, err
	case bytecode.OpDup:
		v, err := cs.Peek()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(v)
	case bytecode.OpBorrowShared, bytecode.OpBorrowMut:
		lid := inst.Operands[0]
		if int(lid) >= len(fr.Locals) || !fr.LocalInit[lid] {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot borrow uninitialized or out-of-bounds local")
		}
		alive := fr.LocalAlive[lid]
		if alive == nil {
			alive = fr.RefreshLocalAlive(lid)
		}
		rv := memory.RefValWithLife(&fr.Locals[lid], inst.Op == bytecode.OpBorrowMut, alive)
		rv.ArenaID = vm.heap.ActiveArenaID()
		return memory.Value{}, false, cs.Push(rv)
	case bytecode.OpDeref:
		rv, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if !memory.IsRefAlive(rv) {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "dereference on invalid or expired ref")
		}
		if err := vm.heap.CheckValueAlive(rv); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(*rv.Ref.Slot)
	case bytecode.OpStoreDeref:
		val, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		rv, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if !memory.IsRefAlive(rv) || !rv.Ref.Mutable {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "store through invalid, expired, or non-mutable ref")
		}
		if err := vm.heap.CheckValueAlive(val); err != nil {
			return memory.Value{}, false, err
		}
		if memory.MaxArenaID(val) > rv.Ref.Slot.ArenaID {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot store arena-scoped value through outer reference")
		}
		*rv.Ref.Slot = val
		return memory.Value{}, false, nil
	case bytecode.OpDropLocal:
		lid := inst.Operands[0]
		if int(lid) >= len(fr.Locals) {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "drop local index out of bounds")
		}
		vm.releaseLocalLock(fr, fr.Locals[lid])
		fr.InvalidateLocal(lid)
		fr.Locals[lid] = memory.UnitVal()
		fr.LocalInit[lid] = false
		return memory.Value{}, false, nil
	case bytecode.OpJump:
		fr.PC = int(inst.Operands[0])
		return memory.Value{}, false, nil
	case bytecode.OpJumpIfFalse:
		cond, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if !cond.Bool {
			fr.PC = int(inst.Operands[0])
		}
		return memory.Value{}, false, nil
	case bytecode.OpJumpIfTrue:
		cond, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if cond.Bool {
			fr.PC = int(inst.Operands[0])
		}
		return memory.Value{}, false, nil
	case bytecode.OpCall:
		fid := inst.Operands[0]
		if int(fid) >= len(mod.Functions) || mod.Functions[fid] == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "call target function out of bounds")
		}
		args, err := cs.PopN(int(inst.Operands[1]))
		if err != nil {
			return memory.Value{}, false, err
		}
		callee := mod.Functions[fid]
		if callee.Async {
			tid, spErr := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
				childCS := frames.NewCallStack(vm.meter)
				return vm.execWithStack(cctx, childCS, fid, args)
			})
			if spErr != nil {
				return memory.Value{}, false, spErr
			}
			return memory.Value{}, false, cs.Push(memory.TaskVal(tid))
		}
		if _, err := cs.PushFrame(callee, args); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, nil
	case bytecode.OpMakeClosure:
		fid := inst.Operands[0]
		caps, err := cs.PopN(int(inst.Operands[1]))
		if err != nil {
			return memory.Value{}, false, err
		}
		cv := memory.ClosureVal(fid, caps)
		cv.ArenaID = vm.heap.ActiveArenaID()
		if err := vm.heap.TrackAlloc(1, memory.EstimateValueBytes(cv)); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(cv)
	case bytecode.OpCallClosure:
		args, err := cs.PopN(int(inst.Operands[0]))
		if err != nil {
			return memory.Value{}, false, err
		}
		calleeVal, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if calleeVal.Kind != memory.ValClosure || calleeVal.Closure == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "call target is not callable")
		}
		if err := vm.heap.CheckValueAlive(calleeVal); err != nil {
			return memory.Value{}, false, err
		}
		fid := int(calleeVal.Closure.FuncID)
		if fid < 0 || fid >= len(mod.Functions) || mod.Functions[fid] == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "closure target function out of bounds")
		}
		callee := mod.Functions[fid]
		if len(calleeVal.Closure.Captures) != int(callee.CaptureCount) {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "closure capture count mismatch")
		}
		fullArgs := append(append([]memory.Value(nil), calleeVal.Closure.Captures...), args...)
		if _, err := cs.PushFrame(callee, fullArgs); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, nil
	case bytecode.OpDeferPush:
		const maxFrameDefers = 1024
		if len(fr.Defers) >= maxFrameDefers {
			return memory.Value{}, false, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "frame defer limit exceeded")
		}
		fr.Defers = append(fr.Defers, inst.Operands[0])
		return memory.Value{}, false, nil
	case bytecode.OpDeferRun:
		for i := len(fr.Defers) - 1; i >= 0; i-- {
			if _, dErr := vm.execWithStack(ctx, cs, fr.Defers[i], nil); dErr != nil {
				return memory.Value{}, false, dErr
			}
		}
		fr.Defers = nil
		return memory.Value{}, false, nil
	case bytecode.OpArenaEnter:
		lid := uint16(inst.Operands[0])
		if _, err := vm.heap.EnterArena(lid); err != nil {
			return memory.Value{}, false, err
		}
		fr.Arenas = append(fr.Arenas, lid)
		return memory.Value{}, false, nil
	case bytecode.OpArenaExit:
		lid := uint16(inst.Operands[0])
		if len(fr.Arenas) == 0 || fr.Arenas[len(fr.Arenas)-1] != lid {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "arena exit local ID mismatch")
		}
		if err := vm.heap.ExitArena(lid); err != nil {
			return memory.Value{}, false, err
		}
		fr.Arenas = fr.Arenas[:len(fr.Arenas)-1]
		return memory.Value{}, false, nil
	case bytecode.OpArenaPromote:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		promoted, err := vm.heap.PromoteValue(uint16(inst.Operands[0]), v)
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(promoted)
	case bytecode.OpReturn:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if memory.MaxArenaID(v) != 0 {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot return arena-scoped value")
		}
		return v, true, nil
	case bytecode.OpReturnUnit:
		return memory.UnitVal(), true, nil
	case bytecode.OpTrap:
		cidx := inst.Operands[0]
		if int(cidx) >= len(mod.Constants) {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "VM trap")
		}
		return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, mod.Constants[cidx].StrVal)
	default:
		return vm.stepExtended(ctx, cs, fr, inst)
	}
}

func (vm *VM) wrapLocation(cs *frames.CallStack, err error) error {
	re, ok := err.(*errors.RuntimeError)
	if !ok {
		re = errors.New(errors.CodeVMTrap, http.StatusInternalServerError, err.Error()).WithCause(err)
	}
	if top := cs.Top(); top != nil && top.Func != nil {
		pc := top.PC
		if pc > 0 {
			pc--
		}
		if loc, found := debug.ResolveLocation(top.Func, pc); found {
			re = re.WithLocation(loc.File, loc.Line, loc.Column)
		}
	}
	return re
}

func constToValue(c bytecode.ConstEntry) memory.Value {
	switch c.Kind {
	case bytecode.ConstUnit:
		return memory.UnitVal()
	case bytecode.ConstNull:
		return memory.NullVal()
	case bytecode.ConstBool:
		return memory.BoolVal(c.BoolVal)
	case bytecode.ConstInt:
		return memory.IntVal(c.IntVal)
	case bytecode.ConstUInt:
		return memory.UIntVal(c.UIntVal)
	case bytecode.ConstFloat:
		return memory.FloatVal(c.FloatVal)
	case bytecode.ConstDuration:
		return memory.DurationVal(c.IntVal)
	case bytecode.ConstString:
		return memory.StringVal(c.StrVal)
	case bytecode.ConstBytes:
		return memory.BytesVal(c.BytesVal)
	case bytecode.ConstFunc:
		return memory.ClosureVal(c.FuncID, nil)
	default:
		return memory.UnitVal()
	}
}
