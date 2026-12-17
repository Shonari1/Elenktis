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
		return memory.Value{}, false, cs.Push(fr.Locals[inst.Operands[0]])
	case bytecode.OpMoveLocal:
		lid := inst.Operands[0]
		v := fr.Locals[lid]
		fr.LocalInit[lid] = false
		return memory.Value{}, false, cs.Push(v)
	case bytecode.OpStoreLocal:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		lid := inst.Operands[0]
		fr.Locals[lid] = v
		fr.LocalInit[lid] = true
		return memory.Value{}, false, nil
	case bytecode.OpLoadGlobal:
		vm.gMu.RLock()
		v := vm.globals[inst.Operands[0]]
		vm.gMu.RUnlock()
		return memory.Value{}, false, cs.Push(v)
	case bytecode.OpStoreGlobal:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		vm.gMu.Lock()
		vm.globals[inst.Operands[0]] = v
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
	case bytecode.OpBorrowShared:
		return memory.Value{}, false, cs.Push(memory.RefVal(&fr.Locals[inst.Operands[0]], false))
	case bytecode.OpBorrowMut:
		return memory.Value{}, false, cs.Push(memory.RefVal(&fr.Locals[inst.Operands[0]], true))
	case bytecode.OpDeref:
		rv, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if rv.Kind != memory.ValRef || rv.Ref == nil || rv.Ref.Slot == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "dereference on invalid ref")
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
		if rv.Kind != memory.ValRef || rv.Ref == nil || rv.Ref.Slot == nil || !rv.Ref.Mutable {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "store through non-mutable ref")
		}
		*rv.Ref.Slot = val
		return memory.Value{}, false, nil
	case bytecode.OpDropLocal:
		lid := inst.Operands[0]
		vm.releaseLocalLock(fr, fr.Locals[lid])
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
		callee := mod.Functions[calleeVal.Closure.FuncID]
		fullArgs := append(append([]memory.Value(nil), calleeVal.Closure.Captures...), args...)
		if _, err := cs.PushFrame(callee, fullArgs); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, nil
	case bytecode.OpDeferPush:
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
		if err := vm.heap.ExitArena(lid); err != nil {
			return memory.Value{}, false, err
		}
		if len(fr.Arenas) > 0 {
			fr.Arenas = fr.Arenas[:len(fr.Arenas)-1]
		}
		return memory.Value{}, false, nil
	case bytecode.OpArenaPromote:
		return memory.Value{}, false, nil
	case bytecode.OpReturn:
		v, err := cs.Pop()
		return v, true, err
	case bytecode.OpReturnUnit:
		return memory.UnitVal(), true, nil
	case bytecode.OpTrap:
		msg := mod.Constants[inst.Operands[0]].StrVal
		return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, msg)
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
