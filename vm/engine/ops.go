package engine

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"

	"elenktis/compiler/bytecode"
	"elenktis/runtime/errors"
	"elenktis/vm/frames"
	"elenktis/vm/memory"
)

func (vm *VM) stepExtended(ctx context.Context, cs *frames.CallStack, fr *frames.Frame, inst bytecode.DecodedInst) (memory.Value, bool, error) {
	mod := vm.prog.Module
	switch inst.Op {
	case bytecode.OpNeg:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if v.Kind == memory.ValFloat {
			return memory.Value{}, false, cs.Push(memory.FloatVal(-v.Float))
		}
		return memory.Value{}, false, cs.Push(memory.IntVal(-v.Int))
	case bytecode.OpNot:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(memory.BoolVal(!v.Bool))
	case bytecode.OpAdd, bytecode.OpSub, bytecode.OpMul, bytecode.OpDiv, bytecode.OpMod,
		bytecode.OpAnd, bytecode.OpOr, bytecode.OpEq, bytecode.OpNeq,
		bytecode.OpLt, bytecode.OpLte, bytecode.OpGt, bytecode.OpGte:
		r, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		l, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		out, err := evalBinary(inst.Op, l, r)
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(out)

	case bytecode.OpNewStruct:
		typeName := mod.Constants[inst.Operands[0]].StrVal
		cnt := int(inst.Operands[1])
		vals, err := cs.PopN(cnt * 2)
		if err != nil {
			return memory.Value{}, false, err
		}
		fields := make(map[string]memory.Value, cnt)
		for i := 0; i < cnt; i++ {
			fields[vals[i*2].Str] = vals[i*2+1]
		}
		sv := memory.StructVal(typeName, fields)
		sv.ArenaID = vm.heap.ActiveArenaID()
		if err := vm.heap.TrackAlloc(1, memory.EstimateValueBytes(sv)); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(sv)

	case bytecode.OpGetField:
		obj, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		field := mod.Constants[inst.Operands[0]].StrVal
		if obj.Struct == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("field %q access on non-struct", field))
		}
		if obj.Kind == memory.ValProxyObj && strings.HasPrefix(field, "$") {
			return memory.Value{}, false, cs.Push(memory.NullVal())
		}
		val, ok := obj.Struct.Fields[field]
		if !ok {
			val = memory.NullVal()
		}
		if err := vm.heap.CheckValueAlive(val); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(val)

	case bytecode.OpSetField:
		val, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		obj, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		field := mod.Constants[inst.Operands[0]].StrVal
		if obj.Kind == memory.ValProxyObj {
			return memory.Value{}, false, errors.New(errors.CodeForbidden, http.StatusForbidden,
				fmt.Sprintf("cannot mutate immutable proxy object field %q", field))
		}
		if obj.Struct == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("set field %q on non-struct", field))
		}
		if memory.MaxArenaID(val) > obj.ArenaID {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot store arena-scoped value into longer-lived struct")
		}
		obj.Struct.Fields[field] = val
		return memory.Value{}, false, nil

	case bytecode.OpNewEnum:
		name := mod.Constants[inst.Operands[0]].StrVal
		tag := uint16(inst.Operands[1])
		args, err := cs.PopN(int(inst.Operands[2]))
		if err != nil {
			return memory.Value{}, false, err
		}
		ev := memory.EnumVal(name, tag, name, args)
		ev.ArenaID = vm.heap.ActiveArenaID()
		if err := vm.heap.TrackAlloc(1, memory.EstimateValueBytes(ev)); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(ev)

	case bytecode.OpTestVariant:
		target, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		variant := mod.Constants[inst.Operands[0]].StrVal
		return memory.Value{}, false, cs.Push(memory.BoolVal(testVariant(target, variant)))

	case bytecode.OpUnwrap:
		target, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		v, err := unwrapValue(target)
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(v)

	case bytecode.OpNewArray, bytecode.OpNewList:
		els, err := cs.PopN(int(inst.Operands[0]))
		if err != nil {
			return memory.Value{}, false, err
		}
		var out memory.Value
		if inst.Op == bytecode.OpNewList {
			out = memory.ListVal(els)
		} else {
			out = memory.ArrayVal(els)
		}
		out.ArenaID = vm.heap.ActiveArenaID()
		if err := vm.heap.TrackAlloc(1, memory.EstimateValueBytes(out)); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(out)

	case bytecode.OpNewMap:
		cnt := int(inst.Operands[0])
		raw, err := cs.PopN(cnt * 2)
		if err != nil {
			return memory.Value{}, false, err
		}
		entries := make([]memory.MapEntry, cnt)
		for i := 0; i < cnt; i++ {
			entries[i] = memory.MapEntry{Key: raw[i*2], Value: raw[i*2+1]}
		}
		mv := memory.MapVal(entries)
		mv.ArenaID = vm.heap.ActiveArenaID()
		if err := vm.heap.TrackAlloc(1, memory.EstimateValueBytes(mv)); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(mv)

	case bytecode.OpIndexGet:
		idx, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		col, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		v, err := indexGet(col, idx)
		if err != nil {
			return memory.Value{}, false, err
		}
		if err := vm.heap.CheckValueAlive(v); err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(v)

	case bytecode.OpIndexSet:
		val, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		idx, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		col, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if memory.MaxArenaID(val) > col.ArenaID {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot store arena-scoped value into longer-lived collection")
		}
		return memory.Value{}, false, indexSet(col, idx, val)

	case bytecode.OpLen:
		target, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(memory.IntVal(valueLen(target)))

	case bytecode.OpMakeSome:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(memory.SomeVal(v))
	case bytecode.OpMakeNone:
		return memory.Value{}, false, cs.Push(memory.NoneVal())
	case bytecode.OpMakeOk:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(memory.OkVal(v))
	case bytecode.OpMakeErr:
		v, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(memory.ErrVal(v))

	case bytecode.OpSpawn:
		thunk, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if thunk.Kind == memory.ValTask {
			return memory.Value{}, false, cs.Push(thunk)
		}
		if thunk.Kind != memory.ValClosure || thunk.Closure == nil {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "spawn expects async task or closure")
		}
		if memory.MaxArenaID(thunk) != 0 {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot spawn closure capturing arena-scoped value")
		}
		tid, spErr := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
			childCS := frames.NewCallStack(vm.meter)
			return vm.execWithStack(cctx, childCS, thunk.Closure.FuncID, thunk.Closure.Captures)
		})
		if spErr != nil {
			return memory.Value{}, false, spErr
		}
		return memory.Value{}, false, cs.Push(memory.TaskVal(tid))

	case bytecode.OpAwait:
		t, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if t.Kind != memory.ValTask {
			return memory.Value{}, false, cs.Push(t)
		}
		res, awErr := vm.sched.Await(ctx, t.HandleID)
		if awErr != nil {
			return memory.Value{}, false, awErr
		}
		return memory.Value{}, false, cs.Push(res)

	case bytecode.OpYield:
		runtime.Gosched()
		return memory.Value{}, false, cs.Push(memory.UnitVal())
	case bytecode.OpCheckCancel:
		cancelled := ctx != nil && ctx.Err() != nil
		return memory.Value{}, false, cs.Push(memory.BoolVal(cancelled))

	case bytecode.OpNewChannel:
		id, err := vm.sched.NewChannel(int(inst.Operands[0]))
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, cs.Push(memory.ChannelVal(id))
	case bytecode.OpChanSend:
		val, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		ch, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		if memory.MaxArenaID(val) != 0 {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot send arena-scoped value through channel")
		}
		if sErr := vm.sched.ChanSend(ctx, ch.HandleID, val); sErr != nil {
			return memory.Value{}, false, cs.Push(memory.ErrVal(memory.ErrorVal("ChannelClosed", sErr.Error())))
		}
		return memory.Value{}, false, cs.Push(memory.OkVal(memory.UnitVal()))
	case bytecode.OpChanRecv:
		ch, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		v, ok, rErr := vm.sched.ChanRecv(ctx, ch.HandleID)
		if rErr != nil {
			return memory.Value{}, false, rErr
		}
		if !ok {
			return memory.Value{}, false, cs.Push(memory.NoneVal())
		}
		return memory.Value{}, false, cs.Push(memory.SomeVal(v))
	case bytecode.OpChanClose:
		ch, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		return memory.Value{}, false, vm.sched.ChanClose(ch.HandleID)
	case bytecode.OpLock:
		lk, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		switch lk.Kind {
		case memory.ValLock:
			if _, lErr := vm.sched.LockMutexCtx(ctx, lk.HandleID); lErr != nil {
				return memory.Value{}, false, lErr
			}
			fr.PushLock(frames.LockHold{Kind: memory.ValLock, HandleID: lk.HandleID})
		case memory.ValRwLock:
			if _, lErr := vm.sched.LockRw(ctx, lk.HandleID); lErr != nil {
				return memory.Value{}, false, lErr
			}
			fr.PushLock(frames.LockHold{Kind: memory.ValRwLock, HandleID: lk.HandleID})
		}
		return memory.Value{}, false, nil
	case bytecode.OpUnlock:
		lk, err := cs.Pop()
		if err != nil {
			return memory.Value{}, false, err
		}
		vm.releaseLocalLock(fr, lk)
		return memory.Value{}, false, nil
	case bytecode.OpHostCall:
		capIdx := inst.Operands[0]
		args, err := cs.PopN(int(inst.Operands[1]))
		if err != nil {
			return memory.Value{}, false, err
		}
		capName := mod.Capabilities[capIdx].Full
		if vm.cfg.Registry.IsAsync(capName) {
			if !vm.cfg.Policy.Permitted(capName) {
				return memory.Value{}, false, errors.New(errors.CodeForbidden, http.StatusForbidden,
					fmt.Sprintf("capability %q denied by VM policy", capName))
			}
			tid, spErr := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
				return vm.cfg.Registry.Invoke(cctx, vm.cfg.Policy, capName, args)
			})
			if spErr != nil {
				return memory.Value{}, false, spErr
			}
			return memory.Value{}, false, cs.Push(memory.TaskVal(tid))
		}
		out, cErr := vm.cfg.Registry.Invoke(ctx, vm.cfg.Policy, capName, args)
		if cErr != nil {
			return memory.Value{}, false, cErr
		}
		return memory.Value{}, false, cs.Push(out)
	case bytecode.OpMethodCall:
		method := mod.Constants[inst.Operands[0]].StrVal
		args, err := cs.PopN(int(inst.Operands[1]))
		if err != nil {
			return memory.Value{}, false, err
		}
		if len(args) == 0 {
			return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "method call missing receiver")
		}
		out, mErr := vm.evalMethod(ctx, fr, args[0], method, args[1:])
		if mErr != nil {
			return memory.Value{}, false, mErr
		}
		return memory.Value{}, false, cs.Push(out)
	}
	return memory.Value{}, false, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
		fmt.Sprintf("unimplemented opcode %s", inst.Spec.Name))
}

func (vm *VM) releaseLocalLock(fr *frames.Frame, lk memory.Value) {
	if lk.Kind != memory.ValLock && lk.Kind != memory.ValRwLock {
		return
	}
	if fr != nil {
		if h, ok := fr.PopLock(lk.Kind, lk.HandleID); ok {
			vm.unlockHold(h)
			return
		}
		return
	}
	vm.unlockHold(frames.LockHold{Kind: lk.Kind, HandleID: lk.HandleID})
}
