package engine

import (
	"context"
	"fmt"
	"net/http"

	"elenktis/compiler/bytecode"
	"elenktis/runtime/errors"
	"elenktis/vm/frames"
	"elenktis/vm/memory"
)

func (vm *VM) evalMethod(ctx context.Context, fr *frames.Frame, recv memory.Value, method string, args []memory.Value) (memory.Value, error) {
	if out, handled, err := evalStdlibMethod(recv, method, args); handled {
		return out, err
	}
	if recv.Kind == memory.ValProxyObj {
		if out, handled, err := evalProxyObjMethod(recv, method, args); handled {
			return out, err
		}
	}
	if recv.Kind == memory.ValOpaque {
		if out, handled, err := vm.evalOpaqueMethod(ctx, recv, method, args); handled {
			return out, err
		}
	}
	switch recv.Kind {
	case memory.ValLock:
		switch method {
		case "lock":
			v, err := vm.sched.LockMutexCtx(ctx, recv.HandleID)
			if err != nil {
				return memory.Value{}, err
			}
			if fr != nil {
				fr.PushLock(frames.LockHold{Kind: memory.ValLock, HandleID: recv.HandleID})
			}
			return v, nil
		case "try_lock":
			v, ok, err := vm.sched.TryLockMutex(recv.HandleID)
			if err != nil {
				return memory.Value{}, err
			}
			if !ok {
				return memory.NoneVal(), nil
			}
			if fr != nil {
				fr.PushLock(frames.LockHold{Kind: memory.ValLock, HandleID: recv.HandleID})
			}
			return memory.SomeVal(v), nil
		case "set":
			if len(args) == 1 {
				return memory.UnitVal(), vm.sched.SetMutex(recv.HandleID, args[0])
			}
		case "unlock", "__unlock_scope":
			vm.releaseLocalLock(fr, recv)
			return memory.UnitVal(), nil
		case "clone":
			return recv, nil
		}
	case memory.ValRwLock:
		switch method {
		case "rlock":
			v, err := vm.sched.RLockRw(ctx, recv.HandleID)
			if err != nil {
				return memory.Value{}, err
			}
			if fr != nil {
				fr.PushLock(frames.LockHold{Kind: memory.ValRwLock, HandleID: recv.HandleID, ReadOnly: true})
			}
			return v, nil
		case "lock", "wlock":
			v, err := vm.sched.LockRw(ctx, recv.HandleID)
			if err != nil {
				return memory.Value{}, err
			}
			if fr != nil {
				fr.PushLock(frames.LockHold{Kind: memory.ValRwLock, HandleID: recv.HandleID, ReadOnly: false})
			}
			return v, nil
		case "set":
			if len(args) == 1 {
				return memory.UnitVal(), vm.sched.SetRw(recv.HandleID, args[0])
			}
		case "runlock", "unlock", "__unlock_scope":
			vm.releaseLocalLock(fr, recv)
			return memory.UnitVal(), nil
		case "clone":
			return recv, nil
		}
	case memory.ValChannel:
		switch method {
		case "send":
			if len(args) == 1 {
				val := args[0]
				tid, spErr := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
					if err := vm.sched.ChanSend(cctx, recv.HandleID, val); err != nil {
						return memory.ErrVal(memory.ErrorVal("ChannelClosed", err.Error())), nil
					}
					return memory.OkVal(memory.UnitVal()), nil
				})
				if spErr != nil {
					return memory.Value{}, spErr
				}
				return memory.TaskVal(tid), nil
			}
		case "try_send":
			if len(args) == 1 {
				sent, err := vm.sched.ChanTrySend(recv.HandleID, args[0])
				if err != nil {
					return memory.ErrVal(memory.ErrorVal("ChannelClosed", err.Error())), nil
				}
				return memory.OkVal(memory.BoolVal(sent)), nil
			}
		case "recv":
			tid, spErr := vm.sched.Spawn(ctx, func(cctx context.Context) (memory.Value, error) {
				v, ok, err := vm.sched.ChanRecv(cctx, recv.HandleID)
				if err != nil {
					return memory.Value{}, err
				}
				if !ok {
					return memory.NoneVal(), nil
				}
				return memory.SomeVal(v), nil
			})
			if spErr != nil {
				return memory.Value{}, spErr
			}
			return memory.TaskVal(tid), nil
		case "try_recv":
			v, ok, ready, err := vm.sched.ChanTryRecv(recv.HandleID)
			if err != nil || !ready || !ok {
				return memory.NoneVal(), err
			}
			return memory.SomeVal(v), nil
		case "close":
			return memory.UnitVal(), vm.sched.ChanClose(recv.HandleID)
		case "clone":
			return recv, nil
		}
	case memory.ValTaskGroup:
		switch method {
		case "spawn":
			if len(args) == 1 && args[0].Kind == memory.ValClosure && args[0].Closure != nil {
				cl := args[0].Closure
				tid, err := vm.sched.GroupSpawn(recv.HandleID, func(cctx context.Context) (memory.Value, error) {
					childCS := frames.NewCallStack(vm.meter)
					res, runErr := vm.execWithStack(cctx, childCS, cl.FuncID, cl.Captures)
					if runErr != nil {
						return memory.Value{}, runErr
					}
					if res.Kind == memory.ValResult && !res.IsOk && res.Inner != nil {
						return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, memory.Format(*res.Inner))
					}
					return res, nil
				})
				if err != nil {
					return memory.Value{}, err
				}
				return memory.TaskVal(tid), nil
			}
		case "wait":
			if _, err := vm.sched.GroupWait(ctx, recv.HandleID); err != nil {
				return memory.ErrVal(memory.ErrorVal("TASK_GROUP_FAILED", err.Error())), nil
			}
			return memory.OkVal(memory.UnitVal()), nil
		case "cancel":
			return memory.UnitVal(), vm.sched.GroupCancel(recv.HandleID)
		case "close":
			return memory.UnitVal(), vm.sched.GroupClose(recv.HandleID)
		case "clone":
			return recv, nil
		}
	case memory.ValShared:
		switch method {
		case "clone":
			id, err := vm.sched.CloneShared(recv.HandleID)
			if err != nil {
				return memory.Value{}, err
			}
			return memory.SharedVal(id), nil
		case "get":
			return vm.sched.GetShared(recv.HandleID)
		case "downgrade":
			return memory.WeakVal(recv.HandleID), nil
		}
	case memory.ValWeak:
		if method == "upgrade" {
			if id, ok := vm.sched.UpgradeWeak(recv.HandleID); ok {
				return memory.SomeVal(memory.SharedVal(id)), nil
			}
			return memory.NoneVal(), nil
		}
	case memory.ValUnit:
		if method == "lock" || method == "unlock" || method == "__unlock_scope" {
			return recv, nil
		}
	}
	return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
		fmt.Sprintf("unsupported method %q on kind %d", method, recv.Kind))
}

func evalBinary(op bytecode.Opcode, l, r memory.Value) (memory.Value, error) {
	switch op {
	case bytecode.OpAnd:
		return memory.BoolVal(l.Bool && r.Bool), nil
	case bytecode.OpOr:
		return memory.BoolVal(l.Bool || r.Bool), nil
	case bytecode.OpEq:
		return memory.BoolVal(memory.Equal(l, r)), nil
	case bytecode.OpNeq:
		return memory.BoolVal(!memory.Equal(l, r)), nil
	}
	if l.Kind == memory.ValFloat || r.Kind == memory.ValFloat {
		lf, rf := asFloat(l), asFloat(r)
		switch op {
		case bytecode.OpAdd:
			return memory.FloatVal(lf + rf), nil
		case bytecode.OpSub:
			return memory.FloatVal(lf - rf), nil
		case bytecode.OpMul:
			return memory.FloatVal(lf * rf), nil
		case bytecode.OpDiv:
			if rf == 0 {
				return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "division by zero")
			}
			return memory.FloatVal(lf / rf), nil
		case bytecode.OpLt:
			return memory.BoolVal(lf < rf), nil
		case bytecode.OpLte:
			return memory.BoolVal(lf <= rf), nil
		case bytecode.OpGt:
			return memory.BoolVal(lf > rf), nil
		case bytecode.OpGte:
			return memory.BoolVal(lf >= rf), nil
		}
	}
	if l.Kind == memory.ValUInt && r.Kind == memory.ValUInt {
		switch op {
		case bytecode.OpAdd:
			return memory.UIntVal(l.UInt + r.UInt), nil
		case bytecode.OpSub:
			if l.UInt < r.UInt {
				return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "unsigned integer underflow")
			}
			return memory.UIntVal(l.UInt - r.UInt), nil
		case bytecode.OpMul:
			return memory.UIntVal(l.UInt * r.UInt), nil
		case bytecode.OpDiv:
			if r.UInt == 0 {
				return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "division by zero")
			}
			return memory.UIntVal(l.UInt / r.UInt), nil
		case bytecode.OpMod:
			if r.UInt == 0 {
				return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "modulo by zero")
			}
			return memory.UIntVal(l.UInt % r.UInt), nil
		case bytecode.OpLt:
			return memory.BoolVal(l.UInt < r.UInt), nil
		case bytecode.OpLte:
			return memory.BoolVal(l.UInt <= r.UInt), nil
		case bytecode.OpGt:
			return memory.BoolVal(l.UInt > r.UInt), nil
		case bytecode.OpGte:
			return memory.BoolVal(l.UInt >= r.UInt), nil
		}
	}
	switch op {
	case bytecode.OpAdd:
		return memory.IntVal(l.Int + r.Int), nil
	case bytecode.OpSub:
		return memory.IntVal(l.Int - r.Int), nil
	case bytecode.OpMul:
		return memory.IntVal(l.Int * r.Int), nil
	case bytecode.OpDiv:
		if r.Int == 0 || (l.Int == -1<<63 && r.Int == -1) {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "integer division fault")
		}
		return memory.IntVal(l.Int / r.Int), nil
	case bytecode.OpMod:
		if r.Int == 0 || (l.Int == -1<<63 && r.Int == -1) {
			return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "integer modulo fault")
		}
		return memory.IntVal(l.Int % r.Int), nil
	case bytecode.OpLt:
		return memory.BoolVal(l.Int < r.Int), nil
	case bytecode.OpLte:
		return memory.BoolVal(l.Int <= r.Int), nil
	case bytecode.OpGt:
		return memory.BoolVal(l.Int > r.Int), nil
	case bytecode.OpGte:
		return memory.BoolVal(l.Int >= r.Int), nil
	}
	return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "invalid binary operands")
}
