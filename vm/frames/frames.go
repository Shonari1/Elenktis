// Package frames manages bounded VM call frames, locals, defer cleanup lists,
// and operand stacks for Elenktis bytecode execution.
package frames

import (
	"fmt"
	"net/http"

	"elenktis/compiler/bytecode"
	"elenktis/runtime/errors"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

// LockHold records an active Mutex or RwLock acquisition tied to a call frame.
type LockHold struct {
	Kind     memory.Kind
	HandleID uint64
	ReadOnly bool
}

// Frame represents a single function invocation on the VM call stack.
type Frame struct {
	Func       *bytecode.FuncChunk
	PC         int
	Locals     []memory.Value
	LocalInit  []bool
	LocalAlive []*bool
	StackBase  int
	Defers     []uint32
	Arenas     []uint16
	Locks      []LockHold
}

// InvalidateLocal marks local slot lid dead so any outstanding reference traps on use.
func (f *Frame) InvalidateLocal(lid uint32) {
	if f == nil || int(lid) >= len(f.LocalAlive) {
		return
	}
	if f.LocalAlive[lid] != nil {
		*f.LocalAlive[lid] = false
		f.LocalAlive[lid] = nil
	}
}

// RefreshLocalAlive allocates a fresh liveness token for local slot lid after revoking the old one.
func (f *Frame) RefreshLocalAlive(lid uint32) *bool {
	f.InvalidateLocal(lid)
	alive := true
	f.LocalAlive[lid] = &alive
	return &alive
}

// PushLock appends an acquired lock hold onto the frame's LIFO lock list.
func (f *Frame) PushLock(hold LockHold) {
	f.Locks = append(f.Locks, hold)
}

// PopLock removes the most recent matching LockHold from f.Locks and returns it.
func (f *Frame) PopLock(kind memory.Kind, handleID uint64) (LockHold, bool) {
	for i := len(f.Locks) - 1; i >= 0; i-- {
		if f.Locks[i].Kind == kind && f.Locks[i].HandleID == handleID {
			h := f.Locks[i]
			f.Locks = append(f.Locks[:i], f.Locks[i+1:]...)
			return h, true
		}
	}
	return LockHold{}, false
}

// TraceEntry describes one call frame for internal failure reporting.
type TraceEntry struct {
	Module string
	Name   string
	PC     int
}

// CallStack holds the bounded sequence of active frames and unified operand stack.
type CallStack struct {
	meter  *limits.Meter
	frames []Frame
	stack  []memory.Value
}

// NewCallStack constructs an empty call & operand stack governed by meter.
func NewCallStack(meter *limits.Meter) *CallStack {
	return &CallStack{
		meter:  meter,
		frames: make([]Frame, 0, 16),
		stack:  make([]memory.Value, 0, 64),
	}
}

// Push pushes v onto the operand stack while enforcing MaxStackSlots.
func (cs *CallStack) Push(v memory.Value) error {
	if err := cs.meter.RecordStack(len(cs.stack) + 1); err != nil {
		return err
	}
	cs.stack = append(cs.stack, v)
	return nil
}

// Pop removes and returns the top value from the operand stack.
func (cs *CallStack) Pop() (memory.Value, error) {
	if len(cs.stack) == 0 {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "VM operand stack underflow")
	}
	v := cs.stack[len(cs.stack)-1]
	cs.stack = cs.stack[:len(cs.stack)-1]
	return v, nil
}

// PopN pops n values in left-to-right push order.
func (cs *CallStack) PopN(n int) ([]memory.Value, error) {
	if n == 0 {
		return nil, nil
	}
	if len(cs.stack) < n || n < 0 {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("VM operand stack underflow: need %d, have %d", n, len(cs.stack)))
	}
	base := len(cs.stack) - n
	out := make([]memory.Value, n)
	copy(out, cs.stack[base:])
	cs.stack = cs.stack[:base]
	return out, nil
}

// Peek returns the top operand without popping it.
func (cs *CallStack) Peek() (memory.Value, error) {
	if len(cs.stack) == 0 {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "VM operand stack empty")
	}
	return cs.stack[len(cs.stack)-1], nil
}

// PushFrame activates a new function frame with initialized captures and arguments.
func (cs *CallStack) PushFrame(fn *bytecode.FuncChunk, args []memory.Value) (*Frame, error) {
	if fn == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot call nil bytecode function")
	}
	if err := cs.meter.RecordCallDepth(len(cs.frames) + 1); err != nil {
		return nil, err
	}
	if len(fn.ParamTypes) > len(fn.LocalTypes) {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("invalid bytecode function %q: param count %d exceeds local slots %d", fn.Name, len(fn.ParamTypes), len(fn.LocalTypes)))
	}
	if len(args) != len(fn.ParamTypes) {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("call arity mismatch calling %q: expected %d args, got %d", fn.Name, len(fn.ParamTypes), len(args)))
	}
	for i, arg := range args {
		if !ValueMatchesTypeTag(arg, fn.ParamTypes[i]) {
			return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("argument %d type mismatch calling %q: expected %s, got kind %d", i, fn.Name, fn.ParamTypes[i], arg.Kind))
		}
	}
	locals := make([]memory.Value, len(fn.LocalTypes))
	init := make([]bool, len(fn.LocalTypes))
	alive := make([]*bool, len(fn.LocalTypes))
	for i := range locals {
		locals[i] = memory.UnitVal()
	}
	for i, arg := range args {
		locals[i] = arg
		init[i] = true
		flag := true
		alive[i] = &flag
	}
	cs.frames = append(cs.frames, Frame{
		Func:       fn,
		PC:         0,
		Locals:     locals,
		LocalInit:  init,
		LocalAlive: alive,
		StackBase:  len(cs.stack),
	})
	return &cs.frames[len(cs.frames)-1], nil
}

// ValueMatchesTypeTag reports whether runtime value v satisfies bytecode parameter type tag.
func ValueMatchesTypeTag(v memory.Value, tag bytecode.TypeTag) bool {
	switch tag {
	case bytecode.TypeAny:
		return true
	case bytecode.TypeUnit:
		return v.Kind == memory.ValUnit || v.Kind == memory.ValNull
	case bytecode.TypeBool:
		return v.Kind == memory.ValBool
	case bytecode.TypeInt:
		return v.Kind == memory.ValInt
	case bytecode.TypeUInt:
		return v.Kind == memory.ValUInt || (v.Kind == memory.ValInt && v.Int >= 0)
	case bytecode.TypeFloat:
		return v.Kind == memory.ValFloat || v.Kind == memory.ValInt
	case bytecode.TypeString:
		return v.Kind == memory.ValString
	case bytecode.TypeBytes:
		return v.Kind == memory.ValBytes
	case bytecode.TypeDuration:
		return v.Kind == memory.ValDuration || v.Kind == memory.ValInt
	case bytecode.TypeUUID:
		return v.Kind == memory.ValUUID || v.Kind == memory.ValString
	case bytecode.TypeOption:
		return v.Kind == memory.ValOption || v.Kind == memory.ValNull
	case bytecode.TypeResult:
		return v.Kind == memory.ValResult
	case bytecode.TypeError:
		return v.Kind == memory.ValError
	case bytecode.TypeArray, bytecode.TypeList:
		return v.Kind == memory.ValArray || v.Kind == memory.ValList
	case bytecode.TypeMap:
		return v.Kind == memory.ValMap
	case bytecode.TypeSet:
		return v.Kind == memory.ValSet
	case bytecode.TypeStruct:
		return v.Kind == memory.ValStruct || v.Kind == memory.ValProxyObj
	case bytecode.TypeEnum:
		return v.Kind == memory.ValEnum
	case bytecode.TypeTask:
		return v.Kind == memory.ValTask || v.Kind == memory.ValTaskGroup
	case bytecode.TypeRef, bytecode.TypeMutRef:
		return v.Kind == memory.ValRef
	case bytecode.TypeClosure:
		return v.Kind == memory.ValClosure
	case bytecode.TypeArena:
		return v.Kind == memory.ValArena
	case bytecode.TypeChannel:
		return v.Kind == memory.ValChannel
	case bytecode.TypeProxy:
		return v.Kind == memory.ValProxyObj || v.Kind == memory.ValStruct || v.Kind == memory.ValMap
	default:
		return false
	}
}

// PopFrame removes the active top frame and restores the operand stack to its base.
func (cs *CallStack) PopFrame() (Frame, error) {
	if len(cs.frames) == 0 {
		return Frame{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "VM call stack underflow")
	}
	top := cs.frames[len(cs.frames)-1]
	for i := range top.LocalAlive {
		top.InvalidateLocal(uint32(i))
	}
	cs.frames = cs.frames[:len(cs.frames)-1]
	if top.StackBase <= len(cs.stack) {
		cs.stack = cs.stack[:top.StackBase]
	}
	return top, nil
}

// Top returns a mutable pointer to the active call frame, or nil when empty.
func (cs *CallStack) Top() *Frame {
	if len(cs.frames) == 0 {
		return nil
	}
	return &cs.frames[len(cs.frames)-1]
}

// Depth returns the current active call stack depth.
func (cs *CallStack) Depth() int {
	return len(cs.frames)
}

// Trace captures up to maxEntries internal frame locations.
func (cs *CallStack) Trace(maxEntries int) []TraceEntry {
	if maxEntries <= 0 || maxEntries > len(cs.frames) {
		maxEntries = len(cs.frames)
	}
	out := make([]TraceEntry, 0, maxEntries)
	for i := len(cs.frames) - 1; i >= len(cs.frames)-maxEntries; i-- {
		f := cs.frames[i]
		out = append(out, TraceEntry{
			Module: f.Func.Module,
			Name:   f.Func.Name,
			PC:     f.PC,
		})
	}
	return out
}
