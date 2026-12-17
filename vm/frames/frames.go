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
	Func      *bytecode.FuncChunk
	PC        int
	Locals    []memory.Value
	LocalInit []bool
	StackBase int
	Defers    []uint32
	Arenas    []uint16
	Locks     []LockHold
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
	locals := make([]memory.Value, len(fn.LocalTypes))
	init := make([]bool, len(fn.LocalTypes))
	for i := range locals {
		locals[i] = memory.UnitVal()
	}
	for i := 0; i < len(args) && i < len(locals); i++ {
		locals[i] = args[i]
		init[i] = true
	}
	cs.frames = append(cs.frames, Frame{
		Func:      fn,
		PC:        0,
		Locals:    locals,
		LocalInit: init,
		StackBase: len(cs.stack),
	})
	return &cs.frames[len(cs.frames)-1], nil
}

// PopFrame removes the active top frame and restores the operand stack to its base.
func (cs *CallStack) PopFrame() (Frame, error) {
	if len(cs.frames) == 0 {
		return Frame{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "VM call stack underflow")
	}
	top := cs.frames[len(cs.frames)-1]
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
