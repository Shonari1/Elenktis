// Package debug provides bytecode source-map resolution and optional bounded
// instruction tracing for Elenktis VM diagnostics.
package debug

import (
	"sync"

	"elenktis/compiler/bytecode"
)

// Location captures resolved source file, line, and column coordinates.
type Location struct {
	File   string
	Line   uint
	Column uint
}

// ResolveLocation finds the tightest debug source-map entry at or before pc.
func ResolveLocation(fn *bytecode.FuncChunk, pc int) (Location, bool) {
	if fn == nil || len(fn.SourceMap) == 0 || pc < 0 {
		return Location{}, false
	}
	best := -1
	for i, le := range fn.SourceMap {
		if int(le.PC) <= pc {
			best = i
		} else {
			break
		}
	}
	if best < 0 {
		return Location{}, false
	}
	le := fn.SourceMap[best]
	return Location{
		File:   le.File,
		Line:   uint(le.Line),
		Column: uint(le.Col),
	}, true
}

// TraceEvent records a single VM instruction step when debug tracing is enabled.
type TraceEvent struct {
	Func   string
	PC     int
	Opcode string
	Fuel   uint64
}

// Tracer maintains a bounded ring buffer of VM instruction steps for tests/debugging.
type Tracer struct {
	mu      sync.Mutex
	enabled bool
	max     int
	events  []TraceEvent
}

// NewTracer creates an instruction tracer; when enabled is false, Record is a fast no-op.
func NewTracer(enabled bool, maxEvents int) *Tracer {
	if maxEvents <= 0 {
		maxEvents = 4096
	}
	return &Tracer{enabled: enabled, max: maxEvents}
}

// Record logs one executed opcode if tracing is enabled.
func (t *Tracer) Record(fnName string, pc int, op bytecode.Opcode, fuelUsed uint64) {
	if t == nil || !t.enabled {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.events) >= t.max {
		copy(t.events, t.events[1:])
		t.events = t.events[:len(t.events)-1]
	}
	name := fmtOpName(op)
	t.events = append(t.events, TraceEvent{
		Func:   fnName,
		PC:     pc,
		Opcode: name,
		Fuel:   fuelUsed,
	})
}

// Events returns a snapshot copy of recorded trace events.
func (t *Tracer) Events() []TraceEvent {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]TraceEvent, len(t.events))
	copy(out, t.events)
	return out
}

func fmtOpName(op bytecode.Opcode) string {
	if spec, ok := bytecode.LookupOpcode(op); ok {
		return spec.Name
	}
	return "UNKNOWN"
}
