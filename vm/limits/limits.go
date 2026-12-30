// Package limits defines VM execution quotas, deadlines, and fuel metering.
package limits

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sync/atomic"
	"time"

	"elenktis/runtime/errors"
)

// Quotas bounds VM CPU fuel, call stack, operand stack, heap, arenas, tasks, and wall time.
type Quotas struct {
	MaxFuel            uint64
	MaxCallDepth       int
	MaxStackSlots      int
	MaxHeapObjects     int
	MaxHeapBytes       uint64
	MaxArenaBytes      uint64
	MaxOpenArenas      int
	MaxTasks           int
	MaxWorkers         int
	MaxTimers          int
	MaxChannelCapacity int
	YieldInterval      uint64
	Deadline           time.Duration
}

// DefaultQuotas returns standard bounded quotas for Elenktis 1.0 program execution.
func DefaultQuotas() Quotas {
	return Quotas{
		MaxFuel:            1_000_000,
		MaxCallDepth:       256,
		MaxStackSlots:      4096,
		MaxHeapObjects:     65536,
		MaxHeapBytes:       32 << 20,
		MaxArenaBytes:      16 << 20,
		MaxOpenArenas:      64,
		MaxTasks:           256,
		MaxWorkers:         32,
		MaxTimers:          4096,
		MaxChannelCapacity: 4096,
		YieldInterval:      256,
		Deadline:           5 * time.Second,
	}
}

// HookSandboxQuotas returns tightened quotas suitable for proxy request hooks.
func HookSandboxQuotas() Quotas {
	return Quotas{
		MaxFuel:            50_000,
		MaxCallDepth:       32,
		MaxStackSlots:      512,
		MaxHeapObjects:     2048,
		MaxHeapBytes:       2 << 20,
		MaxArenaBytes:      1 << 20,
		MaxOpenArenas:      8,
		MaxTasks:           8,
		MaxWorkers:         4,
		MaxTimers:          64,
		MaxChannelCapacity: 64,
		YieldInterval:      128,
		Deadline:           50 * time.Millisecond,
	}
}

// Meter tracks live fuel, stack, and deadline usage during a VM execution.
type Meter struct {
	quotas        Quotas
	fuelUsed      atomic.Uint64
	startedAt     time.Time
	peakCallDepth atomic.Int64
	peakStack     atomic.Int64
}

// NewMeter creates a bounded execution meter governed by q.
func NewMeter(q Quotas) *Meter {
	if q.MaxFuel == 0 {
		q.MaxFuel = DefaultQuotas().MaxFuel
	}
	if q.MaxCallDepth <= 0 {
		q.MaxCallDepth = DefaultQuotas().MaxCallDepth
	}
	if q.MaxStackSlots <= 0 {
		q.MaxStackSlots = DefaultQuotas().MaxStackSlots
	}
	return &Meter{
		quotas:    q,
		startedAt: time.Now(),
	}
}

// Quotas returns the immutable quota limits backing this meter.
func (m *Meter) Quotas() Quotas {
	return m.quotas
}

// ConsumeFuel deducts n instructions from remaining fuel using saturating arithmetic
// so large or repeated charges cannot wrap uint64 back below MaxFuel.
func (m *Meter) ConsumeFuel(n uint64) error {
	for {
		cur := m.fuelUsed.Load()
		var next uint64
		if n > math.MaxUint64-cur {
			next = math.MaxUint64
		} else {
			next = cur + n
		}
		if next > m.quotas.MaxFuel {
			m.fuelUsed.CompareAndSwap(cur, next)
			return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
				fmt.Sprintf("VM fuel quota exceeded (%d > %d)", next, m.quotas.MaxFuel))
		}
		if m.fuelUsed.CompareAndSwap(cur, next) {
			return nil
		}
	}
}

// FuelUsed returns total consumed VM instructions.
func (m *Meter) FuelUsed() uint64 {
	return m.fuelUsed.Load()
}

// CheckCancel verifies context cancellation and wall-clock deadline limits.
func (m *Meter) CheckCancel(ctx context.Context) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
				"VM execution cancelled").WithCause(ctx.Err())
		default:
		}
	}
	if m.quotas.Deadline > 0 && time.Since(m.startedAt) > m.quotas.Deadline {
		return errors.New(errors.CodeVMResourceLimit, http.StatusGatewayTimeout,
			fmt.Sprintf("VM deadline %s exceeded", m.quotas.Deadline))
	}
	return nil
}

// RecordCallDepth updates peak recursion depth if depth exceeds current max.
func (m *Meter) RecordCallDepth(depth int) error {
	if depth > m.quotas.MaxCallDepth {
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("VM call depth %d exceeded limit %d", depth, m.quotas.MaxCallDepth))
	}
	for {
		cur := m.peakCallDepth.Load()
		if int64(depth) <= cur || m.peakCallDepth.CompareAndSwap(cur, int64(depth)) {
			return nil
		}
	}
}

// RecordStack updates peak operand stack usage if slots exceeds current max.
func (m *Meter) RecordStack(slots int) error {
	if slots > m.quotas.MaxStackSlots {
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("VM operand stack %d exceeded limit %d", slots, m.quotas.MaxStackSlots))
	}
	for {
		cur := m.peakStack.Load()
		if int64(slots) <= cur || m.peakStack.CompareAndSwap(cur, int64(slots)) {
			return nil
		}
	}
}
