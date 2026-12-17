package limits

import (
	"context"
	"testing"
	"time"
)

func TestMeterFuelDepthStackAndCancel(t *testing.T) {
	q := DefaultQuotas()
	q.MaxFuel = 10
	q.MaxCallDepth = 3
	q.MaxStackSlots = 4
	q.Deadline = 20 * time.Millisecond

	m := NewMeter(q)
	if m.Quotas().MaxFuel != 10 {
		t.Fatalf("unexpected MaxFuel: %d", m.Quotas().MaxFuel)
	}
	if err := m.ConsumeFuel(6); err != nil {
		t.Fatalf("ConsumeFuel(6) unexpected error: %v", err)
	}
	if err := m.ConsumeFuel(4); err != nil {
		t.Fatalf("ConsumeFuel(4) unexpected error: %v", err)
	}
	if err := m.ConsumeFuel(1); err == nil {
		t.Fatalf("expected fuel limit error at 11 > 10")
	}
	if m.FuelUsed() != 11 {
		t.Fatalf("expected FuelUsed=11, got %d", m.FuelUsed())
	}

	if err := m.RecordCallDepth(3); err != nil {
		t.Fatalf("RecordCallDepth(3) unexpected error: %v", err)
	}
	if err := m.RecordCallDepth(4); err == nil {
		t.Fatalf("expected call depth error at 4 > 3")
	}

	if err := m.RecordStack(4); err != nil {
		t.Fatalf("RecordStack(4) unexpected error: %v", err)
	}
	if err := m.RecordStack(5); err == nil {
		t.Fatalf("expected stack overflow error at 5 > 4")
	}

	ctx, cancel := context.WithCancel(context.Background())
	if err := m.CheckCancel(ctx); err != nil {
		t.Fatalf("CheckCancel active ctx unexpected error: %v", err)
	}
	cancel()
	if err := m.CheckCancel(ctx); err == nil {
		t.Fatalf("expected CheckCancel to fail on cancelled context")
	}

	time.Sleep(25 * time.Millisecond)
	if err := m.CheckCancel(context.Background()); err == nil {
		t.Fatalf("expected CheckCancel to fail after deadline")
	}
}

func TestHookSandboxQuotasBounded(t *testing.T) {
	sq := HookSandboxQuotas()
	dq := DefaultQuotas()
	if sq.MaxFuel >= dq.MaxFuel || sq.MaxCallDepth >= dq.MaxCallDepth || sq.Deadline >= dq.Deadline {
		t.Fatalf("expected HookSandboxQuotas to be strictly tighter than DefaultQuotas")
	}
}
