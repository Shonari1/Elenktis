package ratelimit

import (
	"context"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestAllowQuotaContext(t *testing.T) {
	now := time.Now()
	l := New(64, func() time.Time { return now })
	q := &blueprint.RateQuotaSpec{Cost: 5, Tier: "pro", Burst: 10, WindowRPM: 60, DailyLimit: 12}

	if err := l.AllowQuotaContext(context.Background(), "r1", "tenant-a", q); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if err := l.AllowQuotaContext(context.Background(), "r1", "tenant-a", q); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if err := l.AllowQuotaContext(context.Background(), "r1", "tenant-a", q); err == nil {
		t.Fatalf("expected burst quota rejection")
	}
	now = now.Add(10 * time.Second)
	if err := l.AllowQuotaContext(context.Background(), "r1", "tenant-a", q); err == nil {
		t.Fatalf("expected daily limit rejection (10+5 > 12)")
	}
}
