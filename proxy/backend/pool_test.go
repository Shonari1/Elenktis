package backend

import (
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestPoolRegionFailoverAndCanary(t *testing.T) {
	p, err := NewPool(blueprint.BackendSpec{
		Name:   "api",
		Origin: "https://us.example.com",
		Origins: []blueprint.BackendOriginSpec{
			{Origin: "https://us.example.com", Region: "us-east", Weight: 1},
			{Origin: "https://eu.example.com", Region: "eu-west", Weight: 1},
			{Origin: "https://canary.example.com", Region: "us-east", Canary: true},
		},
		LoadBalance: &blueprint.LoadBalanceSpec{
			Strategy:      "latency",
			LocalRegion:   "us-east",
			CanaryPercent: 10,
		},
	}, false)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	defer p.Stop()

	if got := p.Select(5); !got.Canary {
		t.Fatalf("expected canary pick for seed 5, got %s", got.Dest.Spec.Origin)
	}
	if got := p.Select(50); got.Region != "us-east" || got.Canary {
		t.Fatalf("expected local us-east origin, got %s", got.Dest.Spec.Origin)
	}
	p.Origins[0].SetHealthy(false)
	if got := p.Select(50); got.Region != "eu-west" {
		t.Fatalf("expected cross-region failover to eu-west, got %s", got.Dest.Spec.Origin)
	}
	done := p.Origins[1].Acquire()
	done(15 * time.Millisecond)
	if snap := p.Snapshot(); len(snap) != 3 || snap[1].LatencyMs <= 0 {
		t.Fatalf("expected recorded latency in snapshot: %+v", snap)
	}
}
