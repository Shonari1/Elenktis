package security

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestThreatScorerPreservesBlockedIPOnOverflow(t *testing.T) {
	now := time.Now()
	ts := NewThreatScorer(blueprint.ThreatPolicySpec{
		Enabled:         true,
		TarpitThreshold: 2,
		BlockThreshold:  5,
		CooldownNs:      int64(5 * time.Minute),
	}, func() time.Time { return now })
	ts.maxPerShard = 8

	// Block attacker IP.
	ts.Record("198.51.100.1", "replay")
	ts.Record("198.51.100.1", "replay")
	if act, _ := ts.Evaluate("198.51.100.1"); act != ThreatBlock {
		t.Fatalf("expected attacker blocked before flood, got %v", act)
	}

	// Flood shards with low-score noise IPs.
	for i := 1; i <= 200; i++ {
		ts.Record("203.0.113."+string(rune('0'+(i%10))), "schema_probe")
		ts.addKey("ip:noise-"+time.Duration(i).String(), 1, now)
	}

	if act, _ := ts.Evaluate("198.51.100.1"); act != ThreatBlock {
		t.Fatalf("expected blocked attacker preserved under shard overflow, got %v", act)
	}
}

type fakeThreatBackend struct {
	scores map[string]int
	err    error
}

func (f *fakeThreatBackend) Record(_ context.Context, key string, delta int, policy blueprint.ThreatPolicySpec, _ time.Time) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.scores[key] += delta
	if f.scores[key] >= policy.BlockThreshold {
		f.scores[key] = -1
	}
	return f.scores[key], nil
}

func (f *fakeThreatBackend) Score(_ context.Context, key string, _ time.Time) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.scores[key], nil
}

func TestThreatScorerDistributedBackendAndFallback(t *testing.T) {
	fb := &fakeThreatBackend{scores: make(map[string]int)}
	ts := NewThreatScorer(blueprint.ThreatPolicySpec{
		Enabled:         true,
		TarpitThreshold: 2,
		BlockThreshold:  4,
		CooldownNs:      int64(time.Minute),
	}, nil)
	ts.SetBackend(fb)

	ts.RecordContext(context.Background(), "198.51.100.9", "auth_fail")
	ts.RecordContext(context.Background(), "198.51.100.9", "auth_fail")
	if act, _ := ts.EvaluateContext(context.Background(), "198.51.100.9"); act != ThreatBlock {
		t.Fatalf("expected distributed ThreatBlock, got %v", act)
	}

	// Backend outage falls back cleanly to local state instead of failing open/crashing.
	fb.err = errors.New("redis down")
	ts.RecordContext(context.Background(), "198.51.100.10", "replay")
	if act, _ := ts.EvaluateContext(context.Background(), "198.51.100.10"); act != ThreatBlock {
		t.Fatalf("expected local fallback ThreatBlock, got %v", act)
	}
}

func TestExtractPostureWithTrustBlocksSpoofedHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/admin", nil)
	req.Header.Set("X-Device-Managed", "true")
	req.Header.Set("X-Device-OS-Version", "14.2")
	req.Header.Set("X-Identity-Groups", "sre")

	untrusted := ExtractPostureWithTrust(req, false, "user", nil)
	if untrusted.ManagedDevice || untrusted.OSVersion != "" || len(untrusted.Groups) != 1 || untrusted.Groups[0] != "user" {
		t.Fatalf("expected spoofed posture headers ignored when untrusted, got %+v", untrusted)
	}

	trusted := ExtractPostureWithTrust(req, true, "user", nil)
	if !trusted.ManagedDevice || trusted.OSVersion != "14.2" || len(trusted.Groups) != 2 || trusted.Groups[1] != "sre" {
		t.Fatalf("expected posture headers accepted from trusted peer, got %+v", trusted)
	}
}
