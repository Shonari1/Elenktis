package ratelimit

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRateLimiterTokenBucketAndRefill(t *testing.T) {
	now := time.Unix(1700000000, 0)
	lim := New(100, func() time.Time { return now })

	// 2 RPM allows 2 requests immediately, rejects 3rd.
	for i := 0; i < 2; i++ {
		if err := lim.Allow("r1", "192.0.2.1", "sub-1", 2); err != nil {
			t.Fatalf("expected request %d to succeed, got %v", i+1, err)
		}
	}
	if err := lim.Allow("r1", "192.0.2.1", "sub-1", 2); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_RATE_LIMITED") {
		t.Fatalf("expected 429 rate limit on 3rd request, got %v", err)
	}

	// Advancing 30s refills 1 token (2 RPM = 1 token / 30s).
	now = now.Add(30 * time.Second)
	if err := lim.Allow("r1", "192.0.2.1", "sub-1", 2); err != nil {
		t.Fatalf("expected refilled request to succeed, got %v", err)
	}
}

func TestRateLimiterShardedConcurrencyAndBoundedBuckets(t *testing.T) {
	lim := New(64, nil)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				ip := fmt.Sprintf("198.51.100.%d", (id*25+j)%250+1)
				_ = lim.AllowIP("r1", ip, 100)
			}
		}(g)
	}
	wg.Wait()
	total := 0
	for i := range lim.shards {
		lim.shards[i].mu.Lock()
		total += len(lim.shards[i].buckets)
		lim.shards[i].mu.Unlock()
	}
	if total > 64 {
		t.Fatalf("expected bounded shard bucket totals <= 64, got %d", total)
	}
}
