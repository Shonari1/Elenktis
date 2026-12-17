package replay

import (
	"context"
	stderrors "errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemoryStoreAtomicReplayAndExpiry(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	cur := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	store := NewMemoryStore(100, cur)

	// Concurrent race for identical nonce: exactly 1 succeeds, others get 409 ELEN_PROXY_REPLAY_DETECTED.
	const workers = 16
	var okCnt atomic.Int64
	var replayCnt atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			err := store.Consume(context.Background(), "route.1", "nonce-abc", 30*time.Second)
			if err == nil {
				okCnt.Add(1)
			} else if strings.Contains(err.Error(), "ELEN_PROXY_REPLAY_DETECTED") {
				replayCnt.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCnt.Load() != 1 || replayCnt.Load() != workers-1 {
		t.Fatalf("expected 1 success and %d replay rejections, got ok=%d replay=%d", workers-1, okCnt.Load(), replayCnt.Load())
	}

	// After TTL expiry, same nonce can be used again cleanly.
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()
	if err := store.Consume(context.Background(), "route.1", "nonce-abc", 30*time.Second); err != nil {
		t.Fatalf("expected expired nonce to be reusable, got %v", err)
	}
}

type failingBackend struct{}

func (f failingBackend) PutIfAbsent(_ context.Context, _ string, _ time.Duration) (bool, error) {
	return false, stderrors.New("redis connection refused")
}

func TestDistributedStoreFailsClosedOnOutage(t *testing.T) {
	ds := &DistributedStore{Backend: failingBackend{}}
	if err := ds.Consume(context.Background(), "route.1", "n1", 30*time.Second); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNAVAILABLE") {
		t.Fatalf("expected 503 fail-closed error on backend outage, got %v", err)
	}
}
