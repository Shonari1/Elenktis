package replay

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFileKVBackendSharedAcrossInstancesAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	var mu sync.Mutex
	cur := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	b1, err := NewFileKVBackend(dir, 100, cur)
	if err != nil {
		t.Fatalf("NewFileKVBackend b1: %v", err)
	}
	b2, err := NewFileKVBackend(dir, 100, cur)
	if err != nil {
		t.Fatalf("NewFileKVBackend b2: %v", err)
	}

	s1 := &DistributedStore{Backend: b1}
	s2 := &DistributedStore{Backend: b2}

	// Nonce consumed on instance 1 must immediately be rejected on instance 2.
	if err := s1.Consume(context.Background(), "createOrder", "n-shared-1", 30*time.Second); err != nil {
		t.Fatalf("instance 1 first consume failed: %v", err)
	}
	if err := s2.Consume(context.Background(), "createOrder", "n-shared-1", 30*time.Second); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_REPLAY_DETECTED") {
		t.Fatalf("expected instance 2 replay detection 409, got %v", err)
	}

	// Concurrent contention across both independent backends: only 1 winner.
	var winners atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		st := s1
		if i%2 == 1 {
			st = s2
		}
		go func(store Store) {
			defer wg.Done()
			if err := store.Consume(context.Background(), "createOrder", "race-nonce", 30*time.Second); err == nil {
				winners.Add(1)
			}
		}(st)
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 winner across concurrent shared instances, got %d", winners.Load())
	}

	// After expiry, nonce becomes reusable cleanly.
	mu.Lock()
	now = now.Add(31 * time.Second)
	mu.Unlock()
	if err := s2.Consume(context.Background(), "createOrder", "n-shared-1", 30*time.Second); err != nil {
		t.Fatalf("expected expired shared nonce to succeed, got %v", err)
	}

	// Backend outage (Close) must fail closed with 503 and fail Ping.
	b2.Close()
	if err := b2.Ping(context.Background()); err == nil {
		t.Fatalf("expected Ping error after Close")
	}
	if err := s2.Consume(context.Background(), "createOrder", "n-outage", 30*time.Second); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNAVAILABLE") {
		t.Fatalf("expected fail-closed 503 on closed shared store, got %v", err)
	}
}

func TestHTTPBackendSharedReplayAndOutageFailClosed(t *testing.T) {
	dir := t.TempDir()
	fileBackend, err := NewFileKVBackend(dir, 100, nil)
	if err != nil {
		t.Fatalf("NewFileKVBackend: %v", err)
	}
	srv := httptest.NewServer(NewSharedHTTPHandler(fileBackend, "cluster-secret"))
	defer srv.Close()

	nodeA := &DistributedStore{Backend: &HTTPBackend{Endpoint: srv.URL, Token: "cluster-secret"}}
	nodeB := &DistributedStore{Backend: &HTTPBackend{Endpoint: srv.URL, Token: "cluster-secret"}}

	if err := nodeA.Consume(context.Background(), "r1", "nonce-http-1", 30*time.Second); err != nil {
		t.Fatalf("nodeA consume failed: %v", err)
	}
	if err := nodeB.Consume(context.Background(), "r1", "nonce-http-1", 30*time.Second); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_REPLAY_DETECTED") {
		t.Fatalf("expected nodeB replay rejection 409, got %v", err)
	}

	// Simulated replay service outage must fail closed with 503.
	srv.Close()
	if err := nodeA.Consume(context.Background(), "r1", "nonce-http-2", 30*time.Second); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNAVAILABLE") {
		t.Fatalf("expected 503 fail-closed when remote HTTP replay server stops, got %v", err)
	}
}
