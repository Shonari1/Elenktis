package ratelimit

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDistributedHTTPBackendRateLimitAndOutageFailClosed(t *testing.T) {
	now := time.Unix(1700000000, 0)
	local := New(128, func() time.Time { return now })
	srv := httptest.NewServer(NewSharedHTTPHandler(&localAdapter{l: local}, "rl-secret"))
	defer srv.Close()

	nodeA := NewDistributed(64, &HTTPBackend{Endpoint: srv.URL, Token: "rl-secret"}, false, func() time.Time { return now })
	nodeB := NewDistributed(64, &HTTPBackend{Endpoint: srv.URL, Token: "rl-secret"}, false, func() time.Time { return now })

	if err := nodeA.Ping(context.Background()); err != nil {
		t.Fatalf("expected Ping OK, got %v", err)
	}
	if err := nodeA.AllowIPContext(context.Background(), "route1", "203.0.113.5", 2); err != nil {
		t.Fatalf("nodeA 1st req failed: %v", err)
	}
	if err := nodeB.AllowIPContext(context.Background(), "route1", "203.0.113.5", 2); err != nil {
		t.Fatalf("nodeB 2nd req failed: %v", err)
	}
	// 3rd request across cluster must reject with 429.
	if err := nodeA.AllowIPContext(context.Background(), "route1", "203.0.113.5", 2); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_RATE_LIMITED") {
		t.Fatalf("expected cluster 429 rate limit, got %v", err)
	}

	// Outage fails closed with 503 when failOpen=false.
	srv.Close()
	if err := nodeA.AllowIPContext(context.Background(), "route1", "203.0.113.5", 2); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNAVAILABLE") {
		t.Fatalf("expected 503 fail-closed on rate limit store outage, got %v", err)
	}
}

type localAdapter struct {
	l *Limiter
	n atomic.Int64
}

func (a *localAdapter) Allow(ctx context.Context, key string, rpm int64, now time.Time) (bool, error) {
	a.n.Add(1)
	return a.l.AllowKey(ctx, key, rpm, now)
}
