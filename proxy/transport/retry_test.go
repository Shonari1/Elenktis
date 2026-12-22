package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
)

func TestForwardOrStreamWithRetry(t *testing.T) {
	var getCount, postCount atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if getCount.Add(1) < 2 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		postCount.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer up.Close()

	dest, err := backend.ResolveDestination(blueprint.BackendSpec{
		Name:              "Up",
		Module:            "test",
		Origin:            up.URL,
		TLS:               "disabled",
		ConnectTimeoutNs:  int64(2 * time.Second),
		RequestTimeoutNs:  int64(2 * time.Second),
		MaxConnections:    8,
		InsecureAllowHTTP: true,
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	pool := NewPool(PoolConfig{AllowPrivateInTests: true, CircuitBreakerFailures: 10})
	defer pool.Close()

	spec := &blueprint.RetryPolicySpec{Enabled: true, MaxAttempts: 3, BaseDelayNs: int64(5 * time.Millisecond), MaxDelayNs: int64(20 * time.Millisecond), BudgetPercent: 100}
	res, err := pool.ForwardOrStreamWithRetry(context.Background(), dest, &ForwardRequest{
		Method:        http.MethodGet,
		CanonicalPath: "/item",
		Headers:       http.Header{},
	}, 4096, spec)
	if err != nil || res.Buffered == nil || res.Buffered.StatusCode != http.StatusOK {
		t.Fatalf("expected GET retry success, got res=%+v err=%v", res, err)
	}
	if getCount.Load() != 2 {
		t.Fatalf("expected 2 GET attempts, got %d", getCount.Load())
	}

	_, _ = pool.ForwardOrStreamWithRetry(context.Background(), dest, &ForwardRequest{
		Method:        http.MethodPost,
		CanonicalPath: "/item",
		Headers:       http.Header{},
	}, 4096, spec)
	if postCount.Load() != 1 {
		t.Fatalf("POST must never retry, got %d attempts", postCount.Load())
	}
}
