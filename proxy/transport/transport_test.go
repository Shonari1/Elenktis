package transport

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
)

func TestTransportTLSRedirectDisableAndTimeouts(t *testing.T) {
	var hits atomic.Int64
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		if r.URL.Path == "/slow" {
			time.Sleep(120 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			return
		}
		if n == 1 && r.URL.Path == "/fail-once" {
			// Ensure non-idempotent POST is NOT retried automatically.
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer tlsSrv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(tlsSrv.Certificate())
	pool := NewPool(PoolConfig{RootCAs: roots, AllowPrivateInTests: true})
	defer pool.Close()

	dest, err := backend.ResolveDestination(blueprint.BackendSpec{
		Name:             "TLSUp",
		Origin:           tlsSrv.URL,
		TLS:              "required",
		ConnectTimeoutNs: int64(2 * time.Second),
		RequestTimeoutNs: int64(60 * time.Millisecond),
		MaxConnections:   16,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Valid HTTPS request succeeds.
	res, err := pool.Forward(context.Background(), dest, &ForwardRequest{
		Method:        http.MethodGet,
		CanonicalPath: "/ok",
		RequestID:     "req-1",
	}, 4096)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got res=%+v err=%v", res, err)
	}

	// 2. 302 redirect is NOT followed (returns 302 directly).
	res, err = pool.Forward(context.Background(), dest, &ForwardRequest{
		Method:        http.MethodGet,
		CanonicalPath: "/redirect",
		RequestID:     "req-2",
	}, 4096)
	if err != nil || res.StatusCode != http.StatusFound {
		t.Fatalf("expected non-followed 302, got res=%+v err=%v", res, err)
	}

	// 3. Slow upstream triggers 504 timeout.
	if _, err := pool.Forward(context.Background(), dest, &ForwardRequest{
		Method:        http.MethodGet,
		CanonicalPath: "/slow",
		RequestID:     "req-3",
	}, 4096); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UPSTREAM_TIMEOUT") {
		t.Fatalf("expected 504 timeout, got %v", err)
	}
}

func TestTransportCircuitBreakerOpensAndRecovers(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var upHits atomic.Int64
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	pool := NewPool(PoolConfig{
		AllowPrivateInTests:    true,
		CircuitBreakerFailures: 2,
		CircuitBreakerCooldown: 10 * time.Second,
		NowFunc:                func() time.Time { return now },
	})
	defer pool.Close()

	dest, err := backend.ResolveDestination(blueprint.BackendSpec{
		Name:             "DeadUp",
		Origin:           deadURL,
		TLS:              "disabled",
		ConnectTimeoutNs: int64(200 * time.Millisecond),
		RequestTimeoutNs: int64(200 * time.Millisecond),
		MaxConnections:   4,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Two consecutive connection failures trip the breaker.
	for i := 0; i < 2; i++ {
		if _, fErr := pool.Forward(context.Background(), dest, &ForwardRequest{
			Method: http.MethodGet, CanonicalPath: "/ping", RequestID: "cb-fail",
		}, 1024); fErr == nil || !strings.Contains(fErr.Error(), "ELEN_PROXY_BAD_UPSTREAM") {
			t.Fatalf("expected 502 bad upstream on attempt %d, got %v", i+1, fErr)
		}
	}

	// 3rd call fails fast with 503 circuit breaker open.
	if _, openErr := pool.Forward(context.Background(), dest, &ForwardRequest{
		Method: http.MethodGet, CanonicalPath: "/ping", RequestID: "cb-open",
	}, 1024); openErr == nil || !strings.Contains(openErr.Error(), "ELEN_PROXY_UNAVAILABLE") {
		t.Fatalf("expected 503 circuit breaker open, got %v", openErr)
	}

	// After cooldown, half-open probe attempts a dial again (not rejected immediately as circuit open before trying).
	now = now.Add(11 * time.Second)
	if _, probeErr := pool.Forward(context.Background(), dest, &ForwardRequest{
		Method: http.MethodGet, CanonicalPath: "/ping", RequestID: "cb-probe",
	}, 1024); probeErr == nil || !strings.Contains(probeErr.Error(), "ELEN_PROXY_BAD_UPSTREAM") {
		t.Fatalf("expected half-open probe to attempt dial and return 502, got %v", probeErr)
	}
	_ = upHits.Load()
}

func TestTransportHTTP2AndSSEStream(t *testing.T) {
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Server", "leak-internal")
		_, _ = w.Write([]byte("data: chunk-1\n\n"))
	}))
	defer sseSrv.Close()

	pool := NewPool(PoolConfig{AllowPrivateInTests: true})
	defer pool.Close()

	dest, err := backend.ResolveDestination(blueprint.BackendSpec{
		Name:             "SSEUp",
		Origin:           sseSrv.URL,
		TLS:              "disabled",
		ConnectTimeoutNs: int64(time.Second),
		RequestTimeoutNs: int64(time.Second),
		MaxConnections:   8,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	entry := pool.getOrCreate(dest)
	if tr, ok := entry.client.Transport.(*http.Transport); !ok || !tr.ForceAttemptHTTP2 {
		t.Fatal("expected ForceAttemptHTTP2 enabled on pooled transport")
	}

	res, err := pool.ForwardOrStream(context.Background(), dest, &ForwardRequest{
		Method:        http.MethodGet,
		CanonicalPath: "/events",
		RequestID:     "sse-1",
		Authenticated: true,
	}, 4096)
	if err != nil || res.Stream == nil {
		t.Fatalf("expected SSE stream result, got res=%+v err=%v", res, err)
	}
	_ = res.Stream.Body.Close()
	if res.Release != nil {
		res.Release()
	}
	if res.Headers.Get("Server") != "" || res.Headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected sanitized streaming headers, got %+v", res.Headers)
	}
}
