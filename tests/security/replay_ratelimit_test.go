package security

import (
	"bytes"
	"context"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/listener"
	"elenktis/proxy/replay"
	"elenktis/proxy/signatures"
	elcrypto "elenktis/stdlib/crypto"
)

type failingReplayBackend struct{}

func (failingReplayBackend) PutIfAbsent(_ context.Context, _ string, _ time.Duration) (bool, error) {
	return false, stderrors.New("redis cluster unreachable")
}

func TestDistributedReplayOutageAndSSRFBlocking(t *testing.T) {
	// SSRF check with AllowPrivateBackend=false blocks metadata IP on dial.
	metaDest, err := backend.ResolveDestination(blueprint.BackendSpec{
		Name: "Meta", Origin: "https://169.254.169.254", Scheme: "https", Host: "169.254.169.254", TLS: "required",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.SafeDialPinned(context.Background(), "tcp", "169.254.169.254:443", metaDest); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_FORBIDDEN") {
		t.Fatalf("expected metadata IP dial to be blocked by SSRF policy, got %v", err)
	}

	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	src := `module dist_test
import proxy

pub backend Up {
    origin = "` + upstream.URL + `"
    tls = disabled
    connect_timeout = 1s
    request_timeout = 2s
    allow_redirects = false
}

pub proxy Edge {
    listen = "127.0.0.1:9444"
    use_backend = Up
    limits {
        max_header_bytes = 16KB
        max_body_bytes = 4KB
        max_response_bytes = 4KB
        max_concurrent_requests = 16
        request_timeout = 2s
    }
    request Op {
        id = "op.dist.v1"
        method = POST
        path = "/v1/op"
        content_type = "application/json"
        authentication = session
        signature = required
        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = distributed
        }
    }
}
`
	bundle := compileProxyELRP(t, src)
	pub, priv, _ := elcrypto.MLDSA65GenerateKey()
	sessions := authentication.NewSessionStore()
	sessions.Put("tok1", authentication.SessionRecord{
		Identity: authentication.Identity{
			ID:         "u1",
			Subject:    "u1",
			SigningKey: authentication.KeyMaterial{KeyID: "k1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
		ExpiresAt: time.Now().Add(time.Minute),
	})

	srv, err := listener.NewServer(listener.Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		Authenticator:          authentication.New(authentication.Config{Sessions: sessions}),
		ReplayStore:            &replay.DistributedStore{Backend: failingReplayBackend{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewServer(srv.Handler())
	defer edge.Close()

	body := []byte(`{"ping":true}`)
	req, _ := http.NewRequest(http.MethodPost, edge.URL+"/v1/op", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok1")
	req.Header.Set("Content-Type", "application/json")
	_ = signatures.SignHTTPRequest(req, body, "op.dist.v1", "n1", "k1", "ml-dsa-65", priv, nil, time.Now(), 30*time.Second)

	resp, err := edge.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || hits.Load() != 0 {
		t.Fatalf("expected 503 fail-closed on distributed replay outage with 0 backend hits, got %d hits=%d", resp.StatusCode, hits.Load())
	}
}

func TestRateLimitBurstRejectionZeroBackendHits(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	src := `module rl_test
import proxy

pub backend Up {
    origin = "` + upstream.URL + `"
    tls = disabled
    connect_timeout = 1s
    request_timeout = 2s
    allow_redirects = false
}

pub proxy Edge {
    listen = "127.0.0.1:9445"
    use_backend = Up
    limits {
        max_header_bytes = 4KB
        max_body_bytes = 4KB
        max_response_bytes = 4KB
        max_concurrent_requests = 8
        request_timeout = 2s
        rate_limit_rpm = 2
    }
    request Ping {
        id = "ping.v1"
        method = GET
        path = "/v1/ping"
        authentication = none
        signature = disabled
    }
}
`
	bundle := compileProxyELRP(t, src)
	srv, err := listener.NewServer(listener.Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewServer(srv.Handler())
	defer edge.Close()

	for i := 0; i < 2; i++ {
		resp, err := edge.Client().Get(edge.URL + "/v1/ping")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for request %d, got %d", i+1, resp.StatusCode)
		}
	}
	resp, err := edge.Client().Get(edge.URL + "/v1/ping")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || hits.Load() != 2 {
		t.Fatalf("expected 429 on 3rd request with 2 total backend hits, got status=%d hits=%d", resp.StatusCode, hits.Load())
	}
}
