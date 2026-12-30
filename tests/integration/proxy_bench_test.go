package integration

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/compiler/artifact"
	"elenktis/compiler/bytecode"
	"elenktis/compiler/hir"
	"elenktis/compiler/mir"
	"elenktis/compiler/optimize"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/compiler/verifier"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/listener"
	"elenktis/proxy/replay"
	"elenktis/proxy/signatures"
	elcrypto "elenktis/stdlib/crypto"
)

func compileBenchELRP(b *testing.B, src string) *artifacts.VerifiedBundle {
	b.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "bench.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil || bag.HasErrors() {
		b.Fatalf("LoadInputs failed: err=%v diags=%+v", err, bag.Diagnostics())
	}
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	if !verifier.VerifyModule(mod, verifier.DefaultConfig(), bag) || bag.HasErrors() {
		b.Fatalf("compile/verify failed: %+v", bag.Diagnostics())
	}
	raw, err := artifact.Encode(mod, artifact.DefaultEncodeConfig())
	if err != nil {
		b.Fatalf("artifact.Encode failed: %v", err)
	}
	bundle, err := artifacts.LoadBytes(raw, artifacts.DevLoadConfig())
	if err != nil {
		b.Fatalf("artifacts.LoadBytes failed: %v", err)
	}
	return bundle
}

func setupBenchProxy(b *testing.B) (http.Handler, []byte, string) {
	b.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	b.Cleanup(backend.Close)

	src := fmt.Sprintf(`module bench_proxy

backend Api {
    origin = %q
    tls = disabled
    connect_timeout = 2s
    request_timeout = 5s
    max_connections = 64
}

proxy Edge {
    listen = "127.0.0.1:18443"
    use_backend = Api

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 1MB
        max_response_bytes = 1MB
        request_timeout = 5s
    }

    request Ping {
        id = "bench.ping.v1"
        method = GET
        path = "/v1/ping"
        authentication = none
        signature = disabled
    }

    request SubmitOrder {
        id = "bench.order.v1"
        method = POST
        path = "/v1/orders"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject
        body {
            sku: String
            qty: I64
        }
        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = memory
        }
    }
}
`, backend.URL)

	bundle := compileBenchELRP(b, src)
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		b.Fatal(err)
	}
	const tok = "bench-session-token"
	sessions := authentication.NewSessionStore()
	sessions.Put(tok, authentication.SessionRecord{
		Identity: authentication.Identity{
			ID:            "bench-user",
			Subject:       "bench-user",
			Authenticated: true,
			Method:        "session",
			KeyID:         "bench-k1",
			SigningKey: authentication.KeyMaterial{
				KeyID:      "bench-k1",
				Alg:        "ml-dsa-65",
				MLDSA65Pub: pub,
			},
		},
		ExpiresAt: time.Now().Add(time.Hour),
	})

	srv, err := listener.NewServer(listener.Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		Authenticator:          authentication.New(authentication.Config{Sessions: sessions}),
		ReplayStore:            replay.NewMemoryStore(200000, nil),
	})
	if err != nil {
		b.Fatalf("NewServer failed: %v", err)
	}
	return srv.Handler(), priv, tok
}

func BenchmarkProxyPipelineUnsignedGET(b *testing.B) {
	handler, _, _ := setupBenchProxy(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://edge.test/v1/ping", nil)
		req.Host = "edge.test"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkProxyPipelineSignedMLDSA65POST(b *testing.B) {
	handler, priv, tok := setupBenchProxy(b)
	body := []byte(`{"qty":2,"sku":"WIDGET-1"}`)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://edge.test/v1/orders", bytes.NewReader(body))
		req.Host = "edge.test"
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		nonce := fmt.Sprintf("bench-nonce-%08d", i)
		if err := signatures.SignHTTPRequest(req, body, "bench.order.v1", nonce, "bench-k1", "ml-dsa-65", priv, nil, now, 30*time.Second); err != nil {
			b.Fatalf("SignHTTPRequest failed: %v", err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkProxyPipelineMalformedRejected(b *testing.B) {
	handler, priv, tok := setupBenchProxy(b)
	body := []byte(`{"extra":"blocked","qty":2,"sku":"WIDGET-1"}`)
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://edge.test/v1/orders", bytes.NewReader(body))
		req.Host = "edge.test"
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		nonce := fmt.Sprintf("bench-bad-%08d", i)
		if err := signatures.SignHTTPRequest(req, body, "bench.order.v1", nonce, "bench-k1", "ml-dsa-65", priv, nil, now, 30*time.Second); err != nil {
			b.Fatalf("SignHTTPRequest failed: %v", err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code < 400 || rec.Code >= 500 {
			b.Fatalf("expected 4xx rejection, got %d: %s", rec.Code, rec.Body.String())
		}
	}
}
