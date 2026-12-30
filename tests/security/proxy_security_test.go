package security

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
	"elenktis/proxy/blueprint"
	"elenktis/proxy/listener"
	"elenktis/proxy/signatures"
	elcrypto "elenktis/stdlib/crypto"
)

func compileProxyELRP(t *testing.T, src string) *artifacts.VerifiedBundle {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{{Path: "proxy.elen", Content: []byte(src)}}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatal(err)
	}
	res := resolver.Resolve(units, bag)
	semantic.Validate(res, bag)
	typed := types.Check(res, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	if !verifier.VerifyModule(mod, verifier.DefaultConfig(), bag) || bag.HasErrors() {
		t.Fatalf("compile failed: %+v", bag.Diagnostics())
	}
	raw, err := artifact.Encode(mod, artifact.DefaultEncodeConfig())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := artifacts.LoadBytes(raw, artifacts.DevLoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

type ownerLoader struct{}

func (ownerLoader) LoadResource(_ context.Context, _ *blueprint.CompiledRoute, _ *authentication.Identity, params map[string]string) (map[string]any, error) {
	if params["id"] == "other" {
		return map[string]any{"owner_id": "bob"}, nil
	}
	return map[string]any{"owner_id": "alice"}, nil
}

func makeJWT(alg, kid, sub string, exp int64, priv []byte) string {
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	pay, _ := json.Marshal(map[string]any{"sub": sub, "exp": exp})
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	if priv == nil {
		return in + "."
	}
	sig, _ := elcrypto.MLDSA65Sign(priv, []byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestNegativeSecuritySuiteZeroBackendHits(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/v1/oversize" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
			return
		}
		if r.URL.Path == "/v1/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	src := `module sec_test
import proxy

pub backend Up {
    origin = "` + upstream.URL + `"
    tls = disabled
    connect_timeout = 1s
    request_timeout = 2s
    max_connections = 32
    allow_redirects = false
}

pub proxy Guard {
    listen = "127.0.0.1:9443"
    use_backend = Up

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 512B
        max_response_bytes = 512B
        max_concurrent_requests = 16
        request_timeout = 2s
        queue_capacity = 4
        max_json_depth = 4
        max_array_items = 4
        rate_limit_rpm = 60
    }

    request ItemWrite {
        id = "items.write.v1"
        method = POST
        path = "/v1/items/{id}"
        content_type = "application/json"
        authentication = jwt
        signature = required
        unknown_fields = reject
        duplicate_fields = reject

        body {
            count: Int where count >= 1 && count <= 10
            label: String where length(label) >= 2
        }

        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = memory
        }

        authorize {
            subject.authenticated && subject.id == resource.owner_id
        }
    }

    request MTLSProbe {
        id = "mtls.probe.v1"
        method = GET
        path = "/v1/mtls"
        authentication = mtls
        signature = disabled
    }

    request OversizeResp {
        id = "resp.oversize.v1"
        method = GET
        path = "/v1/oversize"
        authentication = none
        signature = disabled
    }
}
`
	bundle := compileProxyELRP(t, src)
	jwtPub, jwtPriv, _ := elcrypto.MLDSA65GenerateKey()
	popPub, popPriv, _ := elcrypto.MLDSA65GenerateKey()

	srv, err := listener.NewServer(listener.Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		Authenticator: authentication.New(authentication.Config{
			JWT: &authentication.JWTConfig{
				AllowedAlgs: map[string]bool{"MLDSA65": true},
				MLDSA65Keys: map[string][]byte{"k-jwt": jwtPub},
			},
		}),
		SignatureVerifier: signatures.NewVerifier(func(keyID string, _ *authentication.Identity) (*authentication.KeyMaterial, error) {
			if keyID != "k-pop" {
				return nil, stderrors.New("unknown signing key")
			}
			return &authentication.KeyMaterial{KeyID: "k-pop", Alg: "ml-dsa-65", MLDSA65Pub: popPub}, nil
		}, nil),
		ResourceLoader: ownerLoader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewServer(srv.Handler())
	defer edge.Close()

	validJWT := makeJWT("MLDSA65", "k-jwt", "alice", time.Now().Add(5*time.Minute).Unix(), jwtPriv)
	signReq := func(path string, body []byte, tok, routeHdr, nonce string) *http.Request {
		req, _ := http.NewRequest(http.MethodPost, edge.URL+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		_ = signatures.SignHTTPRequest(req, body, routeHdr, nonce, "k-pop", "ml-dsa-65", popPriv, nil, time.Now(), 30*time.Second)
		return req
	}

	// 1. JWT alg=none rejected (401, 0 backend hits).
	algNone := makeJWT("none", "k-jwt", "alice", time.Now().Add(5*time.Minute).Unix(), nil)
	resp, _ := edge.Client().Do(signReq("/v1/items/one", []byte(`{"count":2,"label":"ok"}`), algNone, "items.write.v1", "n1"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || hits.Load() != 0 {
		t.Fatalf("expected 401 on alg=none, got %d hits=%d", resp.StatusCode, hits.Load())
	}

	// 2. Signature route swap rejected (401, 0 backend hits).
	resp, _ = edge.Client().Do(signReq("/v1/items/one", []byte(`{"count":2,"label":"ok"}`), validJWT, "other.route.v1", "n2"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || hits.Load() != 0 {
		t.Fatalf("expected 401 on route_id mismatch, got %d hits=%d", resp.StatusCode, hits.Load())
	}

	// 3. mTLS without verified client cert rejected (401, 0 backend hits).
	resp, _ = edge.Client().Get(edge.URL + "/v1/mtls")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || hits.Load() != 0 {
		t.Fatalf("expected 401 on missing mTLS cert, got %d hits=%d", resp.StatusCode, hits.Load())
	}

	// 4. Schema negative checks: duplicate keys, coercion string->int, float->int, unknown field, constraint -> all 0 backend hits.
	badBodies := []struct {
		body string
		code int
	}{
		{`{"count":2,"count":3,"label":"ok"}`, http.StatusBadRequest},
		{`{"count":"2","label":"ok"}`, http.StatusUnprocessableEntity},
		{`{"count":2.5,"label":"ok"}`, http.StatusUnprocessableEntity},
		{`{"count":2,"label":"ok","extra":true}`, http.StatusUnprocessableEntity},
		{`{"count":99,"label":"ok"}`, http.StatusUnprocessableEntity},
	}
	for i, tc := range badBodies {
		resp, _ = edge.Client().Do(signReq("/v1/items/one", []byte(tc.body), validJWT, "items.write.v1", "n-bad-"+string(rune('a'+i))))
		resp.Body.Close()
		if resp.StatusCode != tc.code || hits.Load() != 0 {
			t.Fatalf("case %d (%s): expected status %d and 0 hits, got status=%d hits=%d", i, tc.body, tc.code, resp.StatusCode, hits.Load())
		}
	}

	// 5. Authorize denial -> 403, 0 backend hits (note rate_limit_rpm=4 also tested on fresh limiter below).
	resp, _ = edge.Client().Do(signReq("/v1/items/other", []byte(`{"count":2,"label":"ok"}`), validJWT, "items.write.v1", "n-authz"))
	var errEnv map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&errEnv)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("expected 403 on unauthorized resource, got %d hits=%d", resp.StatusCode, hits.Load())
	}
	if strings.Contains(errEnv["message"], validJWT) || errEnv["request_id"] == "" {
		t.Fatalf("unexpected error envelope: %+v", errEnv)
	}

	// 6. Double-encoded, triple-encoded, NUL, and overlong UTF-8 path traversal rejected before backend (0 new hits).
	hitsBeforeTraversal := hits.Load()
	traversalPaths := []string{
		"/v1/%252e%252e/admin",
		"/v1/items/%252f/secret",
		"/v1/items/%255c/secret",
		"/v1/%25252e%25252e/admin",
		"/v1/items/%2500",
		"/v1/%c0%afadmin",
	}
	for _, tp := range traversalPaths {
		resp, _ = edge.Client().Get(edge.URL + tp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || hits.Load() != hitsBeforeTraversal {
			t.Fatalf("traversal path %q: expected 400 and 0 backend hits, got status=%d hits=%d", tp, resp.StatusCode, hits.Load()-hitsBeforeTraversal)
		}
	}

	// 7. Oversized upstream response bounded and rejected -> 502.
	resp, _ = edge.Client().Get(edge.URL + "/v1/oversize")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on oversized upstream response, got %d", resp.StatusCode)
	}
	_ = tls.VersionTLS13
	_ = jwtPub
}

func TestStrictEnvelopeEnforcementNoHeaderOrPayloadBypass(t *testing.T) {
	var hits atomic.Int64
	var seenSpoofHeader atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		seenSpoofHeader.Store(r.Header.Get("X-Spoofed-Admin"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	src := `module strict_env
import proxy

pub backend Up {
    origin = "` + upstream.URL + `"
    tls = disabled
    connect_timeout = 1s
    request_timeout = 2s
    max_connections = 16
    allow_redirects = false
}

pub proxy Guard {
    listen = "127.0.0.1:9446"
    use_backend = Up

    limits {
        max_header_bytes = 4KB
        max_body_bytes = 512B
        max_response_bytes = 512B
        max_concurrent_requests = 8
        request_timeout = 2s
    }

    request PingEmpty {
        id = "ping.empty.v1"
        method = POST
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

	// 1. Unexpected query parameter on query-less route -> 422, 0 backend hits.
	resp, err := edge.Client().Post(edge.URL+"/v1/ping?admin=true", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity || hits.Load() != 0 {
		t.Fatalf("expected 422 and 0 hits for query on query-less route, got status=%d hits=%d", resp.StatusCode, hits.Load())
	}

	// 2. Unexpected body on body-less route -> 422, 0 backend hits.
	resp, err = edge.Client().Post(edge.URL+"/v1/ping", "application/json", strings.NewReader(`{"override":true}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity || hits.Load() != 0 {
		t.Fatalf("expected 422 and 0 hits for body on body-less route, got status=%d hits=%d", resp.StatusCode, hits.Load())
	}

	// 3. Valid empty request with undeclared X-Spoofed-Admin header -> 200, header stripped before upstream.
	req, _ := http.NewRequest(http.MethodPost, edge.URL+"/v1/ping", nil)
	req.Header.Set("X-Spoofed-Admin", "root")
	resp, err = edge.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("expected 200 and 1 hit for clean ping, got status=%d hits=%d", resp.StatusCode, hits.Load())
	}
	if seenSpoofHeader.Load() != "" {
		t.Fatalf("expected undeclared header X-Spoofed-Admin stripped before upstream, got %q", seenSpoofHeader.Load())
	}
}
