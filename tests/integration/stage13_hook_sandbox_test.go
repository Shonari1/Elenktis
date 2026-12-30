package integration

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/listener"
	"elenktis/proxy/replay"
	elcrypto "elenktis/stdlib/crypto"
)

func compileProxySourceToELRP(t *testing.T, name, src string) []byte {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: name + ".elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil || bag.HasErrors() {
		t.Fatalf("%s LoadInputs failed: err=%v diags=%+v", name, err, bag.Diagnostics())
	}
	raw, _ := compileUnitsToArtifact(t, name, units)
	return raw
}

func signHookTestRequest(t *testing.T, req *http.Request, body []byte, routeID, keyID string, priv []byte) {
	t.Helper()
	now := time.Now().Unix()
	nonceRaw := make([]byte, 12)
	_, _ = rand.Read(nonceRaw)
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)

	req.Header.Set("X-Elenktis-Request-Id", routeID)
	req.Header.Set("X-Elenktis-Nonce", nonce)

	u, _ := url.Parse(req.URL.String())
	targetURI := u.EscapedPath()
	if u.RawQuery != "" {
		targetURI += "?" + u.RawQuery
	}
	covered := []string{`"@method"`, `"@authority"`, `"@target-uri"`, `"x-elenktis-request-id"`, `"x-elenktis-nonce"`}
	var base strings.Builder
	base.WriteString(fmt.Sprintf("\"@method\": %s\n", req.Method))
	base.WriteString(fmt.Sprintf("\"@authority\": %s\n", strings.ToLower(u.Host)))
	base.WriteString(fmt.Sprintf("\"@target-uri\": %s\n", targetURI))
	base.WriteString(fmt.Sprintf("\"x-elenktis-request-id\": %s\n", routeID))
	base.WriteString(fmt.Sprintf("\"x-elenktis-nonce\": %s\n", nonce))
	if len(body) > 0 {
		h := sha512.Sum512(body)
		digest := "sha-512=:" + base64.StdEncoding.EncodeToString(h[:]) + ":"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Digest", digest)
		covered = append(covered, `"content-type"`, `"content-digest"`)
		base.WriteString("\"content-type\": application/json\n")
		base.WriteString(fmt.Sprintf("\"content-digest\": %s\n", digest))
	}
	params := fmt.Sprintf("(%s);created=%d;expires=%d;keyid=%q;alg=\"ml-dsa-65\";tag=\"elenktis-rfc9421-pq-v1\"",
		strings.Join(covered, " "), now, now+60, keyID)
	base.WriteString("\"@signature-params\": " + params)

	sig, err := elcrypto.MLDSA65Sign(priv, []byte(base.String()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Signature-Input", "sig1="+params)
	req.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
}

func TestStage13AllLifecycleHookStagesEndToEnd(t *testing.T) {
	var backendHits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("fail_after") == "1" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"upstream"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer backend.Close()

	src := fmt.Sprintf(`module stage13_hooks
import proxy

pub backend Up {
    origin = %q
    tls = disabled
    connect_timeout = 2s
    request_timeout = 5s
    max_connections = 32
    allow_redirects = false
}

fn on_auth(ctx: HookContext) -> HookDecision {
    if ctx.tenant == "blocked-tenant" {
        return proxy.deny(403, "tenant blocked")
    }
    if ctx.authenticated && !ctx.has_role("member") {
        return proxy.deny(403, "member role required")
    }
    return proxy.allow()
}

fn on_schema(ctx: HookContext, payload: ValidatedBody) -> Result<HookDecision, Error> {
    if payload.has("action") {
        let act = payload.get_string("action").unwrap_or("")
        if act == "forbidden" {
            return Ok(proxy.deny(422, "forbidden action"))
        }
    }
    if ctx.header("x-block-header") == "yes" {
        return Ok(proxy.deny(400, "blocked by header check"))
    }
    return Ok(proxy.allow())
}

fn on_forward(ctx: HookContext, payload: ValidatedBody) -> HookDecision {
    if ctx.query("block_forward") == "1" {
        return proxy.deny(403, "blocked before forward")
    }
    return proxy.allow()
}

fn on_resp(ctx: HookContext) -> HookDecision {
    if ctx.status >= 500 {
        return proxy.deny(502, "upstream failure intercepted")
    }
    return proxy.allow()
}

pub proxy Edge {
    listen = "127.0.0.1:9090"
    use_backend = Up

    limits {
        max_header_bytes = 8KB
        max_body_bytes = 16KB
        max_response_bytes = 32KB
        max_query_bytes = 4KB
        max_concurrent_requests = 16
        max_tasks_per_request = 4
        max_hook_fuel = 50000
        max_hook_memory = 1MB
        request_timeout = 5s
        queue_capacity = 8
        max_json_depth = 16
        max_array_items = 64
    }

    request DoAction {
        id = "action.run.v1"
        method = POST
        path = "/v1/action"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject

        query {
            block_forward: String?
            fail_after: String?
        }

        body {
            action: String where length(action) >= 1 && length(action) <= 40
        }
        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = memory
        }
    }

    hook after_authentication = on_auth
    hook after_schema_validation = on_schema
    hook before_forward = on_forward
    hook after_response = on_resp
}
`, backend.URL)

	raw := compileProxySourceToELRP(t, "stage13_hooks", src)
	bundle, err := artifacts.LoadBytes(raw, artifacts.DevLoadConfig())
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}

	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sessions := authentication.NewSessionStore()
	sessions.Put("sess-ok", authentication.SessionRecord{
		ExpiresAt: time.Now().Add(time.Hour),
		Identity: authentication.Identity{
			ID: "u-1", Subject: "u-1", Tenant: "acme", Role: "member", Authenticated: true,
			KeyID: "kid-1", SigningKey: authentication.KeyMaterial{KeyID: "kid-1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
	})
	sessions.Put("sess-bad-tenant", authentication.SessionRecord{
		ExpiresAt: time.Now().Add(time.Hour),
		Identity: authentication.Identity{
			ID: "u-2", Subject: "u-2", Tenant: "blocked-tenant", Role: "member", Authenticated: true,
			KeyID: "kid-1", SigningKey: authentication.KeyMaterial{KeyID: "kid-1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
	})
	sessions.Put("sess-wrong-role", authentication.SessionRecord{
		ExpiresAt: time.Now().Add(time.Hour),
		Identity: authentication.Identity{
			ID: "u-3", Subject: "u-3", Tenant: "acme", Role: "guest", Authenticated: true,
			KeyID: "kid-1", SigningKey: authentication.KeyMaterial{KeyID: "kid-1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
	})

	srv, err := listener.NewServer(listener.Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		Authenticator:          authentication.New(authentication.Config{Sessions: sessions}),
		ReplayStore:            replay.NewMemoryStore(1024, nil),
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	edge := httptest.NewServer(srv.Handler())
	defer edge.Close()

	send := func(tok, query, action, extraHdr string) int {
		body, _ := json.Marshal(map[string]string{"action": action})
		req, _ := http.NewRequest(http.MethodPost, edge.URL+"/v1/action"+query, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if extraHdr != "" {
			req.Header.Set("X-Block-Header", extraHdr)
		}
		signHookTestRequest(t, req, body, "action.run.v1", "kid-1", priv)
		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if st := send("sess-ok", "", "create", ""); st != http.StatusOK || backendHits.Load() != 1 {
		t.Fatalf("expected 200 OK & 1 backend hit, got status=%d hits=%d", st, backendHits.Load())
	}
	if st := send("sess-bad-tenant", "", "create", ""); st != http.StatusForbidden || backendHits.Load() != 1 {
		t.Fatalf("expected 403 on blocked tenant with 0 extra backend hits, got status=%d hits=%d", st, backendHits.Load())
	}
	if st := send("sess-wrong-role", "", "create", ""); st != http.StatusForbidden || backendHits.Load() != 1 {
		t.Fatalf("expected 403 on missing role with 0 extra backend hits, got status=%d hits=%d", st, backendHits.Load())
	}
	if st := send("sess-ok", "", "forbidden", ""); st != http.StatusUnprocessableEntity || backendHits.Load() != 1 {
		t.Fatalf("expected 422 from after_schema_validation hook, got status=%d hits=%d", st, backendHits.Load())
	}
	if st := send("sess-ok", "", "create", "yes"); st != http.StatusBadRequest || backendHits.Load() != 1 {
		t.Fatalf("expected 400 from header check hook, got status=%d hits=%d", st, backendHits.Load())
	}
	if st := send("sess-ok", "?block_forward=1", "create", ""); st != http.StatusForbidden || backendHits.Load() != 1 {
		t.Fatalf("expected 403 from before_forward hook, got status=%d hits=%d", st, backendHits.Load())
	}
	if st := send("sess-ok", "?fail_after=1", "create", ""); st != http.StatusBadGateway || backendHits.Load() != 2 {
		t.Fatalf("expected 502 from after_response hook after upstream 500, got status=%d hits=%d", st, backendHits.Load())
	}
}
