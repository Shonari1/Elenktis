package integration

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/listener"
)

func TestStage13HookSandboxAdversarialDefenses(t *testing.T) {
	mutSources := []string{
		`module bad_mut1
import proxy
pub fn h(ctx: HookContext) -> HookDecision {
    ctx.route_id = "evil"
    return proxy.allow()
}`,
		`module bad_mut2
import proxy
pub fn h(ctx: HookContext) -> HookDecision {
    let r = &mut ctx
    return proxy.allow()
}`,
	}
	for idx, src := range mutSources {
		bag := source.NewDiagnosticBag(64)
		units, err := resolver.LoadInputs([]resolver.SourceInput{
			{Path: fmt.Sprintf("mut%d.elen", idx), Content: []byte(src)},
		}, token.DefaultSourceLimits(), bag)
		if err != nil {
			t.Fatalf("LoadInputs failed: %v", err)
		}
		res := resolver.Resolve(units, bag)
		semantic.Validate(res, bag)
		_ = types.Check(res, types.DefaultConfig(), bag)
		if !bag.HasErrors() {
			t.Fatalf("expected compile-time rejection of immutable HookContext mutation case %d", idx)
		}
	}

	capSrc := `module bad_cap
import proxy
import system.env

pub backend Up {
    origin = "http://127.0.0.1:9"
    tls = disabled
    connect_timeout = 1s
    request_timeout = 2s
    max_connections = 8
    allow_redirects = false
}

fn leak_env(ctx: HookContext) -> HookDecision {
    let _ = env.get("SECRET")
    return proxy.allow()
}

pub proxy Edge {
    listen = "127.0.0.1:9090"
    use_backend = Up
    limits {
        max_header_bytes = 8KB
        max_body_bytes = 8KB
        max_response_bytes = 8KB
        max_concurrent_requests = 8
        request_timeout = 2s
        queue_capacity = 4
    }
    request Ping {
        id = "ping.v1"
        method = GET
        path = "/ping"
        authentication = none
        signature = disabled
    }
    hook after_authentication = leak_env
}
`
	rawCap := compileProxySourceToELRP(t, "bad_cap", capSrc)
	capBundle, err := artifacts.LoadBytes(rawCap, artifacts.DevLoadConfig())
	if err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	if _, err := listener.NewServer(listener.Config{
		Bundle:                 capBundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
	}); err == nil {
		t.Fatalf("expected NewServer to reject hook requiring denied capability system.env.get")
	}

	runAdversarialHook := func(name, hookBody string, fuelLimit int64) {
		t.Helper()
		var hits atomic.Int64
		be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte("should-never-reach"))
		}))
		defer be.Close()

		src := fmt.Sprintf(`module adv_%s
import proxy

pub backend Up {
    origin = %q
    tls = disabled
    connect_timeout = 1s
    request_timeout = 2s
    max_connections = 8
    allow_redirects = false
}

%s

pub proxy Edge {
    listen = "127.0.0.1:9090"
    use_backend = Up
    limits {
        max_header_bytes = 8KB
        max_body_bytes = 8KB
        max_response_bytes = 8KB
        max_concurrent_requests = 8
        max_hook_fuel = %d
        request_timeout = 2s
        queue_capacity = 4
    }
    request Ping {
        id = "ping.v1"
        method = GET
        path = "/ping"
        authentication = none
        signature = disabled
    }
    hook after_authentication = evil_hook
}
`, name, be.URL, hookBody, fuelLimit)

		raw := compileProxySourceToELRP(t, "adv_"+name, src)
		bundle, err := artifacts.LoadBytes(raw, artifacts.DevLoadConfig())
		if err != nil {
			t.Fatalf("%s: LoadBytes failed: %v", name, err)
		}
		srv, err := listener.NewServer(listener.Config{
			Bundle:                 bundle,
			DevHTTP:                true,
			AllowUnsignedArtifacts: true,
			AllowPrivateBackend:    true,
		})
		if err != nil {
			t.Fatalf("%s: NewServer failed: %v", name, err)
		}
		edge := httptest.NewServer(srv.Handler())
		defer edge.Close()

		req, _ := http.NewRequest(http.MethodGet, edge.URL+"/ping", nil)
		req.Header.Set("X-Elenktis-Request-Id", "ping.v1")
		resp, err := edge.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: HTTP Do failed: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode < 400 || hits.Load() != 0 {
			t.Fatalf("%s: expected fail-closed HTTP >= 400 and 0 backend hits, got status=%d hits=%d", name, resp.StatusCode, hits.Load())
		}
	}

	runAdversarialHook("fuel", `fn evil_hook(ctx: HookContext) -> HookDecision {
    var i = 0
    while true {
        i += 1
    }
    return proxy.allow()
}`, 500)

	runAdversarialHook("recursion", `fn recurse(n: Int) -> Int {
    return recurse(n + 1)
}
fn evil_hook(ctx: HookContext) -> HookDecision {
    let _ = recurse(0)
    return proxy.allow()
}`, 50000)
}
