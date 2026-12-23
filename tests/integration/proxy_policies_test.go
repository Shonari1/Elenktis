package integration

import (
	"testing"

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
	"elenktis/proxy/blueprint"
)

func compileProxySource(t *testing.T, src string) (*blueprint.Registry, *source.DiagnosticBag) {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "test.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs failed: %v", err)
	}
	res := resolver.Resolve(units, bag)
	semantic.Validate(res, bag)
	if bag.HasErrors() {
		return nil, bag
	}
	typed := types.Check(res, types.DefaultConfig(), bag)
	if bag.HasErrors() {
		return nil, bag
	}
	own := ownership.Check(typed, bag)
	if bag.HasErrors() {
		return nil, bag
	}
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	if bag.HasErrors() {
		return nil, bag
	}
	m, err := blueprint.ParseManifest(mod.ProxyManifest)
	if err != nil {
		t.Fatalf("parse manifest failed: %v", err)
	}
	reg, err := blueprint.NewRegistry(m)
	if err != nil {
		t.Fatalf("registry validation failed: %v", err)
	}
	return reg, bag
}

func TestAllPolicyBlocksRoundTrip(t *testing.T) {
	src := `module policy_demo

backend PoolApi {
    tls = required
    connect_timeout = 3s
    request_timeout = 10s
    max_connections = 64

    origin_pool {
        origin = "https://us1.example.com"
        weight = 3
        region = "us-east"
        health_path = "/health"
    }
    origin_pool {
        origin = "https://eu1.example.com"
        weight = 1
        region = "eu-west"
        canary = true
    }
    load_balance {
        strategy = weighted
        local_region = "us-east"
        canary_percent = 10
        health_interval = 15s
        health_timeout = 2s
    }
}

proxy Edge {
    listen = "127.0.0.1:8443"
    use_backend = PoolApi

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 1MB
        max_response_bytes = 4MB
        request_timeout = 15s
        rate_limit_rpm = 120
    }

    cors {
        allow_origins = ["https://app.example.com"]
        allow_methods = ["GET", "POST"]
        allow_headers = ["Authorization", "Content-Type"]
        allow_credentials = true
        max_age_seconds = 600
    }
    security_headers {
        hsts = "max-age=63072000"
        referrer_policy = "no-referrer"
        x_frame_options = "DENY"
    }
    threat {
        enabled = true
        block_threshold = 20
        tarpit_threshold = 10
        tarpit_delay = 500ms
        cooldown = 5m
    }
    cache {
        enabled = true
        ttl = 30s
        max_entries = 512
        max_object_bytes = 64KB
        vary_headers = ["Accept-Encoding"]
        respect_etag = true
    }
    mirror {
        enabled = true
        target = "https://staging.example.com"
        sample_percent = 5
        timeout = 2s
    }

    request CreateOrder {
        id = "orders_create"
        method = POST
        path = "/api/v1/orders"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject
        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            store = memory
        }
        response_policy {
            strip_fields = ["internal_note"]
            redact_patterns = true
        }
        field_crypto {
            encrypt_fields = ["ssn"]
            tokenize_fields = ["email"]
            detokenize_response_fields = ["email"]
        }
        idempotency {
            required = true
            ttl = 24h
            store = memory
        }
        upload {
            allowed_mime = ["application/json"]
            max_gzip_ratio = 10
            max_decompressed_bytes = 2MB
            require_digest = true
        }
        access {
            required = true
            require_managed_device = true
            min_os_version = "14.0"
            max_cert_age = 24h
            allowed_groups = ["ops"]
        }
        quota {
            cost = 2
            tier = "standard"
            burst = 10
            window_rpm = 60
            daily_limit = 5000
        }
        rewrite {
            strip_prefix = "/api/v1"
            add_headers = {"X-Gateway": "elenktis"}
            strip_headers = ["X-Debug"]
            rename_headers = {"X-Old": "X-New"}
            allow_query_params = ["page"]
        }
        body {
            sku: String
        }
    }

    request GetCatalog {
        id = "catalog_get"
        method = GET
        path = "/catalog"
        authentication = none
        signature = disabled
        retry {
            enabled = true
            max_attempts = 3
            base_delay = 50ms
            max_delay = 500ms
            retry_on_status = [502, 503, 504]
            budget_percent = 20
        }
    }

    request WsFeed {
        id = "ws_feed"
        method = GET
        path = "/ws"
        authentication = session
        signature = disabled
        websocket {
            enabled = true
            allowed_origins = ["https://app.example.com"]
            max_frame_bytes = 64KB
            messages_per_minute = 30
        }
    }

    request GrpcCall {
        id = "grpc_call"
        method = POST
        path = "/svc.Api/Do"
        authentication = jwt
        signature = disabled
        grpc {
            enabled = true
            allowed_methods = ["/svc.Api/Do"]
            max_message_bytes = 2MB
            max_timeout = 10s
        }
    }
}
`
	reg, bag := compileProxySource(t, src)
	if bag.HasErrors() {
		t.Fatalf("unexpected compile errors: %v", bag.Diagnostics())
	}
	b := reg.Backends["PoolApi"]
	if len(b.Origins) != 2 || b.LoadBalance == nil || b.LoadBalance.Strategy != "weighted" {
		t.Fatalf("backend pool policies missing: %+v", b)
	}
	p := reg.Proxies["Edge"]
	if p.CORS == nil || p.SecurityHeaders == nil || p.Threat == nil || p.Cache == nil || p.Mirror == nil {
		t.Fatalf("proxy policies missing: %+v", p)
	}
	r, ok := reg.RouteByID("orders_create")
	if !ok {
		t.Fatal("orders_create route missing")
	}
	if r.Request.ResponsePolicy == nil || r.Request.FieldCrypto == nil || r.Request.Idempotency == nil ||
		r.Request.Upload == nil || r.Request.Access == nil || r.Request.Quota == nil || r.Request.Rewrite == nil {
		t.Fatalf("request policies missing: %+v", r.Request)
	}
	if cat, _ := reg.RouteByID("catalog_get"); cat.Request.Retry == nil || cat.Request.Retry.MaxAttempts != 3 {
		t.Fatalf("retry policy missing: %+v", cat.Request.Retry)
	}
	if ws, _ := reg.RouteByID("ws_feed"); ws.Request.WebSocket == nil || !ws.Request.WebSocket.Enabled {
		t.Fatalf("websocket policy missing")
	}
	if gr, _ := reg.RouteByID("grpc_call"); gr.Request.GRPC == nil || !gr.Request.GRPC.Enabled {
		t.Fatalf("grpc policy missing")
	}
}

func TestPolicyBlockSecurityRejections(t *testing.T) {
	badCases := []struct {
		name string
		src  string
	}{
		{
			name: "wildcard cors with credentials",
			src: `module bad
backend B { origin = "https://a.example.com"; connect_timeout = 2s; request_timeout = 5s }
proxy P {
    listen = "127.0.0.1:8080"
    use_backend = B
    limits { max_header_bytes = 16KB; max_body_bytes = 1MB; max_response_bytes = 1MB; request_timeout = 5s }
    cors { allow_origins = ["*"]; allow_credentials = true }
}`,
		},
		{
			name: "protected rewrite header",
			src: `module bad
backend B { origin = "https://a.example.com"; connect_timeout = 2s; request_timeout = 5s }
proxy P {
    listen = "127.0.0.1:8080"
    use_backend = B
    limits { max_header_bytes = 16KB; max_body_bytes = 1MB; max_response_bytes = 1MB; request_timeout = 5s }
    request R {
        id = "r1"; method = GET; path = "/"; authentication = none; signature = disabled
        rewrite { add_headers = {"Host": "evil.example"} }
    }
}`,
		},
		{
			name: "protected proxy-authorization rewrite header",
			src: `module bad
backend B { origin = "https://a.example.com"; connect_timeout = 2s; request_timeout = 5s }
proxy P {
    listen = "127.0.0.1:8080"
    use_backend = B
    limits { max_header_bytes = 16KB; max_body_bytes = 1MB; max_response_bytes = 1MB; request_timeout = 5s }
    request R {
        id = "r1"; method = GET; path = "/"; authentication = none; signature = disabled
        rewrite { add_headers = {"Proxy-Authorization": "Basic spoof"} }
    }
}`,
		},
		{
			name: "strip protected rewrite header",
			src: `module bad
backend B { origin = "https://a.example.com"; connect_timeout = 2s; request_timeout = 5s }
proxy P {
    listen = "127.0.0.1:8080"
    use_backend = B
    limits { max_header_bytes = 16KB; max_body_bytes = 1MB; max_response_bytes = 1MB; request_timeout = 5s }
    request R {
        id = "r1"; method = GET; path = "/"; authentication = none; signature = disabled
        rewrite { strip_headers = ["Signature"] }
    }
}`,
		},
		{
			name: "invalid retry max_attempts",
			src: `module bad
backend B { origin = "https://a.example.com"; connect_timeout = 2s; request_timeout = 5s }
proxy P {
    listen = "127.0.0.1:8080"
    use_backend = B
    limits { max_header_bytes = 16KB; max_body_bytes = 1MB; max_response_bytes = 1MB; request_timeout = 5s }
    request R {
        id = "r1"; method = GET; path = "/"; authentication = none; signature = disabled
        retry { enabled = true; max_attempts = 9 }
    }
}`,
		},
		{
			name: "plaintext non-loopback mirror target",
			src: `module bad
backend B { origin = "https://a.example.com"; connect_timeout = 2s; request_timeout = 5s }
proxy P {
    listen = "127.0.0.1:8080"
    use_backend = B
    limits { max_header_bytes = 16KB; max_body_bytes = 1MB; max_response_bytes = 1MB; request_timeout = 5s }
    mirror { enabled = true; target = "http://staging.example.com"; sample_percent = 10 }
}`,
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, bag := compileProxySource(t, tc.src)
			if !bag.HasErrors() {
				t.Fatalf("expected semantic error for %s", tc.name)
			}
		})
	}
}
