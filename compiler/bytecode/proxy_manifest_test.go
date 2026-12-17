package bytecode

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestProxyManifestEmissionAndDeterminism(t *testing.T) {
	src := `module edge_proxy

import proxy

pub backend UsersAPI {
    origin = "https://users.internal:8443"
    tls = required
    connect_timeout = 2s
    request_timeout = 8s
    max_connections = 128
    allow_redirects = false
}

fn check_body(ctx: HookContext, body: ValidatedBody) -> HookDecision {
    return proxy.allow()
}

pub proxy Edge {
    listen = "0.0.0.0:9090"
    use_backend = UsersAPI

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 64KB
        max_response_bytes = 256KB
        max_concurrent_requests = 500
        max_tasks_per_request = 4
        max_hook_fuel = 50000
        max_hook_memory = 1MB
        request_timeout = 8s
        queue_capacity = 200
        max_json_depth = 32
        max_array_items = 256
    }

    request UpdateUser {
        id = "users.update.v1"
        method = POST
        path = "/v1/users/:user_id"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject

        headers {
            x_trace_id: String?
        }
        query {
            dry_run: Bool?
        }
        body {
            name: String where length(name) >= 2 && length(name) <= 64
            age: Int?
        }

        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = distributed
        }

        authorize {
            subject.id == resource.owner_id
        }
    }

    hook after_schema_validation = check_body
}
`
	m1 := compileToBytecode(t, src)
	m2 := compileToBytecode(t, src)

	if len(m1.ProxyManifest) == 0 {
		t.Fatal("expected non-empty ProxyManifest")
	}
	if !bytes.Equal(m1.ProxyManifest, m2.ProxyManifest) {
		t.Fatalf("proxy manifest emission is non-deterministic:\n1: %s\n2: %s", m1.ProxyManifest, m2.ProxyManifest)
	}

	var doc ProxyManifest
	if err := json.Unmarshal(m1.ProxyManifest, &doc); err != nil {
		t.Fatalf("unmarshal ProxyManifest: %v", err)
	}
	if doc.SchemaVersion != ProxyManifestSchemaVersion {
		t.Fatalf("unexpected schema version %q", doc.SchemaVersion)
	}
	if len(doc.Backends) != 1 || doc.Backends[0].Origin != "https://users.internal:8443" || doc.Backends[0].MaxConnections != 128 {
		t.Fatalf("unexpected backends: %+v", doc.Backends)
	}
	if len(doc.Proxies) != 1 {
		t.Fatalf("expected 1 proxy, got %d", len(doc.Proxies))
	}
	p := doc.Proxies[0]
	if p.Listen != "0.0.0.0:9090" || p.Limits.MaxJSONDepth != 32 || p.Limits.MaxArrayItems != 256 {
		t.Fatalf("unexpected proxy/limits: %+v", p)
	}
	if len(p.Hooks) != 1 || p.Hooks[0].Stage != "after_schema_validation" || p.Hooks[0].Function != "check_body" || !p.Hooks[0].ExpectsBody || p.Hooks[0].FuncID != 0 {
		t.Fatalf("unexpected hooks: %+v", p.Hooks)
	}
	if len(p.Requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(p.Requests))
	}
	r := p.Requests[0]
	if r.ID != "users.update.v1" || r.CanonicalPath != "/v1/users/{user_id}" || len(r.Segments) != 3 || r.Segments[2].Kind != "param" || r.Segments[2].Value != "user_id" {
		t.Fatalf("unexpected canonical route: %+v", r)
	}
	if len(r.Body) != 2 || r.Body[0].Required != true || r.Body[0].Constraint == nil || r.Body[0].Constraint.AST == nil || r.Body[1].Required != false {
		t.Fatalf("unexpected body schema: %+v", r.Body)
	}
	if r.Authorize == nil || !r.Authorize.Required || r.Authorize.AST == nil || r.Authorize.AST.Op != "binary" {
		t.Fatalf("unexpected authorize AST: %+v", r.Authorize)
	}
	if r.ReplayProtection == nil || !r.ReplayProtection.Enabled || !r.ReplayProtection.NonceRequired || r.ReplayProtection.Store != "distributed" {
		t.Fatalf("unexpected replay protection: %+v", r.ReplayProtection)
	}
}
