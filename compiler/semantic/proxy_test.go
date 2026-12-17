package semantic

import (
	"testing"
)

func TestSemanticProxyValidFullConfig(t *testing.T) {
	src := `module ok_proxy

pub backend LocalApi {
    origin = "http://127.0.0.1:8080"
    tls = disabled
    connect_timeout = 1s
    request_timeout = 5s
    allow_redirects = false
}

pub proxy Edge {
    listen = "127.0.0.1:9090"
    use_backend = LocalApi

    limits {
        max_header_bytes = 8KB
        max_body_bytes = 32KB
        max_response_bytes = 128KB
        max_concurrent_requests = 100
        request_timeout = 5s
    }

    request GetUser {
        id = "users.get.v1"
        method = GET
        path = "/v1/users/{id}"
        authentication = jwt
        signature = required
        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 30s
            clock_skew = 5s
            store = memory
        }
        authorize {
            subject.authenticated && subject.id == resource.owner_id
        }
    }

    request ListAudit {
        id = "audit.list.v1"
        method = GET
        path = "/v1/users/profile/audit"
        authentication = jwt
        signature = disabled
    }
}
`
	bag := checkSemantic(t, src)
	if bag.HasErrors() {
		t.Fatalf("expected valid proxy config, got errors: %+v", bag.Diagnostics())
	}
}

func TestSemanticProxyRejectsUnsafeAndAmbiguousConfigs(t *testing.T) {
	cases := []struct {
		name string
		src  string
		code string
	}{
		{
			name: "plaintext http with tls required",
			src: `module m
backend B {
    origin = "http://api.example.com"
    tls = required
    connect_timeout = 1s
}`,
			code: "ELEN-PRX-0003",
		},
		{
			name: "https with tls disabled",
			src: `module m
backend B {
    origin = "https://api.example.com"
    tls = disabled
    connect_timeout = 1s
}`,
			code: "ELEN-PRX-0003",
		},
		{
			name: "allow redirects enabled",
			src: `module m
backend B {
    origin = "https://api.example.com"
    connect_timeout = 1s
    allow_redirects = true
}`,
			code: "ELEN-PRX-0003",
		},
		{
			name: "missing backend timeout",
			src: `module m
backend B {
    origin = "https://api.example.com"
}`,
			code: "ELEN-PRX-0004",
		},
		{
			name: "missing proxy listen",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    use_backend = B
    limits { max_body_bytes = 4KB }
}`,
			code: "ELEN-PRX-0005",
		},
		{
			name: "missing proxy limits",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
}`,
			code: "ELEN-PRX-0006",
		},
		{
			name: "duplicate request id across proxies",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P1 {
    listen = "0.0.0.0:8081"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 { id = "same.id"; method = GET; path = "/a" }
}
proxy P2 {
    listen = "0.0.0.0:8082"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R2 { id = "same.id"; method = GET; path = "/b" }
}`,
			code: "ELEN-PRX-0007",
		},
		{
			name: "ambiguous parameter specificity tie",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 { id = "r1"; method = GET; path = "/users/{id}/posts" }
    request R2 { id = "r2"; method = GET; path = "/users/feed/{slug}" }
}`,
			code: "ELEN-PRX-0010",
		},
		{
			name: "ambiguous wildcard overlap",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 { id = "r1"; method = GET; path = "/files/{rest...}" }
    request R2 { id = "r2"; method = GET; path = "/files/public/logo" }
}`,
			code: "ELEN-PRX-0010",
		},
		{
			name: "duplicate_fields last rejected",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 { id = "r1"; method = POST; path = "/p"; duplicate_fields = last }
}`,
			code: "ELEN-PRX-0012",
		},
		{
			name: "signature required without auth",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 { id = "r1"; method = POST; path = "/p"; authentication = none; signature = required }
}`,
			code: "ELEN-PRX-0012",
		},
		{
			name: "signature required with replay disabled",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 {
        id = "r1"
        method = POST
        path = "/p"
        authentication = jwt
        signature = required
        replay_protection { enabled = false }
    }
}`,
			code: "ELEN-PRX-0012",
		},
		{
			name: "body schema without content_type",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 {
        id = "r1"
        method = POST
        path = "/p"
        body { name: String }
    }
}`,
			code: "ELEN-PRX-0011",
		},
		{
			name: "replay clock_skew >= max_age",
			src: `module m
backend B { origin = "https://api.example.com"; connect_timeout = 1s }
proxy P {
    listen = "0.0.0.0:8080"
    use_backend = B
    limits { max_body_bytes = 4KB }
    request R1 {
        id = "r1"
        method = POST
        path = "/p"
        replay_protection { enabled = true; max_age = 10s; clock_skew = 10s }
    }
}`,
			code: "ELEN-PRX-0013",
		},
	}

	for _, tc := range cases {
		bag := checkSemantic(t, tc.src)
		if !bag.HasErrors() {
			t.Fatalf("%s: expected error %s, got none", tc.name, tc.code)
		}
		found := false
		for _, d := range bag.Diagnostics() {
			if d.Code == tc.code {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s: expected code %s, got %+v", tc.name, tc.code, bag.Diagnostics())
		}
	}
}
