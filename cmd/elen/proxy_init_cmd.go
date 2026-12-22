package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var proxyTemplates = map[string]string{
	"rest": `module rest_proxy

backend ApiUpstream {
    origin = "https://api.example.com"
    tls = required
    connect_timeout = 3s
    request_timeout = 10s
    max_connections = 64
}

proxy RestGateway {
    listen = "127.0.0.1:8443"
    use_backend = ApiUpstream

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 1MB
        max_response_bytes = 4MB
        request_timeout = 15s
        rate_limit_rpm = 120
    }

    security_headers {
        hsts = "max-age=63072000; includeSubDomains"
        referrer_policy = "no-referrer"
        x_frame_options = "DENY"
    }

    request HealthCheck {
        id = "health_check"
        method = GET
        path = "/health"
        authentication = none
        signature = disabled
        forward_to = ApiUpstream
        cache {
            enabled = true
            ttl = 10s
            respect_etag = true
        }
    }

    request CreateOrder {
        id = "orders_create"
        method = POST
        path = "/v1/orders"
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject
        forward_to = ApiUpstream
        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            store = memory
        }
        idempotency {
            required = true
            ttl = 24h
            store = memory
        }
        body {
            sku: String
            quantity: Int where quantity > 0
        }
    }
}
`,
	"grpc": `module grpc_proxy

backend GrpcUpstream {
    origin = "https://grpc.example.com"
    tls = required
    connect_timeout = 3s
    request_timeout = 15s
    max_connections = 128
}

proxy GrpcGateway {
    listen = "127.0.0.1:8444"
    use_backend = GrpcUpstream

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 4MB
        max_response_bytes = 4MB
        request_timeout = 20s
        rate_limit_rpm = 300
    }

    request CallService {
        id = "grpc_call"
        method = POST
        path = "/pkg.Service/Call"
        content_type = "application/grpc"
        authentication = jwt
        signature = disabled
        forward_to = GrpcUpstream
        grpc {
            enabled = true
            allowed_methods = ["/pkg.Service/Call"]
            max_message_bytes = 4MB
            max_timeout = 15s
        }
    }
}
`,
	"websocket": `module ws_proxy

backend WsUpstream {
    origin = "https://ws.example.com"
    tls = required
    connect_timeout = 3s
    request_timeout = 30s
    max_connections = 128
}

proxy WsGateway {
    listen = "127.0.0.1:8445"
    use_backend = WsUpstream

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 256KB
        max_response_bytes = 256KB
        request_timeout = 30s
        rate_limit_rpm = 120
    }

    request StreamEvents {
        id = "ws_events"
        method = GET
        path = "/ws/events"
        authentication = session
        signature = disabled
        forward_to = WsUpstream
        websocket {
            enabled = true
            allowed_origins = ["https://app.example.com"]
            max_frame_bytes = 64KB
            messages_per_minute = 60
        }
    }
}
`,
	"tunnel": `module tunnel_proxy

backend InternalApp {
    origin = "http://127.0.0.1:9000"
    tls = disabled
    connect_timeout = 2s
    request_timeout = 10s
    max_connections = 64
}

proxy TunnelGateway {
    listen = "127.0.0.1:8446"
    use_backend = InternalApp

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 1MB
        max_response_bytes = 4MB
        request_timeout = 15s
        rate_limit_rpm = 240
    }

    security_headers {
        hsts = "max-age=63072000; includeSubDomains"
        referrer_policy = "no-referrer"
    }

    request ForwardApp {
        id = "tunnel_forward"
        method = GET
        path = "/app/{rest...}"
        authentication = mtls
        signature = disabled
        forward_to = InternalApp
        access {
            required = true
            require_managed_device = true
            allowed_groups = ["engineering"]
        }
    }
}
`,
}

func cmdProxyInit(args []string, stdout, stderr io.Writer, jsonMode bool) int {
	tmpl := "rest"
	outDir := "."
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--template" && i+1 < len(args):
			tmpl = strings.ToLower(strings.TrimSpace(args[i+1]))
			i++
		case strings.HasPrefix(a, "--template="):
			tmpl = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--template=")))
		case (a == "-o" || a == "--out") && i+1 < len(args):
			outDir = args[i+1]
			i++
		case strings.HasPrefix(a, "--out="):
			outDir = strings.TrimPrefix(a, "--out=")
		default:
			return emitUsageError(stderr, jsonMode, "proxy init", fmt.Sprintf("unknown flag %q", a))
		}
	}
	content, ok := proxyTemplates[tmpl]
	if !ok {
		return emitUsageError(stderr, jsonMode, "proxy init", fmt.Sprintf("unknown template %q (expected rest, grpc, websocket, or tunnel)", tmpl))
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy init", "ELEN-CLI-0021", err.Error())
	}
	target := filepath.Join(outDir, tmpl+"_proxy.elen")
	if _, err := os.Stat(target); err == nil {
		return emitCLIError(stderr, jsonMode, "proxy init", "ELEN-CLI-0022", fmt.Sprintf("refusing to overwrite existing file %s", target))
	}
	if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
		return emitCLIError(stderr, jsonMode, "proxy init", "ELEN-CLI-0021", err.Error())
	}
	if jsonMode {
		return writeJSON(stdout, map[string]any{"command": "proxy init", "template": tmpl, "file": target, "ok": true}, ExitOK)
	}
	fmt.Fprintf(stdout, "created %s proxy template at %s\n", tmpl, target)
	return ExitOK
}
