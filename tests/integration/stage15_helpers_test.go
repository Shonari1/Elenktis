package integration

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"elenktis/proxy/listener"
	elcrypto "elenktis/stdlib/crypto"
)

func signELRPPublisher(t *testing.T, raw []byte, priv []byte) []byte {
	t.Helper()
	if len(raw) < 68 {
		t.Fatalf("elrp artifact too short")
	}
	payloadEnd := len(raw) - 4
	if sigLen := binary.BigEndian.Uint32(raw[payloadEnd:]); sigLen != 0 {
		payloadEnd -= int(sigLen)
	}
	digest := raw[payloadEnd-64 : payloadEnd]
	sig, err := elcrypto.MLDSA65Sign(priv, digest)
	if err != nil {
		t.Fatalf("MLDSA65Sign: %v", err)
	}
	out := append([]byte(nil), raw[:payloadEnd]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sig)))
	return append(out, sig...)
}

func startServerForTest(t *testing.T, cfg listener.Config) (*listener.Server, context.CancelFunc, <-chan error) {
	t.Helper()
	srv, err := listener.NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()
	cli := &http.Client{Timeout: 200 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c, dialErr := net.DialTimeout("tcp", srv.Addr(), 100*time.Millisecond); dialErr == nil {
			_ = c.Close()
			if cfg.AdminListenAddr == "" {
				break
			}
			if resp, rErr := cli.Get("http://" + srv.AdminAddr() + "/livez"); rErr == nil {
				_ = resp.Body.Close()
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	return srv, cancel, errCh
}

func stage15ProxySource(origin, routePath, routeID string) string {
	return fmt.Sprintf(`module stage15_ops
import proxy

pub backend OrdersBackend {
    origin = %q
    tls = disabled
    connect_timeout = 2s
    request_timeout = 5s
    max_connections = 64
    allow_redirects = false
}

fn check_hook(ctx: HookContext, payload: ValidatedBody) -> HookDecision {
    return proxy.allow()
}

pub proxy OpsGateway {
    listen = "127.0.0.1:9001"
    use_backend = OrdersBackend

    limits {
        max_header_bytes = 16KB
        max_body_bytes = 16KB
        max_response_bytes = 16KB
        max_concurrent_requests = 64
        max_tasks_per_request = 4
        max_hook_fuel = 50000
        max_hook_memory = 1MB
        request_timeout = 5s
        queue_capacity = 32
        max_json_depth = 16
        max_array_items = 64
        rate_limit_rpm = 6000
    }

    hook after_schema_validation = check_hook

    request SubmitOrder {
        id = %q
        method = POST
        path = %q
        content_type = "application/json"
        authentication = session
        signature = required
        unknown_fields = reject
        duplicate_fields = reject

        query {
            slow: String?
        }

        body {
            sku: String where length(sku) >= 2 && length(sku) <= 32
        }

        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = distributed
        }
    }
}
`, origin, routeID, routePath)
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
