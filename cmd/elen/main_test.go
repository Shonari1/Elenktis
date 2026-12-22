package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/internal/version"
)

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"version"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), version.SpecVersion) {
		t.Fatalf("expected spec version in output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"version", "--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK, got %d", code)
	}
	var info version.Info
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("invalid json from version --json: %v", err)
	}
	if info.SpecVersion != version.SpecVersion {
		t.Fatalf("unexpected spec_version: %s", info.SpecVersion)
	}

	out.Reset()
	if code := Run([]string{"help", "--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK for help --json, got %d", code)
	}
	if !strings.Contains(out.String(), "proxy validate") || !strings.Contains(out.String(), `"available": true`) {
		t.Fatalf("expected full command catalog in help --json output: %s", out.String())
	}
}

func TestCLIUsageAndProxyHelpDiagnostics(t *testing.T) {
	var out, errBuf bytes.Buffer

	if code := Run([]string{"bogus"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for unknown command, got %d", code)
	}
	if !strings.Contains(errBuf.String(), "ELEN-CLI-0001") {
		t.Fatalf("expected ELEN-CLI-0001 in stderr, got %s", errBuf.String())
	}

	errBuf.Reset()
	if code := Run([]string{"init"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for missing init project arg, got %d", code)
	}

	// proxy run without --tls-cert/--tls-key or --dev-http must fail with ExitUsage.
	for _, proxyCmd := range [][]string{
		{"proxy", "run"},
		{"proxy", "run", "--json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := Run(proxyCmd, &out, &errBuf); code != ExitUsage {
			t.Fatalf("expected ExitUsage for %v, got %d (%s)", proxyCmd, code, errBuf.String())
		}
	}
	errBuf.Reset()
	if code := Run([]string{"proxy", "inspect"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for missing artifact arg, got %d", code)
	}
	var payload jsonDiagnosticOutput
	errBuf.Reset()
	if code := Run([]string{"proxy", "run", "--json"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d", code)
	}
	if err := json.Unmarshal(errBuf.Bytes(), &payload); err != nil {
		t.Fatalf("expected valid json diagnostic output: %v (%s)", err, errBuf.String())
	}
	if payload.ExitCode != ExitUsage || len(payload.Diagnostics) != 1 || payload.Diagnostics[0].Code != "ELEN-CLI-0001" {
		t.Fatalf("unexpected json diagnostic payload: %+v", payload)
	}
}

func TestCLIStage8WorkflowSmoke(t *testing.T) {
	projDir := filepath.Join(t.TempDir(), "sample_app")
	var out, errBuf bytes.Buffer

	if code := Run([]string{"init", projDir}, &out, &errBuf); code != ExitOK {
		t.Fatalf("init failed (%d): %s", code, errBuf.String())
	}
	for _, cmd := range [][]string{
		{"fmt", "--check", projDir},
		{"lint", "--strict", projDir},
		{"check", projDir},
		{"build", projDir},
		{"run", projDir},
		{"test", projDir},
		{"doc", projDir},
		{"package", "build", projDir},
	} {
		out.Reset()
		errBuf.Reset()
		if code := Run(cmd, &out, &errBuf); code != ExitOK {
			t.Fatalf("cmd %v failed (%d): stdout=%s stderr=%s", cmd, code, out.String(), errBuf.String())
		}
	}

	pkgPath := filepath.Join(projDir, "build", "sample_app-0.1.0.elpkg")
	if _, err := os.Stat(pkgPath); err != nil {
		t.Fatalf("expected package archive at %s: %v", pkgPath, err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"package", "verify", pkgPath, "--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("package verify failed (%d): %s", code, errBuf.String())
	}
}

func TestCLIStage10ProxyCommandsSmoke(t *testing.T) {
	tmp := t.TempDir()
	proxyFile := filepath.Join(tmp, "edge.elen")
	src := `module edge
import proxy

pub backend Upstream {
    origin = "https://api.internal"
    tls = required
    connect_timeout = 2s
    request_timeout = 5s
    allow_redirects = false
}

fn guard(ctx: HookContext) -> HookDecision {
    return proxy.allow()
}

pub proxy Edge {
    listen = "127.0.0.1:9000"
    use_backend = Upstream
    limits {
        max_header_bytes = 8KB
        max_body_bytes = 32KB
        max_response_bytes = 128KB
        max_concurrent_requests = 100
        request_timeout = 5s
    }
    request Ping {
        id = "edge.ping.v1"
        method = GET
        path = "/v1/ping"
        authentication = jwt
        signature = required
    }
    hook after_authentication = guard
}
`
	if err := os.WriteFile(proxyFile, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := Run([]string{"proxy", "validate", proxyFile, "--json"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("proxy validate failed (%d): %s", code, errBuf.String())
	}

	outElrp := filepath.Join(tmp, "dist", "edge.elrp")
	outMan := filepath.Join(tmp, "dist", "edge.manifest.json")
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"proxy", "build", proxyFile, "-o", outElrp, "--manifest", outMan}, &out, &errBuf); code != ExitOK {
		t.Fatalf("proxy build failed (%d): %s", code, errBuf.String())
	}
	if _, err := os.Stat(outElrp); err != nil {
		t.Fatalf("missing .elrp output: %v", err)
	}
	manRaw, err := os.ReadFile(outMan)
	if err != nil {
		t.Fatalf("missing manifest output: %v", err)
	}
	if strings.Contains(string(manRaw), "api.internal") || !strings.Contains(string(manRaw), "edge.ping.v1") {
		t.Fatalf("unexpected public manifest contents:\n%s", string(manRaw))
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"proxy", "inspect", outElrp, "--public-manifest"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("proxy inspect --public-manifest failed (%d): %s", code, errBuf.String())
	}
	if out.String() != string(manRaw) {
		t.Fatalf("inspect --public-manifest differs from built manifest file")
	}
}

func TestCLIProxyRuntimeConfigAndValidation(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "proxy_runtime.json")
	cfgJSON := `{
		"trusted_proxies": ["10.0.0.0/8", "127.0.0.1"],
		"replay_url": "https://replay.internal/v1",
		"drain_timeout": "5s",
		"circuit_breaker_failures": 4,
		"circuit_breaker_cooldown": "15s",
		"jwt": {
			"allowed_algs": ["MLDSA65"],
			"issuer": "https://auth.internal",
			"audience": "edge"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadProxyRuntimeConfig(cfgPath)
	if err != nil {
		t.Fatalf("expected valid runtime config, got %v", err)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.CircuitBreakerFailures != 4 {
		t.Fatalf("unexpected loaded runtime config: %+v", cfg)
	}
	if _, err := buildAuthenticatorFromConfig(cfg, nil, false, false); err != nil {
		t.Fatalf("expected valid authenticator from config, got %v", err)
	}
	if err := validateEndpointURL("http://replay.internal", false, "replay"); err == nil {
		t.Fatal("expected http:// replay endpoint rejected when devHTTP=false")
	}

	// Non-loopback --admin-listen without TLS fails closed with ExitUsage when --dev-http is false.
	var out, errBuf bytes.Buffer
	if code := Run([]string{"proxy", "run", "--admin-listen=0.0.0.0:9444", "--tls-cert=a", "--tls-key=b"}, &out, &errBuf); code == ExitOK {
		t.Fatal("expected failure when non-loopback admin listener lacks TLS or missing certs")
	}
}

func TestAdapterCircuitBreakerIntrospectionCacheAndAdminPrincipals(t *testing.T) {
	var hits atomic.Int64
	var failMode atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failMode.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true,"sub":"u-cached","role":"user","tenant":"t1"}`))
	}))
	defer ts.Close()

	intro := newRemoteIntrospectorWithOptions(ts.URL, "adm-sec", true, 2, time.Minute, 5*time.Second)
	id1, err := intro(context.Background(), "tok-1")
	if err != nil || id1.Subject != "u-cached" {
		t.Fatalf("first introspection failed: id=%+v err=%v", id1, err)
	}
	id2, err := intro(context.Background(), "tok-1")
	if err != nil || id2.Subject != "u-cached" || hits.Load() != 1 {
		t.Fatalf("expected cached introspection hit (hits=1), got hits=%d err=%v", hits.Load(), err)
	}

	failMode.Store(true)
	_, _ = intro(context.Background(), "tok-uncached-1")
	_, _ = intro(context.Background(), "tok-uncached-2")
	prevHits := hits.Load()
	if _, cbErr := intro(context.Background(), "tok-uncached-3"); cbErr == nil || hits.Load() != prevHits {
		t.Fatalf("expected open circuit breaker to short-circuit without hitting backend (hits=%d vs %d)", hits.Load(), prevHits)
	}

	adm := buildAdminAuthFromConfig(&proxyRuntimeConfig{
		AdminPrincipals: map[string]adminPrincipalJSON{
			"ro-tok": {ID: "auditor", Role: "admin", Permissions: []string{"policy:read"}},
		},
	}, "rw-tok")
	req := httptest.NewRequest(http.MethodGet, "/admin/policy/status", nil)
	req.Header.Set("Authorization", "Bearer ro-tok")
	gotID, err := adm.AuthenticateAdmin(req)
	if err != nil || gotID.ID != "auditor" || gotID.HasPermission("policy:activate") {
		t.Fatalf("unexpected RBAC admin identity: %+v err=%v", gotID, err)
	}
}
