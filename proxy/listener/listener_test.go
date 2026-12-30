package listener

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/normalize"
	"elenktis/proxy/signatures"
	elcrypto "elenktis/stdlib/crypto"
)

type staticResourceLoader struct{}

func (staticResourceLoader) LoadResource(_ context.Context, _ *blueprint.CompiledRoute, _ *authentication.Identity, params map[string]string) (map[string]any, error) {
	if params["id"] == "forbidden-doc" {
		return map[string]any{"owner_id": "someone-else"}, nil
	}
	return map[string]any{"owner_id": "usr_alice"}, nil
}

func TestListenerEndToEndSecurityPipelineZeroBackendHitsOnReject(t *testing.T) {
	var backendHits atomic.Int64
	backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"saved":true}`))
	}))
	defer backendSrv.Close()

	bundle := buildTestBundle(t, backendSrv.URL, "disabled", "session")
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sessions := authentication.NewSessionStore()
	sessions.Put("tok-alice", authentication.SessionRecord{
		Identity: authentication.Identity{
			ID:         "usr_alice",
			Subject:    "usr_alice",
			SigningKey: authentication.KeyMaterial{KeyID: "k-alice", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
		ExpiresAt: time.Now().Add(10 * time.Minute),
	})

	var mu sync.Mutex
	var events []AuditEvent
	srv, err := NewServer(Config{
		Bundle:                 bundle,
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		Authenticator:          authentication.New(authentication.Config{Sessions: sessions}),
		ResourceLoader:         staticResourceLoader{},
		AuditLogger: func(ev AuditEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	edge := httptest.NewServer(srv.Handler())
	defer edge.Close()

	makeSignedReq := func(path, bodyStr, tok, nonce string) *http.Request {
		body := []byte(bodyStr)
		req, _ := http.NewRequest(http.MethodPost, edge.URL+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		_ = signatures.SignHTTPRequest(req, body, "docs.update.v1", nonce, "k-alice", "ml-dsa-65", priv, nil, time.Now(), 30*time.Second)
		return req
	}

	// 1. Unauthenticated -> 401 (0 backend hits).
	resp, err := edge.Client().Do(makeSignedReq("/v1/docs/doc1", `{"title":"Hello"}`, "", "n1"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || backendHits.Load() != 0 {
		t.Fatalf("expected 401 and 0 backend hits, got status=%d hits=%d", resp.StatusCode, backendHits.Load())
	}

	// 2. Unknown field -> 422 (0 backend hits).
	resp, err = edge.Client().Do(makeSignedReq("/v1/docs/doc1", `{"title":"Hello","extra":1}`, "tok-alice", "n2"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity || backendHits.Load() != 0 {
		t.Fatalf("expected 422 and 0 backend hits, got status=%d hits=%d", resp.StatusCode, backendHits.Load())
	}

	// 3. Constraint violation (length < 3) -> 422 (0 backend hits).
	resp, err = edge.Client().Do(makeSignedReq("/v1/docs/doc1", `{"title":"Hi"}`, "tok-alice", "n2b"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity || backendHits.Load() != 0 {
		t.Fatalf("expected 422 on constraint violation, got status=%d hits=%d", resp.StatusCode, backendHits.Load())
	}

	// 4. Authorization ownership failure -> 403 (0 backend hits).
	resp, err = edge.Client().Do(makeSignedReq("/v1/docs/forbidden-doc", `{"title":"Hello"}`, "tok-alice", "n3"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || backendHits.Load() != 0 {
		t.Fatalf("expected 403 and 0 backend hits, got status=%d hits=%d", resp.StatusCode, backendHits.Load())
	}

	// 5. Valid signed, authenticated, schema-valid, authorized request -> 200 (1 backend hit).
	resp, err = edge.Client().Do(makeSignedReq("/v1/docs/doc1", `{"title":"Hello"}`, "tok-alice", "n-valid"))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || backendHits.Load() != 1 || out["saved"] != true {
		t.Fatalf("expected 200 and 1 backend hit, got status=%d hits=%d out=%+v", resp.StatusCode, backendHits.Load(), out)
	}

	// 6. Exact replay of n-valid -> 409 Conflict (backend hits still 1).
	resp, err = edge.Client().Do(makeSignedReq("/v1/docs/doc1", `{"title":"Hello"}`, "tok-alice", "n-valid"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict || backendHits.Load() != 1 {
		t.Fatalf("expected 409 replay rejection and 1 total hit, got status=%d hits=%d", resp.StatusCode, backendHits.Load())
	}

	mu.Lock()
	rawAudit, _ := json.Marshal(events)
	mu.Unlock()
	if strings.Contains(string(rawAudit), "tok-alice") || len(events) < 6 {
		t.Fatalf("unexpected or leaking audit events: %s", string(rawAudit))
	}
}

func TestListenerTLSStartAndGracefulShutdown(t *testing.T) {
	// Reject non-DevHTTP without TLSConfig.
	bundle := buildTestBundle(t, "http://127.0.0.1:9", "disabled", "session")
	if _, err := NewServer(Config{Bundle: bundle, AllowPrivateBackend: true}); err == nil {
		t.Fatal("expected error when DevHTTP=false and TLSConfig==nil")
	}

	// Borrow self-signed certificate from httptest.NewTLSServer for TLS listener test.
	certSrv := httptest.NewTLSServer(http.NewServeMux())
	defer certSrv.Close()

	// Production server (DevHTTP=false) without PublisherPubKey and without AllowUnsignedArtifacts must fail closed.
	if _, err := NewServer(Config{
		Bundle:              bundle,
		ListenAddr:          "127.0.0.1:0",
		AllowPrivateBackend: true,
		TLSConfig:           &tls.Config{Certificates: certSrv.TLS.Certificates},
	}); err == nil {
		t.Fatal("expected production NewServer to reject missing PublisherPubKey")
	}

	// Plaintext DevHTTP alone must NOT disable artifact publisher verification.
	if _, err := NewServer(Config{
		Bundle:              bundle,
		ListenAddr:          "127.0.0.1:0",
		DevHTTP:             true,
		AllowPrivateBackend: true,
	}); err == nil {
		t.Fatal("expected DevHTTP without PublisherPubKey or AllowUnsignedArtifacts to fail closed")
	}

	// Plaintext DevHTTP on non-loopback address must be rejected unless AllowInsecurePublicHTTP=true.
	if _, err := NewServer(Config{
		Bundle:                 bundle,
		ListenAddr:             "0.0.0.0:8080",
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
	}); err == nil {
		t.Fatal("expected DevHTTP plaintext on 0.0.0.0 to be rejected")
	}

	// Non-loopback admin listener without TLS must be rejected even in DevHTTP mode.
	if _, err := NewServer(Config{
		Bundle:                 bundle,
		ListenAddr:             "127.0.0.1:0",
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		AdminListenAddr:        "0.0.0.0:9090",
	}); err == nil {
		t.Fatal("expected non-loopback admin listener without TLS to be rejected even in DevHTTP")
	}

	srv, err := NewServer(Config{
		Bundle:                 bundle,
		ListenAddr:             "127.0.0.1:0",
		AllowPrivateBackend:    true,
		AllowUnsignedArtifacts: true,
		TLSConfig: &tls.Config{
			Certificates: certSrv.TLS.Certificates,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start(ctx)
	}()

	var addr string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got := srv.Addr()
		if got != "" && !strings.HasSuffix(got, ":0") {
			addr = got
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "" {
		cancel()
		t.Fatal("listener failed to bind port within deadline")
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 2 * time.Second,
	}
	resp, err := client.Get("https://" + addr + "/unknown-route")
	if err != nil {
		cancel()
		t.Fatalf("TLS request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		cancel()
		t.Fatalf("expected 404 over TLS for unknown route, got %d", resp.StatusCode)
	}

	// Legacy TLS 1.2 client must be rejected (TLS 1.3 + X25519MLKEM768 enforced).
	legacyClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12},
		},
		Timeout: 2 * time.Second,
	}
	if _, legacyErr := legacyClient.Get("https://" + addr + "/unknown-route"); legacyErr == nil {
		cancel()
		t.Fatal("expected TLS 1.2 client to be rejected by TLS 1.3 listener")
	}

	cancel()
	select {
	case sErr := <-errCh:
		if sErr != nil {
			t.Fatalf("expected graceful shutdown nil error, got %v", sErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not shut down cleanly after context cancellation")
	}
}

func TestBuildForwardQueryAndSSEPassthrough(t *testing.T) {
	norm := &normalize.NormalizedRequest{
		QueryParams: map[string][]string{
			"role": {"user", "admin"},
		},
	}
	qFirst := buildForwardQuery(blueprint.RequestSpec{UnknownFields: "ignore", DuplicateFields: "first"}, norm)
	if qFirst != "role=user" {
		t.Fatalf("expected first duplicate deduplication, got %q", qFirst)
	}
	qLast := buildForwardQuery(blueprint.RequestSpec{UnknownFields: "ignore", DuplicateFields: "last"}, norm)
	if qLast != "role=admin" {
		t.Fatalf("expected last duplicate deduplication, got %q", qLast)
	}

	sseBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: live-ok\n\n"))
	}))
	defer sseBackend.Close()

	bundle := buildTestBundle(t, sseBackend.URL, "disabled", "none")
	bundle.Manifest.Proxies[0].Requests[0].Method = http.MethodGet
	bundle.Manifest.Proxies[0].Requests[0].Path = "/v1/events"
	bundle.Manifest.Proxies[0].Requests[0].CanonicalPath = "/v1/events"
	bundle.Manifest.Proxies[0].Requests[0].Segments = []blueprint.RouteSegment{
		{Kind: "literal", Value: "v1"},
		{Kind: "literal", Value: "events"},
	}
	bundle.Manifest.Proxies[0].Requests[0].Authentication = "none"
	bundle.Manifest.Proxies[0].Requests[0].Signature = "disabled"
	bundle.Manifest.Proxies[0].Requests[0].ContentType = ""
	bundle.Manifest.Proxies[0].Requests[0].Authorize = nil
	bundle.Manifest.Proxies[0].Requests[0].Body = nil
	bundle.Manifest.Proxies[0].Requests[0].ReplayProtection = nil
	reg, err := blueprint.NewRegistry(bundle.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Registry = reg

	srv, err := NewServer(Config{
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

	req, _ := http.NewRequest(http.MethodGet, edge.URL+"/v1/events", nil)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := edge.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "data: live-ok") {
		t.Fatalf("expected SSE passthrough, got code=%d body=%q", resp.StatusCode, string(bodyBytes))
	}
}
