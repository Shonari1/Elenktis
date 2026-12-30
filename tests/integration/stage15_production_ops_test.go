package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/listener"
	"elenktis/proxy/observability"
	"elenktis/proxy/replay"
	"elenktis/runtime/telemetry"
	elcrypto "elenktis/stdlib/crypto"
)

func TestStage15ProductionOpsLoadSharedReplayLifecycleAndDrain(t *testing.T) {
	var traceSeen atomic.Int64
	slowEntered := make(chan struct{}, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp := r.Header.Get("Traceparent"); tp != "" {
			if _, ok := telemetry.ParseTraceparent(tp); ok {
				traceSeen.Add(1)
			}
		}
		if r.URL.Query().Get("slow") == "1" {
			select {
			case slowEntered <- struct{}{}:
			default:
			}
			time.Sleep(150 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true}`))
	}))
	defer upstream.Close()

	pubPub, pubPriv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sessPub, sessPriv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	rawToken := "sess_stage15_secret_token_abc123"

	v1Raw := signELRPPublisher(t, compileProxySourceToELRP(t, "ops_v1", stage15ProxySource(upstream.URL, "/v1/orders", "orders.v1")), pubPriv)
	v2Raw := signELRPPublisher(t, compileProxySourceToELRP(t, "ops_v2", stage15ProxySource(upstream.URL, "/v2/orders", "orders.v2")), pubPriv)
	unsignedBad := compileProxySourceToELRP(t, "ops_bad", stage15ProxySource(upstream.URL, "/v9/orders", "orders.bad"))

	b1, err := artifacts.LoadBytes(v1Raw, artifacts.DefaultLoadConfig())
	if err != nil {
		t.Fatal(err)
	}

	replayDir := t.TempDir()
	kvA, err := replay.NewFileKVBackend(replayDir, 10000, nil)
	if err != nil {
		t.Fatal(err)
	}
	kvB, err := replay.NewFileKVBackend(replayDir, 10000, nil)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	obsA := observability.NewRecorder(&lockedWriter{mu: &logMu, w: &logBuf}, "stage15-salt")
	obsB := observability.NewRecorder(nil, "stage15-salt")

	sessions := authentication.NewSessionStore()
	sessions.Put(rawToken, authentication.SessionRecord{
		ExpiresAt: time.Now().Add(time.Hour),
		Identity: authentication.Identity{
			ID:            "user-stage15-alice",
			Subject:       "user-stage15-alice",
			Role:          "member",
			Authenticated: true,
			Method:        "session",
			KeyID:         "sess-k1",
			SigningKey: authentication.KeyMaterial{
				KeyID:      "sess-k1",
				Alg:        "ml-dsa-65",
				MLDSA65Pub: sessPub,
			},
		},
	})
	authCfg := authentication.Config{Sessions: sessions}

	srvA, cancelA, errChA := startServerForTest(t, listener.Config{
		Bundle:              b1,
		ListenAddr:          "127.0.0.1:0",
		DevHTTP:             true,
		AllowPrivateBackend: true,
		PublisherPubKey:     pubPub,
		Authenticator:       authentication.New(authCfg),
		ReplayStore:         &replay.DistributedStore{Backend: kvA},
		Observability:       obsA,
		AdminListenAddr:     "127.0.0.1:0",
		AdminAuth:           lifecycle.SingleTokenAdmin("admin-ops-secret-99", "sre-lead"),
		DrainTimeout:        3 * time.Second,
	})
	defer cancelA()

	srvB, cancelB, errChB := startServerForTest(t, listener.Config{
		Bundle:              b1,
		ListenAddr:          "127.0.0.1:0",
		DevHTTP:             true,
		AllowPrivateBackend: true,
		PublisherPubKey:     pubPub,
		Authenticator:       authentication.New(authCfg),
		ReplayStore:         &replay.DistributedStore{Backend: kvB},
		Observability:       obsB,
		AdminListenAddr:     "127.0.0.1:0",
		AdminAuth:           lifecycle.SingleTokenAdmin("admin-ops-secret-99", "sre-lead"),
	})
	defer cancelB()

	client := &http.Client{Timeout: 3 * time.Second}

	// 1. Public listener must NOT expose /metrics or /admin/*; Admin listener enforces auth.
	pubMetricsResp, err := client.Get("http://" + srvA.Addr() + "/metrics")
	if err != nil || pubMetricsResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected public /metrics 404, got err=%v resp=%v", err, pubMetricsResp)
	}
	_ = pubMetricsResp.Body.Close()

	unauthAdmin, err := client.Post("http://"+srvA.AdminAddr()+"/admin/policy/activate", "application/octet-stream", bytes.NewReader(v2Raw))
	if err != nil || unauthAdmin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated admin endpoint, got err=%v resp=%v", err, unauthAdmin)
	}
	_ = unauthAdmin.Body.Close()

	readyResp, err := client.Get("http://" + srvA.AdminAddr() + "/readyz")
	if err != nil || readyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz 200, got err=%v resp=%v", err, readyResp)
	}
	_ = readyResp.Body.Close()

	// 2. Concurrent -race load/soak through Proxy A with W3C traceparent and secret scrubbing check.
	const workers = 8
	const perWorker = 5
	var okCount atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			c := &http.Client{Timeout: 3 * time.Second}
			for j := 0; j < perWorker; j++ {
				body := []byte(fmt.Sprintf(`{"sku":"item-%d-%d"}`, wid, j))
				req, _ := http.NewRequest(http.MethodPost, "http://"+srvA.Addr()+"/v1/orders", bytes.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+rawToken)
				req.Header.Set("Cookie", "session=sensitive_cookie_val")
				req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
				signHookTestRequest(t, req, body, "orders.v1", "sess-k1", sessPriv)
				if resp, rErr := c.Do(req); rErr == nil {
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						okCount.Add(1)
					}
				}
			}
		}(w)
	}
	wg.Wait()
	if okCount.Load() != workers*perWorker || traceSeen.Load() < okCount.Load() {
		t.Fatalf("load test expected %d 200 OK + traces, got ok=%d traceSeen=%d", workers*perWorker, okCount.Load(), traceSeen.Load())
	}

	logMu.Lock()
	rawLogs := logBuf.String()
	logMu.Unlock()
	for _, secret := range []string{rawToken, "sensitive_cookie_val", "user-stage15-alice"} {
		if strings.Contains(rawLogs, secret) {
			t.Fatalf("proxy telemetry logs leaked secret %q!", secret)
		}
	}

	// 3. Cross-instance shared replay detection: exact wire request sent to Proxy A, replayed byte-for-byte on Proxy B -> 409!
	fixedBody := []byte(`{"sku":"shared-replay-1"}`)
	dialTo := func(addr string) *http.Client {
		return &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
				},
			},
		}
	}
	reqSharedA, _ := http.NewRequest(http.MethodPost, "http://api.orders.internal/v1/orders", bytes.NewReader(fixedBody))
	reqSharedA.Header.Set("Authorization", "Bearer "+rawToken)
	signHookTestRequest(t, reqSharedA, fixedBody, "orders.v1", "sess-k1", sessPriv)
	reqSharedB := reqSharedA.Clone(context.Background())
	reqSharedB.Body = io.NopCloser(bytes.NewReader(fixedBody))

	respSharedA, err := dialTo(srvA.Addr()).Do(reqSharedA)
	if err != nil || respSharedA.StatusCode != http.StatusOK {
		t.Fatalf("expected shared replay first call 200 on Proxy A, got err=%v resp=%v", err, respSharedA)
	}
	_ = respSharedA.Body.Close()

	respSharedB, err := dialTo(srvB.Addr()).Do(reqSharedB)
	if err != nil || respSharedB.StatusCode != http.StatusConflict {
		t.Fatalf("expected shared replay rejection 409 on Proxy B, got err=%v resp=%v", err, respSharedB)
	}
	_ = respSharedB.Body.Close()

	// 4. Atomic policy lifecycle via isolated admin listener: bad unsigned rejected (v1 active), signed v2 swapped, rollback to v1!
	reqBad, _ := http.NewRequest(http.MethodPost, "http://"+srvA.AdminAddr()+"/admin/policy/activate", bytes.NewReader(unsignedBad))
	reqBad.Header.Set("Authorization", "Bearer admin-ops-secret-99")
	respBad, err := client.Do(reqBad)
	if err != nil || respBad.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 rejecting unsigned policy, got err=%v resp=%v", err, respBad)
	}
	_ = respBad.Body.Close()

	reqV2Act, _ := http.NewRequest(http.MethodPost, "http://"+srvA.AdminAddr()+"/admin/policy/activate", bytes.NewReader(v2Raw))
	reqV2Act.Header.Set("Authorization", "Bearer admin-ops-secret-99")
	respV2Act, err := client.Do(reqV2Act)
	if err != nil || respV2Act.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 activating signed v2, got err=%v resp=%v", err, respV2Act)
	}
	_ = respV2Act.Body.Close()

	v2Body := []byte(`{"sku":"v2-sku"}`)
	reqV2Call, _ := http.NewRequest(http.MethodPost, "http://"+srvA.Addr()+"/v2/orders", bytes.NewReader(v2Body))
	reqV2Call.Header.Set("Authorization", "Bearer "+rawToken)
	signHookTestRequest(t, reqV2Call, v2Body, "orders.v2", "sess-k1", sessPriv)
	respV2Call, err := client.Do(reqV2Call)
	if err != nil || respV2Call.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 calling newly activated /v2/orders, got err=%v resp=%v", err, respV2Call)
	}
	_ = respV2Call.Body.Close()

	reqRB, _ := http.NewRequest(http.MethodPost, "http://"+srvA.AdminAddr()+"/admin/policy/rollback", nil)
	reqRB.Header.Set("Authorization", "Bearer admin-ops-secret-99")
	respRB, err := client.Do(reqRB)
	if err != nil || respRB.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 rollback, got err=%v resp=%v", err, respRB)
	}
	_ = respRB.Body.Close()

	// 5. Scrape Prometheus /metrics and verify Stage 12 counters & histograms populated.
	mResp, err := client.Get("http://" + srvA.AdminAddr() + "/metrics")
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("failed scraping /metrics: err=%v resp=%v", err, mResp)
	}
	mBytes, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	mText := string(mBytes)
	for _, want := range []string{
		"elenktis_proxy_requests_accepted_total",
		"elenktis_proxy_hook_fuel_total",
		"elenktis_proxy_policy_reload_success_total 1",
		"elenktis_proxy_policy_reload_failure_total 1",
		"elenktis_proxy_policy_rollback_total 1",
		"elenktis_proxy_route_duration_ms_count",
		"elenktis_proxy_upstream_duration_ms_count",
	} {
		if !strings.Contains(mText, want) {
			t.Fatalf("missing metric %q in /metrics:\n%s", want, mText)
		}
	}

	// 6. Replay store outage on Proxy B -> Proxy B returns 503 AND Proxy B /readyz flips fail-closed 503.
	kvB.Close()
	readyOutResp, err := client.Get("http://" + srvB.AdminAddr() + "/readyz")
	if err != nil || readyOutResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected Proxy B /readyz 503 on shared replay outage, got err=%v resp=%v", err, readyOutResp)
	}
	_ = readyOutResp.Body.Close()

	outBody := []byte(`{"sku":"outage-1"}`)
	reqOutB, _ := http.NewRequest(http.MethodPost, "http://"+srvB.Addr()+"/v1/orders", bytes.NewReader(outBody))
	reqOutB.Header.Set("Authorization", "Bearer "+rawToken)
	signHookTestRequest(t, reqOutB, outBody, "orders.v1", "sess-k1", sessPriv)
	respOutB, err := client.Do(reqOutB)
	if err != nil || respOutB.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected fail-closed 503 on Proxy B during replay store outage, got err=%v resp=%v", err, respOutB)
	}
	_ = respOutB.Body.Close()

	// 7. Graceful shutdown drain on Proxy A: keep one slow request in-flight while cancelling ctx!
	slowDone := make(chan int, 1)
	go func() {
		sb := []byte(`{"sku":"drain-slow"}`)
		sr, _ := http.NewRequest(http.MethodPost, "http://"+srvA.Addr()+"/v1/orders?slow=1", bytes.NewReader(sb))
		sr.Header.Set("Authorization", "Bearer "+rawToken)
		signHookTestRequest(t, sr, sb, "orders.v1", "sess-k1", sessPriv)
		srResp, srErr := (&http.Client{Timeout: 3 * time.Second}).Do(sr)
		if srErr != nil {
			slowDone <- 0
			return
		}
		_ = srResp.Body.Close()
		slowDone <- srResp.StatusCode
	}()
	select {
	case <-slowEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("slow request did not reach upstream in time")
	}
	cancelA()
	if code := <-slowDone; code != http.StatusOK {
		t.Fatalf("expected in-flight slow request to drain cleanly with 200, got %d", code)
	}
	if err := <-errChA; err != nil {
		t.Fatalf("Proxy A Start returned error on graceful shutdown: %v", err)
	}
	cancelB()
	<-errChB
}
