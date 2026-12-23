package listener

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestApplyRewrite(t *testing.T) {
	hdrs := http.Header{
		"X-Legacy":            {"val1"},
		"X-Remove-Me":         {"drop"},
		"Authorization":       {"Bearer secret"},
		"Proxy-Authorization": {"Basic secret"},
		"Signature":           {"sig1=:abc:"},
		"X-Api-Key":           {"key-123"},
	}
	spec := &blueprint.RewriteSpec{
		StripPrefix:      "/api/v1",
		AddHeaders:       map[string]string{"X-Env": "prod", "Host": "evil.example", "Proxy-Authorization": "Basic spoof", "X-Bad": "a\x00b", "X-Elenktis-Nonce": "fixed"},
		StripHeaders:     []string{"X-Remove-Me", "Authorization", "Proxy-Authorization", "Signature", "X-Api-Key"},
		RenameHeaders:    map[string]string{"X-Legacy": "X-Modern"},
		AllowQueryParams: []string{"page"},
	}
	gotPath, gotQuery := ApplyRewrite(spec, "/api/v1/orders", "page=2&debug=1", hdrs)
	if gotPath != "/orders" {
		t.Fatalf("expected /orders, got %q", gotPath)
	}
	if gotQuery != "page=2" {
		t.Fatalf("expected page=2, got %q", gotQuery)
	}
	if hdrs.Get("X-Env") != "prod" || hdrs.Get("X-Modern") != "val1" {
		t.Fatalf("expected rewritten headers, got %+v", hdrs)
	}
	if hdrs.Get("X-Remove-Me") != "" || hdrs.Get("Host") != "" || hdrs.Get("X-Bad") != "" || hdrs.Get("X-Elenktis-Nonce") != "" {
		t.Fatalf("unsafe/stripped headers leaked: %+v", hdrs)
	}
	if hdrs.Get("Authorization") != "Bearer secret" || hdrs.Get("Proxy-Authorization") != "Basic secret" || hdrs.Get("Signature") != "sig1=:abc:" || hdrs.Get("X-Api-Key") != "key-123" {
		t.Fatalf("protected headers must not be stripped or overwritten by rewrite: %+v", hdrs)
	}
}

func TestMirrorPoolReadOnlyAndStripsCreds(t *testing.T) {
	var hits atomic.Int32
	var leaked []string
	var sawMirror, sawTrace string
	done := make(chan struct{}, 1)
	staging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Auth-Token", "X-Elenktis-Session", "X-Elenktis-Nonce", "Signature", "Signature-Input", "X-Forwarded-For"} {
			if r.Header.Get(h) != "" {
				leaked = append(leaked, h)
			}
		}
		sawMirror = r.Header.Get("X-Elenktis-Mirror")
		sawTrace = r.Header.Get("X-Trace")
		hits.Add(1)
		select {
		case done <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer staging.Close()

	mp := NewMirrorPool(true)
	defer mp.Close()
	spec := &blueprint.MirrorPolicySpec{
		Enabled:           true,
		Target:            staging.URL,
		SamplePercent:     100,
		TimeoutNs:         int64(2 * time.Second),
		InsecureAllowHTTP: true,
	}
	hdrs := http.Header{
		"Authorization":       {"Bearer secret"},
		"Proxy-Authorization": {"Basic secret"},
		"Cookie":              {"sid=123"},
		"X-Api-Key":           {"api-secret"},
		"X-Auth-Token":        {"tok-secret"},
		"X-Elenktis-Session":  {"sess-secret"},
		"X-Elenktis-Nonce":    {"nonce-1"},
		"Signature":           {"sig1=:xyz:"},
		"Signature-Input":     {"sig1=()"},
		"X-Forwarded-For":     {"203.0.113.9"},
		"X-Trace":             {"ok"},
	}
	if mp.Enqueue(spec, http.MethodPost, "/orders", "", hdrs) {
		t.Fatal("POST must never be mirrored")
	}
	if !mp.Enqueue(spec, http.MethodGet, "/orders", "a=1", hdrs) {
		t.Fatal("expected GET to enqueue for mirroring")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mirrored request")
	}
	if hits.Load() != 1 || len(leaked) > 0 || sawMirror != "true" || sawTrace != "ok" {
		t.Fatalf("unexpected mirror result: hits=%d leaked=%v mirror=%q trace=%q", hits.Load(), leaked, sawMirror, sawTrace)
	}
}
