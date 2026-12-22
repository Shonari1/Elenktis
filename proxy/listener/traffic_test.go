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
		"X-Legacy":      {"val1"},
		"X-Remove-Me":   {"drop"},
		"Authorization": {"Bearer secret"},
	}
	spec := &blueprint.RewriteSpec{
		StripPrefix:      "/api/v1",
		AddHeaders:       map[string]string{"X-Env": "prod", "Host": "evil.example"},
		StripHeaders:     []string{"X-Remove-Me", "Authorization"},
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
	if hdrs.Get("X-Remove-Me") != "" || hdrs.Get("Host") != "" {
		t.Fatalf("unsafe/stripped headers leaked: %+v", hdrs)
	}
	if hdrs.Get("Authorization") != "Bearer secret" {
		t.Fatal("protected Authorization header must not be stripped by rewrite")
	}
}

func TestMirrorPoolReadOnlyAndStripsCreds(t *testing.T) {
	var hits atomic.Int32
	var sawAuth, sawCookie, sawMirror string
	done := make(chan struct{}, 1)
	staging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawCookie = r.Header.Get("Cookie")
		sawMirror = r.Header.Get("X-Elenktis-Mirror")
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
	hdrs := http.Header{"Authorization": {"Bearer secret"}, "Cookie": {"sid=123"}, "X-Trace": {"ok"}}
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
	if hits.Load() != 1 || sawAuth != "" || sawCookie != "" || sawMirror != "true" {
		t.Fatalf("unexpected mirror headers: hits=%d auth=%q cookie=%q mirror=%q", hits.Load(), sawAuth, sawCookie, sawMirror)
	}
}
