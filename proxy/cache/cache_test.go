package cache

import (
	"context"
	"net/http"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
)

func TestCacheRulesETagAndEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(2, nil, func() time.Time { return now })
	spec := &blueprint.CachePolicySpec{Enabled: true, TTLNs: int64(30 * time.Second), MaxObjectBytes: 1024, RespectETag: true}

	if IsCacheableRequest(spec, http.MethodPost, "none", nil) {
		t.Fatal("POST must not be cacheable")
	}
	if IsCacheableRequest(spec, http.MethodGet, "session", nil) {
		t.Fatal("authenticated route must not be cacheable")
	}
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Elenktis-Session", "X-Api-Key", "X-Auth-Token"} {
		hdr := http.Header{h: {"secret"}}
		if IsCacheableRequest(spec, http.MethodGet, "none", hdr) {
			t.Fatalf("request with %s header must not be cacheable", h)
		}
	}
	if !IsCacheableRequest(spec, http.MethodGet, "none", nil) {
		t.Fatal("unauthenticated GET should be cacheable")
	}
	varySpec := &blueprint.CachePolicySpec{Enabled: true, VaryHeaders: []string{"Accept-Language"}}
	vk1 := BuildKey("r1", "/items", "", varySpec, http.Header{"Accept-Language": {"en", "fr"}})
	vk2 := BuildKey("r1", "/items", "", varySpec, http.Header{"Accept-Language": {"en"}})
	if vk1 == vk2 {
		t.Fatal("multi-value Vary headers must produce distinct cache keys")
	}

	ctx := context.Background()
	k1 := BuildKey("r1", "/items", "", spec, nil)
	if s.Store(ctx, k1, spec, http.StatusOK, http.Header{"Cache-Control": {"private"}}, []byte("secret")) {
		t.Fatal("private response must not be cached")
	}
	if s.Store(ctx, k1, spec, http.StatusOK, http.Header{"Set-Cookie": {"sid=1"}}, []byte("cookie")) {
		t.Fatal("Set-Cookie response must not be cached")
	}
	okHdr := make(http.Header)
	okHdr.Set("Content-Type", "application/json")
	okHdr.Set("ETag", `"v1"`)
	if !s.Store(ctx, k1, spec, http.StatusOK, okHdr, []byte(`{"ok":true}`)) {
		t.Fatal("expected public response to be cached")
	}
	hit, ok := s.Lookup(ctx, k1)
	if !ok || string(hit.Body) != `{"ok":true}` {
		t.Fatalf("expected cache hit, got ok=%v hit=%+v", ok, hit)
	}
	if !MatchETag(`W/"v1"`, hit.ETag) || MatchETag(`"v2"`, hit.ETag) {
		t.Fatal("ETag matching mismatch")
	}

	// Insert two more entries with later expiries to confirm earliest-expiry eviction.
	now = now.Add(5 * time.Second)
	k2 := BuildKey("r2", "/b", "", spec, nil)
	s.Store(ctx, k2, spec, http.StatusOK, nil, []byte("b"))
	now = now.Add(5 * time.Second)
	k3 := BuildKey("r3", "/c", "", spec, nil)
	s.Store(ctx, k3, spec, http.StatusOK, nil, []byte("c"))
	if _, ok := s.Lookup(ctx, k1); ok {
		t.Fatal("expected earliest-expiring entry k1 to be evicted")
	}
	if _, ok := s.Lookup(ctx, k3); !ok {
		t.Fatal("expected newest entry k3 to remain cached")
	}
	now = now.Add(60 * time.Second)
	if _, ok := s.Lookup(ctx, k3); ok {
		t.Fatal("expected k3 to expire")
	}
}
