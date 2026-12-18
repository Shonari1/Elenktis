package authentication

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDistributedHTTPSessionStoreAndCookieCSRF(t *testing.T) {
	now := time.Unix(1700000000, 0)
	backing := NewSessionStore()
	backingBackend := &memHashSessionBackend{m: make(map[string]SessionRecord)}

	ts := httptest.NewServer(NewSharedSessionHandler(backingBackend, "cluster-sess-tok"))
	defer ts.Close()

	store := NewDistributedSessionStore(100, &HTTPSessionBackend{
		Endpoint: ts.URL,
		Token:    "cluster-sess-tok",
		Client:   ts.Client(),
	})

	rec := SessionRecord{
		Identity:  Identity{ID: "u-dist", Subject: "u-dist", Role: "user"},
		ExpiresAt: now.Add(10 * time.Minute),
	}
	if err := store.PutContext(t.Context(), "raw-secret-cookie", rec); err != nil {
		t.Fatalf("PutContext failed: %v", err)
	}
	if _, rawStored := backingBackend.m["raw-secret-cookie"]; rawStored {
		t.Fatal("raw session token must never be stored remotely; expected SHA-512 hash key")
	}
	if _, hashedStored := backingBackend.m[HashSessionToken("raw-secret-cookie")]; !hashedStored {
		t.Fatal("expected hashed session record in distributed backend")
	}

	got, ok, err := store.LookupContext(t.Context(), "raw-secret-cookie", now)
	if err != nil || !ok || got.Identity.Subject != "u-dist" {
		t.Fatalf("LookupContext failed: got=%+v ok=%v err=%v", got, ok, err)
	}

	auth := New(Config{
		Sessions:       store,
		AllowedOrigins: []string{"https://app.example.com"},
		NowFunc:        func() time.Time { return now },
	})

	// Cookie mutation without Origin/Referer -> rejected.
	rNoOrig := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/profile", nil)
	rNoOrig.Host = "api.example.com"
	rNoOrig.AddCookie(&http.Cookie{Name: "elenktis_session", Value: "raw-secret-cookie"})
	if _, err := auth.Authenticate(t.Context(), "session", rNoOrig); err == nil {
		t.Fatal("expected cookie mutation without Origin to fail")
	}

	// Cookie mutation with mismatched Origin -> rejected.
	rEvil := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/profile", nil)
	rEvil.Host = "api.example.com"
	rEvil.Header.Set("Origin", "https://evil.attacker")
	rEvil.AddCookie(&http.Cookie{Name: "elenktis_session", Value: "raw-secret-cookie"})
	if _, err := auth.Authenticate(t.Context(), "session", rEvil); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_AUTH_FAILED") {
		t.Fatalf("expected cross-origin cookie mutation rejection, got %v", err)
	}

	// Cookie mutation with allowed Origin -> accepted.
	rGood := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1/profile", nil)
	rGood.Host = "api.example.com"
	rGood.Header.Set("Origin", "https://app.example.com")
	rGood.AddCookie(&http.Cookie{Name: "elenktis_session", Value: "raw-secret-cookie"})
	id, err := auth.Authenticate(t.Context(), "session", rGood)
	if err != nil || !id.Authenticated || id.Subject != "u-dist" {
		t.Fatalf("expected allowed Origin cookie mutation to succeed, got id=%+v err=%v", id, err)
	}

	// Cookie GET without Origin remains allowed, and DeleteContext removes session.
	rGet := httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/profile", nil)
	rGet.AddCookie(&http.Cookie{Name: "elenktis_session", Value: "raw-secret-cookie"})
	if _, err := auth.Authenticate(t.Context(), "session", rGet); err != nil {
		t.Fatalf("expected cookie GET to succeed, got %v", err)
	}
	if err := store.DeleteContext(t.Context(), "raw-secret-cookie"); err != nil {
		t.Fatalf("DeleteContext failed: %v", err)
	}
	if _, found, _ := store.LookupContext(t.Context(), "raw-secret-cookie", now); found {
		t.Fatal("expected session removed after DeleteContext")
	}
	_ = backing
}

type memHashSessionBackend struct {
	m map[string]SessionRecord
}

func (m *memHashSessionBackend) Get(_ context.Context, h string) (SessionRecord, bool, error) {
	r, ok := m.m[h]
	return r, ok, nil
}

func (m *memHashSessionBackend) Put(_ context.Context, h string, r SessionRecord) error {
	m.m[h] = r
	return nil
}

func (m *memHashSessionBackend) Delete(_ context.Context, h string) error {
	delete(m.m, h)
	return nil
}
