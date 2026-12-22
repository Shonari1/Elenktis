package authentication

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestJWKSCacheRotationOverlap(t *testing.T) {
	k1 := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef0123456789abcdef"))
	k2 := base64.RawURLEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210fedcba9876543210"))
	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if step.Load() == 0 {
			_, _ = fmt.Fprintf(w, `{"keys":[{"kid":"k1","kty":"oct","alg":"HS512","use":"sig","k":"%s"}]}`, k1)
			return
		}
		_, _ = fmt.Fprintf(w, `{"keys":[{"kid":"k2","kty":"oct","alg":"HS512","use":"sig","k":"%s"}]}`, k2)
	}))
	defer srv.Close()

	now := time.Unix(1000, 0)
	cache := NewJWKSCache(JWKSConfig{
		URL:             srv.URL,
		GracePeriod:     10 * time.Minute,
		AllowPrivateIPs: true,
		Client:          srv.Client(),
		NowFunc:         func() time.Time { return now },
	})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("initial JWKS refresh failed: %v", err)
	}
	_, _, hmacs := cache.Snapshot()
	if _, ok := hmacs["k1"]; !ok {
		t.Fatal("expected k1 in snapshot")
	}

	step.Store(1)
	now = now.Add(time.Minute)
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("rotation JWKS refresh failed: %v", err)
	}
	_, _, hmacs = cache.Snapshot()
	if _, ok := hmacs["k1"]; !ok {
		t.Fatal("expected retired k1 to stay valid during grace period")
	}
	if _, ok := hmacs["k2"]; !ok {
		t.Fatal("expected new k2 in snapshot")
	}

	now = now.Add(15 * time.Minute)
	_, _, hmacs = cache.Snapshot()
	if _, ok := hmacs["k1"]; ok {
		t.Fatal("expected expired retired k1 to be excluded after grace period")
	}
	if _, ok := hmacs["k2"]; !ok {
		t.Fatal("expected active k2 to remain valid")
	}
}
