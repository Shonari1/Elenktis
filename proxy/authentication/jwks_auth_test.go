package authentication

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	elcrypto "elenktis/stdlib/crypto"
)

func signMLDSA65JWT(t *testing.T, alg, kid string, priv []byte, sub, iss, aud string, exp int64) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{"sub": sub, "iss": iss, "aud": aud, "exp": exp})
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sig, err := elcrypto.MLDSA65Sign(priv, []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestAuthenticatorLiveJWKSRotationMLDSA65(t *testing.T) {
	pub1, priv1, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}

	var step atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if step.Load() == 0 {
			_, _ = fmt.Fprintf(w, `{"keys":[{"kid":"pq-k1","kty":"AKP","alg":"ML-DSA-65","use":"sig","x":"%s"}]}`, base64.RawURLEncoding.EncodeToString(pub1))
			return
		}
		_, _ = fmt.Fprintf(w, `{"keys":[{"kid":"pq-k2","kty":"AKP","alg":"ML-DSA-65","use":"sig","x":"%s"}]}`, base64.RawURLEncoding.EncodeToString(pub2))
	}))
	defer srv.Close()

	now := time.Unix(2000, 0)
	cache := NewJWKSCache(JWKSConfig{
		URL:             srv.URL,
		GracePeriod:     10 * time.Minute,
		AllowPrivateIPs: true,
		Client:          srv.Client(),
		NowFunc:         func() time.Time { return now },
	})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh failed: %v", err)
	}

	auth := New(Config{
		JWKS: cache,
		JWT: &JWTConfig{
			AllowedAlgs: map[string]bool{"ML-DSA-65": true},
			Issuer:      "https://idp.example",
			Audience:    "edge",
		},
		NowFunc: func() time.Time { return now },
	})

	reqWithTok := func(tok string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://edge.example/v1/orders", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}

	tok1 := signMLDSA65JWT(t, "ML-DSA-65", "pq-k1", priv1, "alice", "https://idp.example", "edge", now.Add(time.Hour).Unix())
	id, err := auth.Authenticate(context.Background(), "jwt", reqWithTok(tok1))
	if err != nil || id.Subject != "alice" {
		t.Fatalf("expected active pq-k1 token to authenticate, got id=%+v err=%v", id, err)
	}

	// Rotate JWKS to pq-k2; both pq-k1 (grace period) and pq-k2 must verify.
	step.Store(1)
	now = now.Add(time.Minute)
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatalf("rotation refresh failed: %v", err)
	}
	if _, err := auth.Authenticate(context.Background(), "jwt", reqWithTok(tok1)); err != nil {
		t.Fatalf("expected retired pq-k1 token to verify during grace period: %v", err)
	}
	tok2 := signMLDSA65JWT(t, "ML-DSA-65", "pq-k2", priv2, "bob", "https://idp.example", "edge", now.Add(time.Hour).Unix())
	id2, err := auth.Authenticate(context.Background(), "jwt", reqWithTok(tok2))
	if err != nil || id2.Subject != "bob" {
		t.Fatalf("expected new pq-k2 token to authenticate, got id=%+v err=%v", id2, err)
	}

	// Advance past grace period; pq-k1 must now be rejected while pq-k2 still passes.
	now = now.Add(15 * time.Minute)
	if _, err := auth.Authenticate(context.Background(), "jwt", reqWithTok(tok1)); err == nil {
		t.Fatal("expected expired retired pq-k1 token to be rejected after grace period")
	}
	if _, err := auth.Authenticate(context.Background(), "jwt", reqWithTok(tok2)); err != nil {
		t.Fatalf("expected active pq-k2 token to stay valid: %v", err)
	}
}
