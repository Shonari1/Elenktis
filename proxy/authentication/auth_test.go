package authentication

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	elcrypto "elenktis/stdlib/crypto"
)

func makeMLDSAJWT(t *testing.T, priv []byte, alg, kid string, claims map[string]any) string {
	t.Helper()
	hdrRaw, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	clmRaw, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrRaw) + "." + base64.RawURLEncoding.EncodeToString(clmRaw)
	if alg == "none" {
		return input + "."
	}
	sig, err := elcrypto.MLDSA65Sign(priv, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestJWTAllowlistRejectsAlgNoneAndExpired(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	auth := New(Config{
		JWT: &JWTConfig{
			AllowedAlgs: map[string]bool{"MLDSA65": true},
			Issuer:      "https://auth.internal",
			Audience:    "edge",
			MLDSA65Keys: map[string][]byte{"k1": pub},
		},
		NowFunc: func() time.Time { return now },
	})

	// 1. Valid ML-DSA-65 JWT succeeds.
	tok := makeMLDSAJWT(t, priv, "MLDSA65", "k1", map[string]any{
		"sub":    "usr_1",
		"role":   "admin",
		"tenant": "acme",
		"iss":    "https://auth.internal",
		"aud":    "edge",
		"exp":    now.Add(5 * time.Minute).Unix(),
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	id, err := auth.Authenticate(t.Context(), "jwt", req)
	if err != nil || !id.Authenticated || id.Subject != "usr_1" || id.Role != "admin" {
		t.Fatalf("expected valid JWT identity, got id=%+v err=%v", id, err)
	}

	// 2. alg=none rejected.
	noneTok := makeMLDSAJWT(t, priv, "none", "k1", map[string]any{"sub": "usr_1", "exp": now.Add(5 * time.Minute).Unix()})
	req2 := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req2.Header.Set("Authorization", "Bearer "+noneTok)
	if _, err := auth.Authenticate(t.Context(), "jwt", req2); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_AUTH_FAILED") {
		t.Fatalf("expected alg=none rejection, got %v", err)
	}

	// 3. Classical quantum-vulnerable EdDSA rejected even if configured.
	classicalTok := makeMLDSAJWT(t, priv, "EdDSA", "k1", map[string]any{
		"sub": "usr_1", "iss": "https://auth.internal", "aud": "edge",
		"exp": now.Add(5 * time.Minute).Unix(),
	})
	reqEd := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	reqEd.Header.Set("Authorization", "Bearer "+classicalTok)
	if _, err := auth.Authenticate(t.Context(), "jwt", reqEd); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_AUTH_FAILED") {
		t.Fatalf("expected classical EdDSA rejection, got %v", err)
	}

	// 4. Expired token rejected.
	expTok := makeMLDSAJWT(t, priv, "MLDSA65", "k1", map[string]any{
		"sub": "usr_1", "iss": "https://auth.internal", "aud": "edge",
		"exp": now.Add(-1 * time.Minute).Unix(),
	})
	req3 := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req3.Header.Set("Authorization", "Bearer "+expTok)
	if _, err := auth.Authenticate(t.Context(), "jwt", req3); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_AUTH_FAILED") {
		t.Fatalf("expected expired JWT rejection, got %v", err)
	}
}

func TestSessionAndMTLSAuth(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := NewSessionStore()
	pub, _, _ := elcrypto.MLDSA65GenerateKey()
	store.Put("sess-tok-1", SessionRecord{
		Identity: Identity{
			ID:         "u-42",
			Subject:    "u-42",
			SigningKey: KeyMaterial{KeyID: "k-sess", Alg: "ml-dsa-65", MLDSA65Pub: pub},
		},
		ExpiresAt: now.Add(10 * time.Minute),
	})
	auth := New(Config{Sessions: store, NowFunc: func() time.Time { return now }})

	req := httptest.NewRequest(http.MethodPost, "/v1/profile", nil)
	req.Header.Set("Authorization", "Bearer sess-tok-1")
	id, err := auth.Authenticate(t.Context(), "session", req)
	if err != nil || !id.Authenticated || id.SigningKey.KeyID != "k-sess" {
		t.Fatalf("expected session identity, got id=%+v err=%v", id, err)
	}

	// mTLS with verified leaf cert succeeds; without fails closed.
	mReq := httptest.NewRequest(http.MethodGet, "/v1/m", nil)
	if _, err := auth.Authenticate(t.Context(), "mtls", mReq); err == nil {
		t.Fatal("expected mTLS failure without verified chains")
	}
	mReq.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "svc-client", Organization: []string{"ops"}}}}},
	}
	mID, err := auth.Authenticate(t.Context(), "mtls", mReq)
	if err != nil || mID.Subject != "svc-client" || mID.Tenant != "ops" {
		t.Fatalf("expected mTLS identity, got %+v err=%v", mID, err)
	}

	bounded := NewBoundedSessionStore(2)
	bounded.Put("expired-1", SessionRecord{Identity: Identity{Subject: "a"}, ExpiresAt: time.Now().Add(-time.Minute)})
	bounded.Put("active-1", SessionRecord{Identity: Identity{Subject: "b"}, ExpiresAt: time.Now().Add(time.Hour)})
	bounded.Put("active-2", SessionRecord{Identity: Identity{Subject: "c"}, ExpiresAt: time.Now().Add(time.Hour)})
	if _, ok := bounded.Lookup("expired-1", time.Now()); ok {
		t.Fatal("expected expired session to be evicted when capacity reached")
	}
}
