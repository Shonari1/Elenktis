package authentication

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	elcrypto "elenktis/stdlib/crypto"
)

func signTestJWT(t *testing.T, hdr, claims map[string]any, alg string, secret, priv []byte) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	inp := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	var sig []byte
	switch alg {
	case "MLDSA65":
		sig, err = elcrypto.MLDSA65Sign(priv, []byte(inp))
		if err != nil {
			t.Fatal(err)
		}
	case "HS512":
		mac := hmac.New(sha512.New, secret)
		_, _ = mac.Write([]byte(inp))
		sig = mac.Sum(nil)
	}
	return inp + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestAuthenticatorAdversarialJWTAndHeaders(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	auth := New(Config{
		JWT: &JWTConfig{
			AllowedAlgs:  map[string]bool{"MLDSA65": true},
			Issuer:       "https://idp.example",
			Audience:     "elenktis-api",
			ClockSkew:    5 * time.Second,
			HasClockSkew: true,
			MLDSA65Keys:  map[string][]byte{"k1": pub},
			HMACSecrets:  map[string][]byte{"k1": pub},
		},
		NowFunc: func() time.Time { return now },
	})

	baseClaims := map[string]any{
		"sub": "alice",
		"iss": "https://idp.example",
		"aud": "elenktis-api",
		"exp": now.Add(5 * time.Minute).Unix(),
		"nbf": now.Add(-1 * time.Minute).Unix(),
	}
	validTok := signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, baseClaims, "MLDSA65", nil, priv)

	// Baseline valid token must succeed.
	req := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	req.Header.Set("Authorization", "Bearer "+validTok)
	if id, err := auth.Authenticate(context.Background(), "jwt", req); err != nil || !id.Authenticated || id.Subject != "alice" {
		t.Fatalf("expected valid JWT to authenticate, got id=%+v err=%v", id, err)
	}

	cloneClaims := func(k string, v any) map[string]any {
		cp := make(map[string]any, len(baseClaims)+1)
		for ck, cv := range baseClaims {
			cp[ck] = cv
		}
		if v == nil {
			delete(cp, k)
		} else {
			cp[k] = v
		}
		return cp
	}

	cases := []struct {
		name string
		tok  string
	}{
		{"alg_none", signTestJWT(t, map[string]any{"alg": "none", "kid": "k1"}, baseClaims, "none", nil, nil)},
		{"alg_whitespace", signTestJWT(t, map[string]any{"alg": "MLDSA65 ", "kid": "k1"}, baseClaims, "MLDSA65", nil, priv)},
		{"alg_confusion_hs512_pubkey", signTestJWT(t, map[string]any{"alg": "HS512", "kid": "k1"}, baseClaims, "HS512", pub, nil)},
		{"alg_rs256_disallowed", signTestJWT(t, map[string]any{"alg": "RS256", "kid": "k1"}, baseClaims, "none", nil, nil)},
		{"unknown_kid", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "unknown"}, baseClaims, "MLDSA65", nil, priv)},
		{"expired_exp", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, cloneClaims("exp", now.Add(-1*time.Minute).Unix()), "MLDSA65", nil, priv)},
		{"missing_exp", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, cloneClaims("exp", nil), "MLDSA65", nil, priv)},
		{"future_nbf", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, cloneClaims("nbf", now.Add(2*time.Minute).Unix()), "MLDSA65", nil, priv)},
		{"wrong_iss", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, cloneClaims("iss", "https://evil.example"), "MLDSA65", nil, priv)},
		{"wrong_aud", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, cloneClaims("aud", "other-api"), "MLDSA65", nil, priv)},
		{"missing_sub", signTestJWT(t, map[string]any{"alg": "MLDSA65", "kid": "k1"}, cloneClaims("sub", ""), "MLDSA65", nil, priv)},
		{"tampered_sig", validTok[:len(validTok)-2] + "AA"},
		{"malformed_segments", "not.a.valid.jwt.token"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
			r.Header.Set("Authorization", "Bearer "+tc.tok)
			if _, err := auth.Authenticate(context.Background(), "jwt", r); err == nil {
				t.Fatalf("expected adversarial JWT case %q to fail closed", tc.name)
			}
		})
	}

	// Duplicate Authorization headers must fail closed even when called directly outside normalize.
	dupReq := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	dupReq.Header.Add("Authorization", "Bearer "+validTok)
	dupReq.Header.Add("Authorization", "Bearer "+validTok)
	if _, err := auth.Authenticate(context.Background(), "jwt", dupReq); err == nil {
		t.Fatal("expected duplicate Authorization headers to fail closed")
	}

	// Duplicate X-Elenktis-Session headers must fail closed.
	dupSess := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	dupSess.Header.Add("X-Elenktis-Session", "sess-a")
	dupSess.Header.Add("X-Elenktis-Session", "sess-b")
	if _, err := auth.Authenticate(context.Background(), "session", dupSess); err == nil {
		t.Fatal("expected duplicate X-Elenktis-Session headers to fail closed")
	}
}
