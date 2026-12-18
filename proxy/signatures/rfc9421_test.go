package signatures

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	elcrypto "elenktis/stdlib/crypto"
)

func TestRFC9421SignatureVerificationAndTamperRejection(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	id := &authentication.Identity{
		ID:            "usr_1",
		Subject:       "usr_1",
		Authenticated: true,
		SigningKey:    authentication.KeyMaterial{KeyID: "sess-1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
	}
	body := []byte(`{"name":"Alice"}`)
	req := httptest.NewRequest(http.MethodPost, "https://edge.internal/v1/profile", strings.NewReader(string(body)))
	req.Host = "edge.internal"
	req.Header.Set("Content-Type", "application/json")
	if err := SignHTTPRequest(req, body, "account.update.v1", "nonce-1", "sess-1", "ml-dsa-65", priv, nil, now, 30*time.Second); err != nil {
		t.Fatal(err)
	}

	ver := NewVerifier(nil, func() time.Time { return now })
	in := VerifyInput{
		Method:      http.MethodPost,
		Authority:   "edge.internal",
		TargetURI:   "/v1/profile",
		Headers:     req.Header,
		Body:        body,
		ContentType: "application/json",
		RouteID:     "account.update.v1",
		Replay:      &blueprint.ReplaySpec{Enabled: true, NonceRequired: true, MaxAgeNs: int64(60 * time.Second), ClockSkewNs: int64(5 * time.Second)},
		Identity:    id,
	}

	res, err := ver.Verify(in)
	if err != nil || res.Nonce != "nonce-1" {
		t.Fatalf("expected valid RFC 9421 signature, got res=%+v err=%v", res, err)
	}

	// Body tampering fails Content-Digest check.
	tamperedBody := in
	tamperedBody.Body = []byte(`{"name":"Mallory"}`)
	if _, err := ver.Verify(tamperedBody); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SIGNATURE_INVALID") {
		t.Fatalf("expected tampered body rejection, got %v", err)
	}

	// Route ID mismatch (cross-route replay attempt) fails.
	wrongRoute := in
	wrongRoute.RouteID = "other.route.v1"
	if _, err := ver.Verify(wrongRoute); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SIGNATURE_INVALID") {
		t.Fatalf("expected cross-route rejection, got %v", err)
	}

	// Expired signature fails after TTL.
	expiredVer := NewVerifier(nil, func() time.Time { return now.Add(40 * time.Second) })
	if _, err := expiredVer.Verify(in); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SIGNATURE_INVALID") {
		t.Fatalf("expected expired signature rejection, got %v", err)
	}
}

func TestRFC9421ZeroClockSkewHonored(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	id := &authentication.Identity{
		ID:            "usr_1",
		Subject:       "usr_1",
		Authenticated: true,
		SigningKey:    authentication.KeyMaterial{KeyID: "sess-1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
	}
	req := httptest.NewRequest(http.MethodGet, "https://edge.internal/v1/ping", nil)
	req.Host = "edge.internal"
	if err := SignHTTPRequest(req, nil, "ping.v1", "nonce-z", "sess-1", "ml-dsa-65", priv, nil, now, 10*time.Second); err != nil {
		t.Fatal(err)
	}

	// Explicit HasClockSkew=true and ClockSkewNs=0 rejects at now+11s (1s past expiry).
	ver := NewVerifier(nil, func() time.Time { return now.Add(11 * time.Second) })
	_, err = ver.Verify(VerifyInput{
		Method:    http.MethodGet,
		Authority: "edge.internal",
		TargetURI: "/v1/ping",
		Headers:   req.Header,
		RouteID:   "ping.v1",
		Replay:    &blueprint.ReplaySpec{Enabled: true, HasClockSkew: true, ClockSkewNs: 0},
		Identity:  id,
	})
	if err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SIGNATURE_INVALID") {
		t.Fatalf("expected strict 0s clock_skew expiration failure, got %v", err)
	}
}
