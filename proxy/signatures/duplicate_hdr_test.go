package signatures

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/proxy/authentication"
	elcrypto "elenktis/stdlib/crypto"
)

func TestVerifyRejectsDuplicateProtocolHeadersAndBadParamDelim(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	body := []byte(`{"amount":42}`)

	makeSignedReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "https://edge.test/v1/orders", nil)
		req.Host = "edge.test"
		if err := SignHTTPRequest(req, body, "orders.create.v1", "nonce-123456", "k1", "ml-dsa-65", priv, nil, now, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		return req
	}

	ver := NewVerifier(nil, func() time.Time { return now })
	id := &authentication.Identity{
		SigningKey: authentication.KeyMaterial{KeyID: "k1", Alg: "ml-dsa-65", MLDSA65Pub: pub},
	}

	// Baseline valid request must pass.
	okReq := makeSignedReq()
	if _, err := ver.Verify(VerifyInput{
		Method:    okReq.Method,
		Authority: okReq.Host,
		TargetURI: okReq.URL.Path,
		Headers:   okReq.Header,
		Body:      body,
		RouteID:   "orders.create.v1",
		Identity:  id,
	}); err != nil {
		t.Fatalf("expected valid signed request to pass, got %v", err)
	}

	// Duplicate single-value protocol headers must be rejected.
	for _, dupHdr := range []string{"X-Elenktis-Nonce", "Content-Digest", "X-Elenktis-Request-Id", "Content-Type"} {
		r := makeSignedReq()
		r.Header.Add(dupHdr, r.Header.Get(dupHdr))
		if _, err := ver.Verify(VerifyInput{
			Method:    r.Method,
			Authority: r.Host,
			TargetURI: r.URL.Path,
			Headers:   r.Header,
			Body:      body,
			RouteID:   "orders.create.v1",
			Identity:  id,
		}); err == nil {
			t.Fatalf("expected duplicate %s header to be rejected", dupHdr)
		}
	}

	// Missing ';' delimiter before Signature-Input parameters must be rejected.
	if _, err := parseSignatureInput(`sig1=("@method")created=1;expires=2;keyid="k";alg="ml-dsa-65"`); err == nil {
		t.Fatal("expected Signature-Input missing ';' delimiter to be rejected")
	}
}
