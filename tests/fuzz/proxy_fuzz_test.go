package fuzz

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/normalize"
	"elenktis/proxy/signatures"
	"elenktis/runtime/telemetry"
)

func FuzzProxyNormalizeRequest(f *testing.F) {
	f.Add("GET", "/v1/accounts/42?filter=ok", "api.example.com", "")
	f.Add("POST", "/v1/../secret/%2e%2e", "evil.local", `{"title":"abc"}`)
	f.Add("TRACE", "/admin\r\nX-Inject: 1", "host1", "")

	lim := normalize.Limits{
		MaxHeaderBytes: 4096,
		MaxQueryBytes:  1024,
		MaxBodyBytes:   4096,
	}
	f.Fuzz(func(t *testing.T, method, target, host, body string) {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("NormalizeRequest panicked: %v", rec)
			}
		}()
		req, err := http.NewRequest(http.MethodPost, "https://example.com/v1/ok", bytes.NewBufferString(body))
		if err != nil {
			return
		}
		if method != "" {
			req.Method = method
		}
		if host != "" {
			req.Host = host
		}
		if target != "" {
			if parsed, pErr := http.NewRequest(http.MethodGet, "https://example.com"+target, nil); pErr == nil {
				req.URL = parsed.URL
			}
		}
		_, _ = normalize.NormalizeRequest(req, lim)
	})
}

func FuzzSignatureVerifier(f *testing.F) {
	f.Add(`sig1=("@method" "@authority" "@target-uri" "x-elenktis-request-id" "x-elenktis-nonce");created=1700000000;expires=1700000060;keyid="k1";alg="ml-dsa-65"`, `sig1=:YWJjZA==:`, "nonce-1")
	f.Add("broken", "sig1=invalid", "")

	v := signatures.NewVerifier(nil, nil)
	replayCfg := &blueprint.ReplaySpec{Enabled: true, NonceRequired: true, MaxAgeNs: int64(60 * time.Second)}
	f.Fuzz(func(t *testing.T, sigInput, sigHdr, nonce string) {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("Signature Verifier panicked: %v", rec)
			}
		}()
		req := httptest.NewRequest(http.MethodGet, "https://example.com/v1/items", nil)
		hdr := req.Header
		hdr.Set("Signature-Input", sigInput)
		hdr.Set("Signature", sigHdr)
		hdr.Set("X-Elenktis-Nonce", nonce)
		hdr.Set("X-Elenktis-Request-Id", "req-fuzz")
		_, _ = v.Verify(signatures.VerifyInput{
			Method:    "GET",
			Authority: "example.com",
			TargetURI: "/v1/items",
			Headers:   hdr,
			RouteID:   "items.list",
			Replay:    replayCfg,
		})
	})
}

func FuzzArtifactLoadAndTelemetryRedact(f *testing.F) {
	f.Add([]byte("ELEN\x02\x00\x01"))
	f.Add([]byte("Authorization: Bearer secret_abc_123 https://user:pw@db.internal"))

	cfg := artifacts.DefaultLoadConfig()
	cfg.MaxArtifactSize = 1 << 20
	f.Fuzz(func(t *testing.T, data []byte) {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("LoadBytes/RedactText panicked: %v", rec)
			}
		}()
		_, _ = artifacts.LoadBytes(data, cfg)
		_ = telemetry.RedactText(string(data))
		_, _ = telemetry.ParseTraceparent(string(data))
	})
}
