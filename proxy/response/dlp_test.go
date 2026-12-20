package response

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"elenktis/proxy/blueprint"
)

func TestApplyResponseDLP(t *testing.T) {
	up := &UpstreamResponse{
		StatusCode: 200,
		Headers:    http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte(`{"id":"1","email":"alice@example.com","password_hash":"secret","internal":"drop","note":"key sk_live1234567890"}`),
	}
	err := ApplyResponseDLP(up, &blueprint.ResponsePolicySpec{
		AllowFields:    []string{"id", "email", "password_hash", "note"},
		StripFields:    []string{"internal"},
		RedactFields:   []string{"password_hash"},
		RedactPatterns: true,
		Schema:         []blueprint.FieldSpec{{Name: "id", Type: "string", Required: true}},
	})
	if err != nil {
		t.Fatalf("ApplyResponseDLP: %v", err)
	}
	body := string(up.Body)
	if strings.Contains(body, "alice@example.com") || strings.Contains(body, "secret") || strings.Contains(body, "internal") || strings.Contains(body, "sk_live") {
		t.Fatalf("DLP failed to scrub sensitive values: %s", body)
	}
	if !strings.Contains(body, `"id":"1"`) {
		t.Fatalf("expected allowed field preserved: %s", body)
	}
}

func TestHandleCORSAndSecurityHeaders(t *testing.T) {
	pol := &blueprint.CORSPolicySpec{
		AllowOrigins:     []string{"*", "https://app.example.com"},
		AllowCredentials: true,
		AllowMethods:     []string{"GET", "POST"},
		MaxAgeSeconds:    600,
	}

	// Wildcard must never authorize an unlisted origin when credentials are enabled.
	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodOptions, "/api", nil)
	reqBad.Header.Set("Origin", "https://evil.example")
	reqBad.Header.Set("Access-Control-Request-Method", "POST")
	if !HandleCORS(recBad, reqBad, pol) || recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, got %d", recBad.Code)
	}

	recOK := httptest.NewRecorder()
	reqOK := httptest.NewRequest(http.MethodOptions, "/api", nil)
	reqOK.Header.Set("Origin", "https://app.example.com")
	reqOK.Header.Set("Access-Control-Request-Method", "POST")
	if !HandleCORS(recOK, reqOK, pol) || recOK.Code != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", recOK.Code)
	}
	if recOK.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" ||
		recOK.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("unexpected CORS headers: %v", recOK.Header())
	}

	h := http.Header{}
	ApplySecurityHeaders(h, &blueprint.SecurityHeadersSpec{
		CSP:           "default-src 'self'",
		HSTS:          "max-age=31536000",
		XFrameOptions: "DENY",
	})
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Content-Security-Policy") != "default-src 'self'" {
		t.Fatalf("security headers missing: %v", h)
	}
}
