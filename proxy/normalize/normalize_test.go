package normalize

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeValidRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://edge.internal/v1/users/42/?dry=true", strings.NewReader(`{"ok":true}`))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Connection", "X-Custom-Hop")
	req.Header.Set("X-Custom-Hop", "drop")
	req.RemoteAddr = "198.51.100.7:54321"

	norm, err := NormalizeRequest(req, Limits{
		MaxHeaderBytes: 4096,
		MaxQueryBytes:  1024,
		MaxBodyBytes:   1024,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if norm.CanonicalPath != "/v1/users/42" {
		t.Fatalf("expected canonical /v1/users/42, got %q", norm.CanonicalPath)
	}
	if norm.ContentType != "application/json" {
		t.Fatalf("expected application/json, got %q", norm.ContentType)
	}
	if norm.ClientIP != "198.51.100.7" {
		t.Fatalf("unexpected client IP %q", norm.ClientIP)
	}
	if norm.Headers.Get("X-Forwarded-For") != "" || norm.Headers.Get("X-Custom-Hop") != "" {
		t.Fatalf("expected hop-by-hop and untrusted forwarding headers stripped: %+v", norm.Headers)
	}
}

func TestNormalizeRejectsSmugglingTraversalAndOversizedRequests(t *testing.T) {
	lim := Limits{MaxHeaderBytes: 512, MaxQueryBytes: 32, MaxBodyBytes: 16}

	// Conflicting Transfer-Encoding and Content-Length.
	r1 := httptest.NewRequest(http.MethodPost, "/v1/a", strings.NewReader("hi"))
	r1.TransferEncoding = []string{"chunked"}
	r1.ContentLength = 2
	if _, err := NormalizeRequest(r1, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_MALFORMED_REQUEST") {
		t.Fatalf("expected conflicting TE+CL rejection, got %v", err)
	}

	// Duplicate security header.
	r2 := httptest.NewRequest(http.MethodGet, "/v1/a", nil)
	r2.Header.Add("Authorization", "Bearer a")
	r2.Header.Add("Authorization", "Bearer b")
	if _, err := NormalizeRequest(r2, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_MALFORMED_REQUEST") {
		t.Fatalf("expected duplicate Authorization rejection, got %v", err)
	}

	// Encoded traversal %2e%2e.
	r3 := httptest.NewRequest(http.MethodGet, "/v1/%2e%2e/secret", nil)
	if _, err := NormalizeRequest(r3, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_MALFORMED_REQUEST") {
		t.Fatalf("expected %%2e traversal rejection, got %v", err)
	}

	// Undersized body limit -> 413.
	r4 := httptest.NewRequest(http.MethodPost, "/v1/a", strings.NewReader(strings.Repeat("x", 32)))
	if _, err := NormalizeRequest(r4, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_PAYLOAD_TOO_LARGE") {
		t.Fatalf("expected ELEN_PROXY_PAYLOAD_TOO_LARGE, got %v", err)
	}

	// Oversized header limit before reading body -> 413.
	r5 := httptest.NewRequest(http.MethodGet, "/v1/a", nil)
	r5.Header.Set("X-Big", strings.Repeat("a", 600))
	if _, err := NormalizeRequest(r5, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_PAYLOAD_TOO_LARGE") {
		t.Fatalf("expected header size limit rejection, got %v", err)
	}

	// Unsupported HTTP method TRACE.
	r6 := httptest.NewRequest("TRACE", "/v1/a", nil)
	if _, err := NormalizeRequest(r6, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_MALFORMED_REQUEST") {
		t.Fatalf("expected TRACE rejection, got %v", err)
	}

	// Smuggled Content-Encoding list "identity, gzip" -> 415.
	r7 := httptest.NewRequest(http.MethodPost, "/v1/a", strings.NewReader("hi"))
	r7.Header.Set("Content-Encoding", "identity, gzip")
	if _, err := NormalizeRequest(r7, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNSUPPORTED_MEDIA") {
		t.Fatalf("expected Content-Encoding smuggling rejection, got %v", err)
	}

	// Duplicate Content-Encoding header -> 400.
	r8 := httptest.NewRequest(http.MethodPost, "/v1/a", strings.NewReader("hi"))
	r8.Header.Add("Content-Encoding", "identity")
	r8.Header.Add("Content-Encoding", "identity")
	if _, err := NormalizeRequest(r8, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_MALFORMED_REQUEST") {
		t.Fatalf("expected duplicate Content-Encoding rejection, got %v", err)
	}

	// Spoofed internal subject header must be stripped.
	r9 := httptest.NewRequest(http.MethodGet, "/v1/a", nil)
	r9.Header.Set("X-Elenktis-Subject", "root-admin")
	norm9, err := NormalizeRequest(r9, lim)
	if err != nil || norm9.Headers.Get("X-Elenktis-Subject") != "" {
		t.Fatalf("expected X-Elenktis-Subject stripped, got norm=%+v err=%v", norm9, err)
	}
}

func TestNormalizeTrustedProxyClientIP(t *testing.T) {
	nets, err := ParseTrustedProxyCIDRs([]string{"10.0.0.0/8", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	lim := Limits{MaxHeaderBytes: 4096, MaxQueryBytes: 1024, MaxBodyBytes: 1024}

	// Untrusted peer cannot spoof X-Forwarded-For.
	untrusted := httptest.NewRequest(http.MethodGet, "/v1/a", nil)
	untrusted.RemoteAddr = "198.51.100.9:1234"
	untrusted.Header.Set("X-Forwarded-For", "203.0.113.50")
	norm1, err := NormalizeRequestWithConfig(untrusted, lim, nets)
	if err != nil || norm1.ClientIP != "198.51.100.9" {
		t.Fatalf("expected untrusted peer IP 198.51.100.9, got %+v err=%v", norm1, err)
	}

	// Trusted LB peer extracts first untrusted right-to-left IP, ignoring spoofed leftmost value.
	trusted := httptest.NewRequest(http.MethodGet, "/v1/a", nil)
	trusted.RemoteAddr = "10.1.2.3:443"
	trusted.Header.Set("X-Forwarded-For", "192.0.2.99, 203.0.113.7, 10.9.8.7")
	norm2, err := NormalizeRequestWithConfig(trusted, lim, nets)
	if err != nil || norm2.ClientIP != "203.0.113.7" {
		t.Fatalf("expected real client IP 203.0.113.7, got %+v err=%v", norm2, err)
	}
}
