package response

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"elenktis/runtime/errors"
)

func TestResponseSanitizationAndSizeLimit(t *testing.T) {
	rawResp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type":           {"application/json"},
			"Server":                 {"internal-go-1.27"},
			"X-Powered-By":           {"secret-framework"},
			"X-Elenktis-Internal-Id": {"secret"},
			"Connection":             {"Keep-Alive"},
		},
		Body: io.NopCloser(strings.NewReader(`{"ok":true}`)),
	}
	up, err := ReadAndSanitize(rawResp, 1024, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if up.Headers.Get("Server") != "" || up.Headers.Get("X-Powered-By") != "" || up.Headers.Get("X-Elenktis-Internal-Id") != "" {
		t.Fatalf("expected internal headers stripped, got %+v", up.Headers)
	}
	if up.Headers.Get("Cache-Control") != "no-store" || up.Headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected security headers set, got %+v", up.Headers)
	}

	// Oversized response returns 502 Bad Upstream.
	bigResp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(strings.Repeat("a", 64))),
	}
	if _, err := ReadAndSanitize(bigResp, 16, false); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_BAD_UPSTREAM") {
		t.Fatalf("expected ELEN_PROXY_BAD_UPSTREAM on oversized response, got %v", err)
	}
}

func TestWriteErrorRedactsInternalCause(t *testing.T) {
	rec := httptest.NewRecorder()
	rtErr := errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "authentication required").
		WithCause(io.ErrUnexpectedEOF)
	WriteError(rec, rtErr, "req-123")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "unexpected EOF") {
		t.Fatalf("internal cause leaked in response body: %s", rec.Body.String())
	}
	var env errors.PublicEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Code != errors.CodeAuthFailed || env.RequestID != "req-123" {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}
