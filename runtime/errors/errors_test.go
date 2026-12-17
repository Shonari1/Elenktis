package errors

import (
	"encoding/json"
	stderrors "errors"
	"strings"
	"testing"
)

func TestPublicPayloadRedactsInternalDetails(t *testing.T) {
	secretCause := stderrors.New("postgres password mismatch on /var/secrets/db.key")
	err := New(CodeAuthFailed, StatusAuthOrSigFailure, "authentication failed").
		WithLocation("/internal/secret/auth.elen", 42, 7).
		WithRequestID("req-12345").
		WithCause(secretCause)

	if !stderrors.Is(err, secretCause) {
		t.Fatal("expected errors.Is to match internal cause")
	}
	payload := err.PublicPayload()
	raw, marshalErr := json.Marshal(payload)
	if marshalErr != nil {
		t.Fatalf("marshal failed: %v", marshalErr)
	}
	s := string(raw)
	if strings.Contains(s, "postgres") || strings.Contains(s, "/internal/secret") || strings.Contains(s, "42") {
		t.Fatalf("public payload leaked internal details: %s", s)
	}
	if payload.Code != CodeAuthFailed || payload.Message != "authentication failed" || payload.RequestID != "req-12345" {
		t.Fatalf("unexpected public payload: %+v", payload)
	}
}

func TestNormativeProxyStatusMapping(t *testing.T) {
	cases := []struct {
		code string
		want int
	}{
		{CodeMalformedRequest, 400},
		{CodeAuthFailed, 401},
		{CodeSignatureInvalid, 401},
		{CodeForbidden, 403},
		{CodeRouteNotFound, 404},
		{CodeReplayDetected, 409},
		{CodePayloadTooLarge, 413},
		{CodeUnsupportedMedia, 415},
		{CodeSchemaInvalid, 422},
		{CodeRateLimited, 429},
		{CodeBadUpstream, 502},
		{CodeServiceUnavail, 503},
		{CodeUpstreamTimeout, 504},
	}
	for _, tc := range cases {
		if got := StatusForCode(tc.code); got != tc.want {
			t.Fatalf("StatusForCode(%s) = %d, want %d", tc.code, got, tc.want)
		}
	}
}
