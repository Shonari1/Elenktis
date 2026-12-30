package listener

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/proxy/ca"
	"elenktis/proxy/grpcguard"
	"elenktis/proxy/idempotency"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/normalize"
	"elenktis/proxy/response"
)

func TestHardenTLSWithCARejectsRevokedCert(t *testing.T) {
	authority, err := ca.New("elenktis-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatalf("ca.New: %v", err)
	}
	issued, err := authority.IssueLeaf("client-1", []string{"client-1.local"}, time.Hour)
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	block, _ := pem.Decode(issued.CertPEM)
	if block == nil {
		t.Fatalf("failed decoding issued cert PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	tlsCfg := hardenTLSWithCA(&tls.Config{}, authority)
	chains := [][]*x509.Certificate{{leaf}}
	if err := tlsCfg.VerifyPeerCertificate(nil, chains); err != nil {
		t.Fatalf("expected active cert accepted, got %v", err)
	}
	if err := authority.Revoke(context.Background(), issued.SerialHex); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if err := tlsCfg.VerifyPeerCertificate(nil, chains); err == nil {
		t.Fatalf("expected revoked cert rejected")
	}
}

type splitReader struct {
	chunks []string
	idx    int
}

func (s *splitReader) Read(p []byte) (int, error) {
	if s.idx >= len(s.chunks) {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[s.idx])
	s.idx++
	return n, nil
}
func (s *splitReader) Close() error { return nil }

func TestStreamingDLPBoundaryAndGRPCTrailers(t *testing.T) {
	rec := httptest.NewRecorder()
	pol := &blueprint.ResponsePolicySpec{RedactPatterns: true}
	body := &splitReader{chunks: []string{"data: user alice@", "example.com\n\n"}}
	trailers := http.Header{"Grpc-Status": []string{"0"}, "X-Internal": []string{"drop"}}

	_, err := response.WriteStreamingWithPolicy(
		context.Background(),
		rec,
		http.StatusOK,
		http.Header{"Content-Type": []string{"text/event-stream"}},
		body,
		"req_stream_1",
		1<<20,
		func(chunk []byte) []byte { return response.ScrubStreamBytes(chunk, pol) },
		func() { grpcguard.ForwardTrailers(rec, trailers) },
	)
	if err != nil {
		t.Fatalf("WriteStreamingWithPolicy: %v", err)
	}
	if strings.Contains(rec.Body.String(), "alice@example.com") {
		t.Fatalf("expected email split across chunks to be redacted, got %q", rec.Body.String())
	}
	if got := rec.Header().Get(http.TrailerPrefix + "Grpc-Status"); got != "0" {
		t.Fatalf("expected forwarded Grpc-Status trailer, got %q", got)
	}
	if got := rec.Header().Get(http.TrailerPrefix + "X-Internal"); got != "" {
		t.Fatalf("expected unsafe trailer stripped, got %q", got)
	}
}

func TestIdempotency5xxReleasedAndCORSStripped(t *testing.T) {
	bundle := buildTestBundle(t, "http://127.0.0.1:9", "disabled", "none")
	bundle.Manifest.Proxies[0].CORS = &blueprint.CORSPolicySpec{AllowOrigins: []string{"https://app.example"}}
	bundle.Manifest.Proxies[0].Threat = &blueprint.ThreatPolicySpec{Enabled: true, TarpitThreshold: 3, BlockThreshold: 6}
	reg, err := blueprint.NewRegistry(bundle.Manifest)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	bundle.Registry = reg

	store := idempotency.NewMemoryStore(16, nil)
	srv, err := NewServer(Config{
		Bundle:                 bundle,
		ListenAddr:             "127.0.0.1:0",
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
		IdempotencyStore:       store,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.threat == nil {
		t.Fatalf("expected initial threat scorer created")
	}

	// 1. Upstream Access-Control-* stripped when declarative CORS is enabled.
	up := &response.UpstreamResponse{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Access-Control-Allow-Origin": []string{"*"},
			"Content-Type":                []string{"application/json"},
		},
		Body: []byte(`{"ok":true}`),
	}
	snap := srv.manager.Active()
	route := snap.Bundle.Registry.RoutesByProxy[snap.Proxy.Name][0]
	if err := srv.applyResponseGuards(up, route, snap); err != nil {
		t.Fatalf("applyResponseGuards: %v", err)
	}
	if up.Headers.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected upstream CORS header stripped")
	}

	// 2. 5xx response releases idempotency reservation instead of caching it.
	st := &idemState{key: "k-500", fingerprint: "fp", ttl: time.Minute}
	if _, created, err := store.Reserve(context.Background(), st.key, st.fingerprint, st.ttl); err != nil || !created {
		t.Fatalf("Reserve failed: created=%v err=%v", created, err)
	}
	srv.finishIdempotency(context.Background(), st, &response.UpstreamResponse{StatusCode: http.StatusBadGateway})
	if _, created, err := store.Reserve(context.Background(), st.key, st.fingerprint, st.ttl); err != nil || !created {
		t.Fatalf("expected 5xx reservation released so retry creates fresh entry: created=%v err=%v", created, err)
	}

	// 3. Policy reload with generation bump replaces threat scorer (disabling it here).
	bundle2 := buildTestBundle(t, "http://127.0.0.1:9", "disabled", "none")
	snap2, err := lifecycle.BuildSnapshot(context.Background(), snap.Generation+1, bundle2, lifecycle.SnapshotOptions{AllowPrivateBackend: true})
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	srv.ensurePolicyExtensions(snap2)
	if srv.threat != nil {
		t.Fatalf("expected threat scorer cleared on reload when disabled")
	}
}

func TestBlueprintRejectsSmallHeaderLimitForSignedRoute(t *testing.T) {
	m := &blueprint.Manifest{
		SchemaVersion: blueprint.ManifestSchemaVersion,
		Module:        "hdrcheck",
		Backends: []blueprint.BackendSpec{{
			Name:             "API",
			Origin:           "https://api.internal",
			TLS:              "required",
			ConnectTimeoutNs: int64(time.Second),
		}},
		Proxies: []blueprint.ProxySpec{{
			Name:       "Edge",
			Listen:     "127.0.0.1:8080",
			UseBackend: "API",
			Limits: blueprint.LimitsSpec{
				MaxHeaderBytes: 4096, MaxBodyBytes: 4096, MaxResponseBytes: 4096, MaxQueryBytes: 1024,
				MaxConcurrentRequests: 10, MaxTasksPerRequest: 4, MaxHookFuel: 1000, MaxHookMemoryBytes: 4096,
				RequestTimeoutNs: int64(time.Second), QueueCapacity: 10, MaxJSONDepth: 16, MaxArrayItems: 64,
			},
			Requests: []blueprint.RequestSpec{{
				Name: "Signed", ID: "signed.v1", Method: "POST", Path: "/v1/s", CanonicalPath: "/v1/s",
				Segments:       []blueprint.RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "s"}},
				Authentication: "jwt", Signature: "required", UnknownFields: "reject", DuplicateFields: "reject", ForwardTo: "API",
			}},
		}},
	}
	if _, err := blueprint.NewRegistry(m); err == nil {
		t.Fatalf("expected NewRegistry error for max_header_bytes < 8192 with signature=required")
	}
}

func TestEvalShadowDetectsSchemaMismatch(t *testing.T) {
	bundle := buildTestBundle(t, "http://127.0.0.1:9", "disabled", "none")
	srv, err := NewServer(Config{
		Bundle:                 bundle,
		ListenAddr:             "127.0.0.1:0",
		DevHTTP:                true,
		AllowUnsignedArtifacts: true,
		AllowPrivateBackend:    true,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.manager.SetShadow(context.Background(), bundle.RawBytes, "test"); err != nil {
		t.Fatalf("SetShadow: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/items", strings.NewReader(`{"title":"a"}`))
	norm := &normalize.NormalizedRequest{
		Method:        http.MethodPost,
		CanonicalPath: "/v1/items",
		ContentType:   "application/json",
		Headers:       http.Header{"Content-Type": []string{"application/json"}},
		Body:          []byte(`{"title":"a"}`), // violates length(title) >= 3
	}
	srv.evalShadow(req, norm, nil)
	st := srv.manager.ShadowStatus()
	if !st.Active || st.WouldBlock != 1 {
		t.Fatalf("expected shadow schema mismatch recorded as WouldBlock=1, got %+v", st)
	}
}
