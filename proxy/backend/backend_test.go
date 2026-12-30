package backend

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"elenktis/proxy/blueprint"
)

func TestBackendPinningBlocksArbitraryHostAndMetadataIP(t *testing.T) {
	spec := blueprint.BackendSpec{
		Name:             "ProdAPI",
		Origin:           "https://api.example.com:8443",
		TLS:              "required",
		ConnectTimeoutNs: 1_000_000_000,
		RequestTimeoutNs: 2_000_000_000,
		MaxConnections:   32,
	}
	dest, err := ResolveDestination(spec, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := BuildUpstreamURL(dest, "/v1/items", "a=1"); got != "https://api.example.com:8443/v1/items?a=1" {
		t.Fatalf("unexpected upstream URL %q", got)
	}

	// Attempting to dial any host other than pinned api.example.com:8443 must fail closed.
	if _, err := SafeDialPinned(context.Background(), "tcp", "169.254.169.254:80", dest); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_FORBIDDEN") {
		t.Fatalf("expected SSRF host mismatch rejection, got %v", err)
	}

	// Direct metadata IP as backend origin without insecure_allow_http must be blocked by SSRF DNS check.
	metaSpec := blueprint.BackendSpec{
		Name:             "Meta",
		Origin:           "https://169.254.169.254",
		TLS:              "required",
		ConnectTimeoutNs: 1_000_000_000,
	}
	metaDest, err := ResolveDestination(metaSpec, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SafeDialPinned(context.Background(), "tcp", "169.254.169.254:443", metaDest); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_FORBIDDEN") {
		t.Fatalf("expected SSRF metadata IP block, got %v", err)
	}

	// Loopback HTTP with tls=disabled succeeds against local server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	localSpec := blueprint.BackendSpec{
		Name:             "Local",
		Origin:           srv.URL,
		TLS:              "disabled",
		ConnectTimeoutNs: 1_000_000_000,
	}
	localDest, err := ResolveDestination(localSpec, false)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := SafeDialPinned(context.Background(), "tcp", localDest.HostPort, localDest)
	if err != nil {
		t.Fatalf("expected loopback dial to succeed, got %v", err)
	}
	_ = conn.(*net.TCPConn).Close()

	// InsecureAllowHTTP=true MUST NOT enable private-network SSRF dialing when AllowPrivateNetworks=false.
	httpPrivSpec := blueprint.BackendSpec{
		Name:              "PlaintextMeta",
		Origin:            "http://169.254.169.254",
		TLS:               "disabled",
		InsecureAllowHTTP: true,
		ConnectTimeoutNs:  1_000_000_000,
	}
	httpPrivDest, err := ResolveDestination(httpPrivSpec, false)
	if err != nil {
		t.Fatal(err)
	}
	if !httpPrivDest.AllowInsecureHTTP || httpPrivDest.AllowPrivateNetworks {
		t.Fatalf("expected AllowInsecureHTTP=true and AllowPrivateNetworks=false independently, got %+v", httpPrivDest)
	}
	if _, err := SafeDialPinned(context.Background(), "tcp", "169.254.169.254:80", httpPrivDest); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_FORBIDDEN") {
		t.Fatalf("expected InsecureAllowHTTP=true NOT to bypass private-IP SSRF block, got %v", err)
	}
}
