package security

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/hooks"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/listener"
	"elenktis/proxy/normalize"
	"elenktis/proxy/response"
	"elenktis/proxy/signatures"
	"elenktis/proxy/validation"
	"elenktis/stdlib/network"
	"elenktis/vm/capabilities"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

func TestSSRFLoopbackDoesNotWidenToPrivateOrMetadataIPs(t *testing.T) {
	cfg := network.Config{
		AllowPrivateIPs: false,
		AllowLoopback:   true,
		DialTimeout:     2 * time.Second,
	}
	for _, blocked := range []string{"169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.1", "0.0.0.0", "100.64.0.1", "::ffff:169.254.169.254"} {
		if _, err := network.Lookup(context.Background(), blocked, cfg); err == nil {
			t.Fatalf("expected AllowLoopback=true to still block %s", blocked)
		}
	}
	for _, allowed := range []string{"127.0.0.1", "::1"} {
		ips, err := network.Lookup(context.Background(), allowed, cfg)
		if err != nil || len(ips) == 0 {
			t.Fatalf("expected AllowLoopback=true to allow %s, got ips=%v err=%v", allowed, ips, err)
		}
	}
	// InsecureAllowHTTP must never enable private-network access on backend Destination.
	dest, err := backend.ResolveDestination(blueprint.BackendSpec{
		Name:              "local_http",
		Origin:            "http://127.0.0.1:8080",
		InsecureAllowHTTP: true,
	}, false)
	if err != nil {
		t.Fatalf("ResolveDestination failed: %v", err)
	}
	if dest.AllowPrivateNetworks {
		t.Fatal("InsecureAllowHTTP must never imply AllowPrivateNetworks")
	}
	if !dest.AllowLoopback {
		t.Fatal("expected loopback destination to set AllowLoopback")
	}
	// Trying to dial a mismatched or metadata host through SafeDialPinned must fail.
	if _, err := backend.SafeDialPinned(context.Background(), "tcp", "169.254.169.254:80", dest); err == nil {
		t.Fatal("expected SafeDialPinned to reject mismatched metadata host")
	}
}

func TestSecureResolverBlocksPrivateAndRedirects(t *testing.T) {
	var redirected bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer doh.Close()

	sr := network.NewSecureResolver(doh.URL, "", "")
	sr.Client.Transport = doh.Client().Transport
	cfg := network.Config{AllowPrivateIPs: false, AllowLoopback: true}
	if _, err := sr.LookupIPs(context.Background(), "169.254.169.254", cfg); err == nil {
		t.Fatal("expected SecureResolver to block metadata IP even with AllowLoopback")
	}
	if _, err := sr.LookupIPs(context.Background(), "example.invalid", cfg); err == nil {
		t.Fatal("expected SecureResolver to fail on DoH redirect")
	}
	if redirected {
		t.Fatal("SecureResolver must not follow HTTP redirects")
	}
}

func TestArtifactLoaderBoundsAndTrustConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tiny.elrp")
	if err := os.WriteFile(path, bytes.Repeat([]byte("A"), 256), 0o600); err != nil {
		t.Fatal(err)
	}
	// MaxArtifactSize overflow must be rejected cleanly before io.LimitReader.
	for _, maxSz := range []uint64{math.MaxInt64, math.MaxUint64} {
		cfg := artifacts.DevLoadConfig()
		cfg.MaxArtifactSize = maxSz
		if _, err := artifacts.LoadFile(path, cfg); err == nil {
			t.Fatalf("expected overflow MaxArtifactSize=%d to be rejected", maxSz)
		}
	}
	// Oversized file rejected before full read.
	smallCfg := artifacts.DevLoadConfig()
	smallCfg.MaxArtifactSize = 64
	if _, err := artifacts.LoadFile(path, smallCfg); err == nil {
		t.Fatal("expected file exceeding MaxArtifactSize to be rejected")
	}
	// Directory (non-regular file) rejected.
	if _, err := artifacts.LoadFile(dir, artifacts.DevLoadConfig()); err == nil {
		t.Fatal("expected non-regular directory path to be rejected")
	}
	// RequireSignature without PublisherPubKey must fail validation.
	lc := artifacts.DefaultLoadConfig()
	lc.RequireSignature = true
	if err := lifecycle.ValidateManagerConfig(lifecycle.ManagerConfig{LoadConfig: lc}); err == nil {
		t.Fatal("expected ValidateManagerConfig to reject RequireSignature=true without PublisherPubKey")
	}
	// Missing PublisherPubKey without explicit AllowUnsignedArtifacts must fail validation.
	if err := lifecycle.ValidateManagerConfig(lifecycle.ManagerConfig{}); err == nil {
		t.Fatal("expected ValidateManagerConfig to reject production config without publisher key")
	}
}

func TestAdminShadowRejectsOversizedAndInvalidAuth(t *testing.T) {
	mgr := lifecycle.NewManager(nil, lifecycle.ManagerConfig{AllowUnsignedArtifacts: true})
	handler := lifecycle.NewAdminHandler(lifecycle.AdminHandlerConfig{
		Manager:       mgr,
		Authenticator: lifecycle.SingleTokenAdmin("super-secret-admin-token-12345", "ops"),
		MaxArtifact:   1024,
	})

	// Unauthorized request rejected.
	req := httptest.NewRequest(http.MethodPost, "/admin/policy/shadow", bytes.NewReader([]byte("x")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rec.Code)
	}

	// Duplicate Authorization header rejected.
	req = httptest.NewRequest(http.MethodPost, "/admin/policy/shadow", bytes.NewReader([]byte("x")))
	req.Header.Add("Authorization", "Bearer super-secret-admin-token-12345")
	req.Header.Add("Authorization", "Bearer other")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on duplicate Authorization header, got %d", rec.Code)
	}

	// Oversized Content-Length rejected with 413 before reading body.
	req = httptest.NewRequest(http.MethodPost, "/admin/policy/shadow", http.NoBody)
	req.ContentLength = 2048
	req.Header.Set("Authorization", "Bearer super-secret-admin-token-12345")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized shadow Content-Length, got %d", rec.Code)
	}
}

func TestNormalizeBlocksMultiEncodedTraversalAndInternalHeaders(t *testing.T) {
	lim := normalize.Limits{MaxHeaderBytes: 8192, MaxQueryBytes: 4096, MaxBodyBytes: 65536}
	badPaths := []string{
		"/api/%2e%2e/admin",
		"/api/%252e%252e/admin",
		"/api/%25252e%25252e/admin",
		"/api/foo%252fbar",
		"/api/foo%255cbar",
		"/api/foo%2500bar",
		"/api/%c0%afadmin",
	}
	for _, rawPath := range badPaths {
		req := &http.Request{
			Method:     http.MethodGet,
			Host:       "api.example.com",
			URL:        parseURLNoErr("https://api.example.com" + rawPath),
			RequestURI: rawPath,
			Header:     http.Header{},
		}
		if _, err := normalize.NormalizeRequest(req, lim); err == nil {
			t.Fatalf("expected NormalizeRequest to reject traversal/multi-encoded path %q", rawPath)
		}
	}

	// Duplicate Authorization and internal headers stripped/rejected.
	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/ok", nil)
	req.Header.Add("Authorization", "Bearer a")
	req.Header.Add("Authorization", "Bearer b")
	if _, err := normalize.NormalizeRequest(req, lim); err == nil {
		t.Fatal("expected duplicate Authorization header to be rejected")
	}

	req = httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/ok", nil)
	req.Header.Set("X-Elenktis-Internal-Auth", "spoofed")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	norm, err := normalize.NormalizeRequest(req, lim)
	if err != nil {
		t.Fatalf("unexpected error for clean request: %v", err)
	}
	if norm.Headers.Get("X-Elenktis-Internal-Auth") != "" {
		t.Fatal("expected X-Elenktis-Internal-* header to be stripped")
	}
	if norm.Headers.Get("X-Forwarded-For") != "" {
		t.Fatal("expected untrusted X-Forwarded-For header to be stripped")
	}
}

func TestMirrorPoolLoopGuardHeaderStripAndMethodRestriction(t *testing.T) {
	gotCh := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCh <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mp := listener.NewMirrorPool(true)
	defer mp.Close()

	spec := &blueprint.MirrorPolicySpec{
		Enabled:           true,
		Target:            srv.URL,
		SamplePercent:     100,
		InsecureAllowHTTP: true,
		TimeoutNs:         int64(time.Second),
	}
	// Mutating methods must not be mirrored.
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if mp.Enqueue(spec, m, "/v1/items", "", http.Header{}) {
			t.Fatalf("expected mirror pool to reject mutating method %s", m)
		}
	}
	// Loop header must prevent re-mirroring.
	loopHdr := http.Header{}
	loopHdr.Set("X-Elenktis-Mirror", "true")
	if mp.Enqueue(spec, http.MethodGet, "/v1/items", "", loopHdr) {
		t.Fatal("expected mirror pool to skip requests already marked X-Elenktis-Mirror: true")
	}
	// Sensitive & internal headers must be stripped.
	srcHdr := http.Header{}
	srcHdr.Set("Authorization", "Bearer secret")
	srcHdr.Set("Cookie", "sid=secret")
	srcHdr.Set("X-Elenktis-Internal-Role", "admin")
	srcHdr.Set("X-Forwarded-For", "10.0.0.5")
	srcHdr.Set("Accept", "application/json")
	if !mp.Enqueue(spec, http.MethodGet, "/v1/items", "a=1", srcHdr) {
		t.Fatal("expected valid GET mirror request to enqueue")
	}
	select {
	case got := <-gotCh:
		for _, stripped := range []string{"Authorization", "Cookie", "X-Elenktis-Internal-Role", "X-Forwarded-For"} {
			if got.Get(stripped) != "" {
				t.Fatalf("expected mirror header %s to be stripped, got %q", stripped, got.Get(stripped))
			}
		}
		if got.Get("X-Elenktis-Mirror") != "true" {
			t.Fatal("expected X-Elenktis-Mirror: true on mirrored request")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for mirrored request")
	}
}

func TestHookSandboxExactAllowlistAndImmutableSecurityStages(t *testing.T) {
	pol := capabilities.HookSandboxPolicy()
	for _, denied := range []string{
		"core.experimental.exec",
		"core.fs.read",
		"core.testing.assert",
		"core.concurrency.spawn",
		"network.http.get",
		"filesystem.open",
		"proxy.admin_override",
	} {
		if pol.Permitted(denied) {
			t.Fatalf("HookSandboxPolicy must deny %q", denied)
		}
	}
	if !pol.Permitted("proxy.allow") || !pol.Permitted("proxy.deny") {
		t.Fatal("expected HookSandboxPolicy to allow proxy.allow and proxy.deny")
	}
	for _, critical := range []string{hooks.StageAfterAuthentication, hooks.StageAfterSchemaValidation, hooks.StageBeforeForward} {
		if !hooks.IsSecurityCriticalStage(critical) {
			t.Fatalf("expected stage %q to be classified security-critical", critical)
		}
	}
	if hooks.IsSecurityCriticalStage(hooks.StageAfterResponse) {
		t.Fatal("expected StageAfterResponse to remain configurable as non-security")
	}
}

func TestVMMeterSaturationAndHeapArenaOverflowSafety(t *testing.T) {
	// Fuel meter saturation: huge n must never wrap uint64 below MaxFuel.
	meter := limits.NewMeter(limits.Quotas{MaxFuel: 100})
	if err := meter.ConsumeFuel(50); err != nil {
		t.Fatalf("unexpected fuel error: %v", err)
	}
	if err := meter.ConsumeFuel(math.MaxUint64 - 10); err == nil {
		t.Fatal("expected fuel exhaustion error without uint64 wraparound")
	}
	if meter.FuelUsed() <= 100 {
		t.Fatalf("expected saturated fuel usage > 100, got %d", meter.FuelUsed())
	}

	// Heap tracker overflow safety.
	tr := memory.NewTracker(limits.Quotas{
		MaxHeapObjects: 10,
		MaxHeapBytes:   1024,
		MaxArenaBytes:  512,
		MaxOpenArenas:  4,
	})
	if err := tr.TrackAlloc(1, 100); err != nil {
		t.Fatalf("initial alloc failed: %v", err)
	}
	if err := tr.TrackAlloc(math.MaxInt, 1); err == nil {
		t.Fatal("expected int overflow TrackAlloc to be rejected")
	}
	if err := tr.TrackAlloc(1, math.MaxUint64); err == nil {
		t.Fatal("expected uint64 overflow TrackAlloc to be rejected")
	}

	// Exiting arena must NOT release cumulative heap quota.
	arenaID, err := tr.EnterArena(7)
	if err != nil {
		t.Fatalf("EnterArena failed: %v", err)
	}
	if err := tr.TrackAlloc(1, 400); err != nil {
		t.Fatalf("arena alloc failed: %v", err)
	}
	if err := tr.ExitArena(99); err == nil {
		t.Fatal("expected mismatched arena exit localID to trap")
	}
	if err := tr.ExitArena(7); err != nil {
		t.Fatalf("ExitArena(7) failed: %v", err)
	}
	_, usedBytes := tr.Snapshot()
	if usedBytes < 500 {
		t.Fatalf("expected cumulative heap bytes >= 500 after arena exit, got %d", usedBytes)
	}
	stale := memory.StringVal("leaked")
	stale.ArenaID = arenaID
	if err := tr.CheckValueAlive(stale); err == nil {
		t.Fatal("expected CheckValueAlive to reject exited arena reference")
	}

	// Nesting depth > 64 must fail closed in CheckValueAlive.
	deep := memory.IntVal(1)
	for i := 0; i < 70; i++ {
		deep = memory.SomeVal(deep)
	}
	if err := tr.CheckValueAlive(deep); err == nil {
		t.Fatal("expected CheckValueAlive to fail closed when nesting exceeds maxArenaWalkDepth")
	}
}

func TestUploadAndResponseOverflowAndMalformedJSONDLP(t *testing.T) {
	// Duplicate Content-Digest sha-512 rejected.
	body := []byte(`{"ok":true}`)
	sum := sha512.Sum512(body)
	d := "sha-512=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
	if err := validation.InspectUpload(body, "application/json", d+", "+d, &blueprint.UploadPolicySpec{RequireDigest: true}); err == nil {
		t.Fatal("expected duplicate Content-Digest sha-512 to be rejected")
	}

	// Gzip check with MaxDecompressedBytes = math.MaxUint64 must not overflow int64.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("hello world"))
	_ = gw.Close()
	if err := validation.InspectUpload(gzBuf.Bytes(), "application/gzip", "", &blueprint.UploadPolicySpec{
		AllowedMIME:          []string{"application/gzip"},
		MaxGzipRatio:         25,
		MaxDecompressedBytes: math.MaxUint64,
	}); err != nil {
		t.Fatalf("unexpected error for small gzip with max uint64 bound: %v", err)
	}

	// ReadAndSanitize with maxBytes = math.MaxUint64 must not overflow.
	httpResp := &http.Response{
		StatusCode:    http.StatusOK,
		ContentLength: int64(len(body)),
		Header:        http.Header{"Content-Type": []string{"application/json"}, "X-Elenktis-Internal-Secret": []string{"drop"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	up, err := response.ReadAndSanitize(httpResp, math.MaxUint64, true)
	if err != nil {
		t.Fatalf("ReadAndSanitize with MaxUint64 failed: %v", err)
	}
	if up.Headers.Get("X-Elenktis-Internal-Secret") != "" {
		t.Fatal("expected X-Elenktis-Internal-* response header to be stripped")
	}

	// ApplyResponseDLP must redact sensitive patterns even on malformed JSON when RedactPatterns=true.
	badJSON := &response.UpstreamResponse{
		StatusCode: http.StatusOK,
		Headers:    http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte(`{"user":"alice@example.com", broken sk_live_1234567890abcdef`),
	}
	if err := response.ApplyResponseDLP(badJSON, &blueprint.ResponsePolicySpec{RedactPatterns: true}); err != nil {
		t.Fatalf("unexpected DLP error: %v", err)
	}
	if strings.Contains(string(badJSON.Body), "alice@example.com") || strings.Contains(string(badJSON.Body), "sk_live_") {
		t.Fatalf("expected sensitive patterns redacted in malformed JSON, got %q", string(badJSON.Body))
	}
}

func TestRFC9421DuplicateHeadersAndExplicitZeroClockSkew(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	v := signatures.NewVerifier(func(keyID string, _ *authentication.Identity) (*authentication.KeyMaterial, error) {
		return &authentication.KeyMaterial{KeyID: keyID, HMACSecret: []byte("test-hmac-secret-32-bytes-minimum!")}, nil
	}, func() time.Time { return now })

	// Duplicate Signature-Input must be rejected.
	req := httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/x", nil)
	req.Header.Add("Signature-Input", `sig1=("@method");created=1;expires=2;keyid="k1";alg="hmac-sha512";tag="elen-sig-v1"`)
	req.Header.Add("Signature-Input", `sig1=("@method");created=1;expires=2;keyid="k1";alg="hmac-sha512";tag="elen-sig-v1"`)
	if _, err := v.Verify(signatures.VerifyInput{
		Method: "GET", Authority: "api.example.com", TargetURI: "/v1/x", Headers: req.Header, RouteID: "r1",
	}); err == nil {
		t.Fatal("expected duplicate Signature-Input to be rejected")
	}

	// Explicit ClockSkewNs=0 with HasClockSkew=true must reject created=now+1s.
	req = httptest.NewRequest(http.MethodGet, "https://api.example.com/v1/x", nil)
	if err := signatures.SignHTTPRequest(req, nil, "r1", "nonce1", "k1", "hmac-sha512", nil, []byte("test-hmac-secret-32-bytes-minimum!"), now.Add(time.Second), 30*time.Second); err != nil {
		t.Fatalf("SignHTTPRequest failed: %v", err)
	}
	if _, err := v.Verify(signatures.VerifyInput{
		Method: "GET", Authority: "api.example.com", TargetURI: "/v1/x", Headers: req.Header, RouteID: "r1",
		Replay: &blueprint.ReplaySpec{Enabled: true, NonceRequired: true, MaxAgeNs: int64(60 * time.Second), HasClockSkew: true, ClockSkewNs: 0},
	}); err == nil {
		t.Fatal("expected explicit ClockSkewNs=0 to reject future timestamp")
	}
}

func parseURLNoErr(raw string) *url.URL {
	u, _ := url.Parse(raw)
	return u
}
