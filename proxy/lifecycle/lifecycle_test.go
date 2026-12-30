package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"elenktis/internal/version"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/observability"
	elcrypto "elenktis/stdlib/crypto"
)

func buildSignedTestELRP(t *testing.T, routePath string, priv []byte) []byte {
	t.Helper()
	var meta []byte
	meta = binary.BigEndian.AppendUint32(meta, uint32(len("ops_proxy")))
	meta = append(meta, "ops_proxy"...)
	meta = binary.BigEndian.AppendUint32(meta, 0)
	emptyU32 := binary.BigEndian.AppendUint32(nil, 0)

	man := blueprint.Manifest{
		SchemaVersion: blueprint.ManifestSchemaVersion,
		Module:        "ops_proxy",
		Backends: []blueprint.BackendSpec{{
			Name:             "API",
			Module:           "ops_proxy",
			Pub:              true,
			Origin:           "https://127.0.0.1:9443",
			Scheme:           "https",
			Host:             "127.0.0.1:9443",
			TLS:              "required",
			ConnectTimeoutNs: int64(time.Second),
			RequestTimeoutNs: int64(2 * time.Second),
			MaxConnections:   16,
		}},
		Proxies: []blueprint.ProxySpec{{
			Name:       "OpsEdge",
			Module:     "ops_proxy",
			Pub:        true,
			Listen:     "127.0.0.1:9001",
			UseBackend: "API",
			Limits: blueprint.LimitsSpec{
				MaxHeaderBytes:        8192,
				MaxBodyBytes:          4096,
				MaxResponseBytes:      4096,
				MaxQueryBytes:         2048,
				MaxConcurrentRequests: 16,
				MaxTasksPerRequest:    4,
				MaxHookFuel:           50000,
				MaxHookMemoryBytes:    1048576,
				RequestTimeoutNs:      int64(2 * time.Second),
				QueueCapacity:         8,
				MaxJSONDepth:          16,
				MaxArrayItems:         64,
				RateLimitRPM:          60,
			},
			Requests: []blueprint.RequestSpec{{
				Name:            "GetStatus",
				ID:              "status.get.v1",
				Method:          "GET",
				Path:            routePath,
				CanonicalPath:   routePath,
				Segments:        []blueprint.RouteSegment{{Kind: "literal", Value: "v1"}},
				ContentType:     "application/json",
				Authentication:  "none",
				Signature:       "none",
				UnknownFields:   "reject",
				DuplicateFields: "reject",
				ForwardTo:       "API",
			}},
		}},
	}
	manBytes, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}

	type sec struct {
		kind artifacts.SectionKind
		data []byte
	}
	secs := []sec{
		{artifacts.SecMetadata, meta},
		{artifacts.SecTypes, emptyU32},
		{artifacts.SecConstants, emptyU32},
		{artifacts.SecGlobals, emptyU32},
		{artifacts.SecCapabilities, emptyU32},
		{artifacts.SecFunctions, emptyU32},
		{artifacts.SecBytecode, []byte{0x01}},
		{artifacts.SecProxyManifest, manBytes},
	}

	appendStr := func(b []byte, s string) []byte {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		return append(b, s...)
	}

	var hdr []byte
	hdr = append(hdr, version.ArtifactMagic[:]...)
	hdr = append(hdr, byte(artifacts.KindELRP))
	hdr = binary.BigEndian.AppendUint16(hdr, version.ArtifactFormatVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, version.BytecodeVersion)
	hdr = appendStr(hdr, version.LanguageVersion)
	hdr = appendStr(hdr, "lifecycle-test")
	hdr = appendStr(hdr, version.TargetVMVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(secs)))

	curOff := uint64(len(hdr) + len(secs)*20)
	out := append([]byte(nil), hdr...)
	for _, s := range secs {
		out = binary.BigEndian.AppendUint16(out, uint16(s.kind))
		out = binary.BigEndian.AppendUint16(out, 0x0001)
		out = binary.BigEndian.AppendUint64(out, curOff)
		out = binary.BigEndian.AppendUint64(out, uint64(len(s.data)))
		curOff += uint64(len(s.data))
	}
	for _, s := range secs {
		out = append(out, s.data...)
	}
	digest := sha512.Sum512(out)
	out = append(out, digest[:]...)
	var sig []byte
	if len(priv) == elcrypto.MLDSA65PrivateKeySize {
		sig, _ = elcrypto.MLDSA65Sign(priv, digest[:])
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(sig)))
	out = append(out, sig...)
	return out
}

func TestAtomicActivateFailureLeavesActiveUnchangedAndRollbackWorks(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	obs := observability.NewRecorder(&logBuf, "salt")

	v1Raw := buildSignedTestELRP(t, "/v1/one", priv)
	b1, err := artifacts.LoadBytes(v1Raw, artifacts.DefaultLoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := BuildSnapshot(context.Background(), 1, b1, SnapshotOptions{AllowPrivateBackend: true})
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(snap1, ManagerConfig{
		PublisherPubKey: pub,
		SnapshotOptions: SnapshotOptions{AllowPrivateBackend: true},
		Observability:   obs,
	})

	// Unsigned or tampered candidate MUST fail and leave v1 active untouched!
	unsignedV2 := buildSignedTestELRP(t, "/v1/bad", nil)
	if _, err := mgr.ActivateBytes(context.Background(), unsignedV2, "secops@corp"); err == nil {
		t.Fatalf("expected unsigned candidate rejection when PublisherPubKey is enforced")
	}
	if got := mgr.Active(); got != snap1 || got.Proxy.Requests[0].Path != "/v1/one" {
		t.Fatalf("active snapshot changed after rejected candidate! got %+v", got)
	}

	// Signed valid candidate v2 swaps atomically.
	signedV2 := buildSignedTestELRP(t, "/v1/two", priv)
	snap2, err := mgr.ActivateBytes(context.Background(), signedV2, "secops@corp")
	if err != nil {
		t.Fatalf("ActivateBytes v2 failed: %v", err)
	}
	if mgr.Active() != snap2 || snap2.Generation != 2 || !mgr.CanRollback() {
		t.Fatalf("unexpected v2 active state: %+v", mgr.Active())
	}

	// Rollback restores snap1 atomically.
	rolled, err := mgr.Rollback("secops@corp")
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if rolled != snap1 || mgr.Active() != snap1 {
		t.Fatalf("expected rollback to restore snap1")
	}

	m := obs.Snapshot()
	if m.PolicyReloadSuccess != 1 || m.PolicyReloadFailure != 1 || m.PolicyRollbackTotal != 1 {
		t.Fatalf("unexpected policy lifecycle metrics: %+v", m)
	}
}

func TestAdminEndpointsEnforceAuthAndLeastPrivilege(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	obs := observability.NewRecorder(nil, "")
	v1Raw := buildSignedTestELRP(t, "/v1/one", priv)
	b1, _ := artifacts.LoadBytes(v1Raw, artifacts.DefaultLoadConfig())
	snap1, _ := BuildSnapshot(context.Background(), 1, b1, SnapshotOptions{AllowPrivateBackend: true})
	mgr := NewManager(snap1, ManagerConfig{
		PublisherPubKey: pub,
		SnapshotOptions: SnapshotOptions{AllowPrivateBackend: true},
		Observability:   obs,
	})

	auth := TokenAdminConfig{
		Principals: map[string]AdminIdentity{
			"admin-secret-token": {
				ID:          "platform-admin",
				Role:        "admin",
				Permissions: map[string]bool{"policy:read": true, "policy:activate": true, "policy:rollback": true},
			},
			"viewer-token": {
				ID:          "auditor",
				Role:        "admin",
				Permissions: map[string]bool{"policy:read": true},
			},
		},
	}

	h := NewAdminHandler(AdminHandlerConfig{
		Manager:       mgr,
		Observability: obs,
		Authenticator: auth,
	})

	v2Raw := buildSignedTestELRP(t, "/v1/two", priv)

	// Unauthenticated -> 401.
	rrUnauth := httptest.NewRecorder()
	h.ServeHTTP(rrUnauth, httptest.NewRequest(http.MethodPost, "/admin/policy/activate", bytes.NewReader(v2Raw)))
	if rrUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin token, got %d", rrUnauth.Code)
	}

	// Read-only admin lacking policy:activate -> 403 Forbidden.
	reqViewer := httptest.NewRequest(http.MethodPost, "/admin/policy/activate", bytes.NewReader(v2Raw))
	reqViewer.Header.Set("Authorization", "Bearer viewer-token")
	rrViewer := httptest.NewRecorder()
	h.ServeHTTP(rrViewer, reqViewer)
	if rrViewer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer without activate perm, got %d", rrViewer.Code)
	}

	// Authorized admin -> 200 activate, then 200 rollback.
	reqAct := httptest.NewRequest(http.MethodPost, "/admin/policy/activate", bytes.NewReader(v2Raw))
	reqAct.Header.Set("Authorization", "Bearer admin-secret-token")
	rrAct := httptest.NewRecorder()
	h.ServeHTTP(rrAct, reqAct)
	if rrAct.Code != http.StatusOK || mgr.Active().Generation != 2 {
		t.Fatalf("expected admin activate 200 gen=2, got code=%d body=%s", rrAct.Code, rrAct.Body.String())
	}

	reqRB := httptest.NewRequest(http.MethodPost, "/admin/policy/rollback", nil)
	reqRB.Header.Set("Authorization", "Bearer admin-secret-token")
	rrRB := httptest.NewRecorder()
	h.ServeHTTP(rrRB, reqRB)
	if rrRB.Code != http.StatusOK || mgr.Active().Generation != 1 {
		t.Fatalf("expected admin rollback 200 gen=1, got code=%d body=%s", rrRB.Code, rrRB.Body.String())
	}
}

func TestAdminRateLimitAndMTLSClientCert(t *testing.T) {
	pub, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	obs := observability.NewRecorder(nil, "")
	v1Raw := buildSignedTestELRP(t, "/v1/one", priv)
	b1, _ := artifacts.LoadBytes(v1Raw, artifacts.DefaultLoadConfig())
	snap1, _ := BuildSnapshot(context.Background(), 1, b1, SnapshotOptions{AllowPrivateBackend: true})
	mgr := NewManager(snap1, ManagerConfig{
		PublisherPubKey: pub,
		SnapshotOptions: SnapshotOptions{AllowPrivateBackend: true},
		Observability:   obs,
	})

	h := NewAdminHandler(AdminHandlerConfig{
		Manager:           mgr,
		Observability:     obs,
		Authenticator:     SingleTokenAdmin("adm-tok", "admin"),
		RequireClientCert: true,
		MaxAuthFailures:   2,
		FailureWindow:     time.Minute,
	})

	// Missing verified client cert -> 401 and increments failure limiter.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/admin/policy/status", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		req.Header.Set("Authorization", "Bearer adm-tok")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 without client cert, got %d", rr.Code)
		}
	}

	// 3rd attempt from same IP -> 429 rate limited.
	reqBlocked := httptest.NewRequest(http.MethodGet, "/admin/policy/status", nil)
	reqBlocked.RemoteAddr = "203.0.113.10:55555"
	reqBlocked.Header.Set("Authorization", "Bearer adm-tok")
	rrBlocked := httptest.NewRecorder()
	h.ServeHTTP(rrBlocked, reqBlocked)
	if rrBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated admin auth failures, got %d", rrBlocked.Code)
	}
}

func TestManagerRequiresPublisherKeyByDefault(t *testing.T) {
	_, priv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := buildSignedTestELRP(t, "/v1/one", priv)
	b1, err := artifacts.LoadBytes(raw, artifacts.DefaultLoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := BuildSnapshot(context.Background(), 1, b1, SnapshotOptions{AllowPrivateBackend: true})
	if err != nil {
		t.Fatal(err)
	}

	// Default Manager without PublisherPubKey and without AllowUnsignedArtifacts MUST fail closed.
	mgr := NewManager(snap1, ManagerConfig{
		SnapshotOptions: SnapshotOptions{AllowPrivateBackend: true},
	})
	if _, err := mgr.ActivateBytes(context.Background(), raw, "ops"); err == nil {
		t.Fatal("expected ActivateBytes to reject when no PublisherPubKey is configured by default")
	}
	if _, err := mgr.SetShadow(context.Background(), raw, "ops"); err == nil {
		t.Fatal("expected SetShadow to reject when no PublisherPubKey is configured by default")
	}
}

func TestManagerSignatureVerificationNegatives(t *testing.T) {
	trustedPub, trustedPriv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, unknownPriv, err := elcrypto.MLDSA65GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	trustedRaw := buildSignedTestELRP(t, "/v1/one", trustedPriv)
	b1, err := artifacts.LoadBytes(trustedRaw, artifacts.DefaultLoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := BuildSnapshot(context.Background(), 1, b1, SnapshotOptions{AllowPrivateBackend: true})
	if err != nil {
		t.Fatal(err)
	}

	// (a) RequireSignature=true without PublisherPubKey MUST fail even if AllowUnsignedArtifacts=true
	// and the artifact carries arbitrary non-empty signature bytes.
	fakeSigRaw := buildSignedTestELRP(t, "/v1/fake", nil)
	fakeSig := []byte("arbitrary-nonempty-unverified-signature")
	fakeSigRaw = fakeSigRaw[:len(fakeSigRaw)-4]
	fakeSigRaw = binary.BigEndian.AppendUint32(fakeSigRaw, uint32(len(fakeSig)))
	fakeSigRaw = append(fakeSigRaw, fakeSig...)

	mgrReqNoKey := NewManager(snap1, ManagerConfig{
		LoadConfig:             artifacts.LoadConfig{RequireSignature: true},
		AllowUnsignedArtifacts: true,
		SnapshotOptions:        SnapshotOptions{AllowPrivateBackend: true},
	})
	if _, err := mgrReqNoKey.ActivateBytes(context.Background(), fakeSigRaw, "ops"); err == nil {
		t.Fatal("expected RequireSignature without PublisherPubKey to reject arbitrary signature")
	}
	if _, err := mgrReqNoKey.SetShadow(context.Background(), fakeSigRaw, "ops"); err == nil {
		t.Fatal("expected SetShadow to reject RequireSignature without PublisherPubKey")
	}

	// (b) Bundle signed by unknown keypair rejected.
	mgrTrusted := NewManager(snap1, ManagerConfig{
		PublisherPubKey: trustedPub,
		SnapshotOptions: SnapshotOptions{AllowPrivateBackend: true},
	})
	unknownRaw := buildSignedTestELRP(t, "/v1/unknown", unknownPriv)
	if _, err := mgrTrusted.ActivateBytes(context.Background(), unknownRaw, "ops"); err == nil {
		t.Fatal("expected bundle signed by unknown publisher key to be rejected")
	}

	// (c) Corrupted signature bytes rejected.
	corruptRaw := append([]byte(nil), trustedRaw...)
	corruptRaw[len(corruptRaw)-1] ^= 0xff
	if _, err := mgrTrusted.ActivateBytes(context.Background(), corruptRaw, "ops"); err == nil {
		t.Fatal("expected bundle with corrupted signature bytes to be rejected")
	}

	// (d) Invalid PublisherPubKey length rejected.
	mgrBadKey := NewManager(snap1, ManagerConfig{
		PublisherPubKey: []byte("too-short"),
		SnapshotOptions: SnapshotOptions{AllowPrivateBackend: true},
	})
	if _, err := mgrBadKey.ActivateBytes(context.Background(), trustedRaw, "ops"); err == nil {
		t.Fatal("expected invalid publisher public key length to be rejected")
	}
}
