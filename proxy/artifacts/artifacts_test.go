package artifacts

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"elenktis/internal/version"
	"elenktis/proxy/blueprint"
)

type testSec struct {
	kind SectionKind
	data []byte
}

func appendStrBin(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func buildSyntheticArtifact(t *testing.T, kind ArtifactKind, secretInConst string, sig []byte) []byte {
	t.Helper()
	var meta []byte
	meta = appendStrBin(meta, "demo_proxy")
	meta = binary.BigEndian.AppendUint32(meta, 0)

	var typesSec []byte
	typesSec = binary.BigEndian.AppendUint32(typesSec, 0)

	var constSec []byte
	if secretInConst != "" {
		constSec = binary.BigEndian.AppendUint32(constSec, 1)
		constSec = append(constSec, 5, 6) // ConstString, TypeString
		constSec = appendStrBin(constSec, secretInConst)
	} else {
		constSec = binary.BigEndian.AppendUint32(constSec, 0)
	}

	var globalsSec []byte
	globalsSec = binary.BigEndian.AppendUint32(globalsSec, 0)

	var capsSec []byte
	capsSec = binary.BigEndian.AppendUint32(capsSec, 0)

	var fnSec []byte
	fnSec = binary.BigEndian.AppendUint32(fnSec, 1)
	fnSec = binary.BigEndian.AppendUint32(fnSec, 0) // ID 0
	fnSec = appendStrBin(fnSec, "demo_proxy")
	fnSec = appendStrBin(fnSec, "on_validate")
	fnSec = append(fnSec, 0, 0)                     // pub=false, async=false
	fnSec = binary.BigEndian.AppendUint16(fnSec, 0) // captures
	fnSec = binary.BigEndian.AppendUint32(fnSec, 2) // 2 params
	fnSec = append(fnSec, 25, 25)                   // TypeProxy, TypeProxy
	fnSec = append(fnSec, 25)                       // return TypeProxy
	fnSec = binary.BigEndian.AppendUint32(fnSec, 0) // locals
	fnSec = binary.BigEndian.AppendUint16(fnSec, 4) // maxStack
	fnSec = binary.BigEndian.AppendUint32(fnSec, 0) // codeOff
	fnSec = binary.BigEndian.AppendUint32(fnSec, 1) // codeLen
	fnSec = binary.BigEndian.AppendUint32(fnSec, 0) // dbgOff
	fnSec = binary.BigEndian.AppendUint32(fnSec, 0) // dbgCnt
	codeSec := []byte{0x01}

	man := blueprint.Manifest{
		SchemaVersion: blueprint.ManifestSchemaVersion,
		Module:        "demo_proxy",
		Backends: []blueprint.BackendSpec{{
			Name:             "BackendAPI",
			Module:           "demo_proxy",
			Pub:              true,
			Origin:           "https://api.internal",
			Scheme:           "https",
			Host:             "api.internal",
			TLS:              "required",
			ConnectTimeoutNs: 2_000_000_000,
			RequestTimeoutNs: 5_000_000_000,
			MaxConnections:   100,
		}},
		Proxies: []blueprint.ProxySpec{{
			Name:       "Edge",
			Module:     "demo_proxy",
			Pub:        true,
			Listen:     "127.0.0.1:9001",
			UseBackend: "BackendAPI",
			Limits: blueprint.LimitsSpec{
				MaxHeaderBytes:        16384,
				MaxBodyBytes:          65536,
				MaxResponseBytes:      262144,
				MaxQueryBytes:         8192,
				MaxConcurrentRequests: 250,
				MaxTasksPerRequest:    8,
				MaxHookFuel:           100000,
				MaxHookMemoryBytes:    2097152,
				RequestTimeoutNs:      5_000_000_000,
				QueueCapacity:         128,
				MaxJSONDepth:          64,
				MaxArrayItems:         1024,
			},
			Hooks: []blueprint.HookBinding{{
				Stage:       "after_schema_validation",
				Function:    "on_validate",
				Module:      "demo_proxy",
				FuncID:      0,
				ExpectsBody: true,
			}},
			Requests: []blueprint.RequestSpec{{
				Name:            "CreateItem",
				ID:              "items.create.v1",
				Method:          "POST",
				Path:            "/v1/items",
				CanonicalPath:   "/v1/items",
				Segments:        []blueprint.RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "items"}},
				ContentType:     "application/json",
				Authentication:  "jwt",
				Signature:       "required",
				UnknownFields:   "reject",
				DuplicateFields: "reject",
				ForwardTo:       "BackendAPI",
			}},
		}},
	}
	manBytes, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}

	secs := []testSec{
		{SecMetadata, meta},
		{SecTypes, typesSec},
		{SecConstants, constSec},
		{SecGlobals, globalsSec},
		{SecCapabilities, capsSec},
		{SecFunctions, fnSec},
		{SecBytecode, codeSec},
	}
	if kind == KindELRP {
		secs = append(secs, testSec{SecProxyManifest, manBytes})
	}

	var hdr []byte
	hdr = append(hdr, version.ArtifactMagic[:]...)
	hdr = append(hdr, byte(kind))
	hdr = binary.BigEndian.AppendUint16(hdr, version.ArtifactFormatVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, version.BytecodeVersion)
	hdr = appendStrBin(hdr, version.LanguageVersion)
	hdr = appendStrBin(hdr, "test-build")
	hdr = appendStrBin(hdr, version.TargetVMVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(secs)))

	curOff := uint64(len(hdr) + len(secs)*20)
	out := append([]byte(nil), hdr...)
	for _, s := range secs {
		out = binary.BigEndian.AppendUint16(out, uint16(s.kind))
		out = binary.BigEndian.AppendUint16(out, flagRequired)
		out = binary.BigEndian.AppendUint64(out, curOff)
		out = binary.BigEndian.AppendUint64(out, uint64(len(s.data)))
		curOff += uint64(len(s.data))
	}
	for _, s := range secs {
		out = append(out, s.data...)
	}
	digest := sha512.Sum512(out)
	out = append(out, digest[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(sig)))
	out = append(out, sig...)
	return out
}

func TestLoadBytesVerifiedELRP(t *testing.T) {
	raw := buildSyntheticArtifact(t, KindELRP, "", nil)
	if _, err := LoadBytes(raw, DefaultLoadConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0008") {
		t.Fatalf("expected DefaultLoadConfig to reject unsigned bundle with ELEN-ART-0008, got %v", err)
	}
	bundle, err := LoadBytes(raw, DevLoadConfig())
	if err != nil {
		t.Fatalf("LoadBytes with DevLoadConfig failed: %v", err)
	}
	if bundle.Header.Kind != ".elrp" || len(bundle.Header.DigestHex) != 128 {
		t.Fatalf("unexpected bundle header: %+v", bundle.Header)
	}
	if bundle.ModuleName != "demo_proxy" || len(bundle.Functions) != 1 || bundle.Functions[0].Name != "on_validate" {
		t.Fatalf("unexpected module/functions: mod=%q funcs=%+v", bundle.ModuleName, bundle.Functions)
	}
	cr, ok := bundle.Registry.RouteByID("items.create.v1")
	if !ok || cr.Backend.Origin != "https://api.internal" {
		t.Fatalf("unexpected route lookup: ok=%v cr=%+v", ok, cr)
	}
}

func TestLoadBytesRejectsTamperingSecretsAndNonELRP(t *testing.T) {
	raw := buildSyntheticArtifact(t, KindELRP, "", nil)

	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-40] ^= 0x01
	if _, err := LoadBytes(tampered, DevLoadConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0009") {
		t.Fatalf("expected ELEN-ART-0009 digest mismatch, got %v", err)
	}

	cfg := DefaultLoadConfig()
	if _, err := LoadBytes(raw, cfg); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0008") {
		t.Fatalf("expected ELEN-ART-0008 missing signature, got %v", err)
	}
	// Even zero-value LoadConfig fails closed when AllowUnsigned is false.
	if _, err := LoadBytes(raw, LoadConfig{}); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0008") {
		t.Fatalf("expected zero-value LoadConfig to reject unsigned bundle, got %v", err)
	}

	signed := buildSyntheticArtifact(t, KindELRP, "", []byte("sig-v1-test"))
	bundle, err := LoadBytes(signed, cfg)
	if err != nil || !bundle.Header.Signed || bundle.Header.SignatureBytes != len("sig-v1-test") {
		t.Fatalf("expected signed bundle to load, got err=%v bundle=%+v", err, bundle)
	}

	secretRaw := buildSyntheticArtifact(t, KindELRP, "sk_live_forbidden_secret_value", nil)
	if _, err := LoadBytes(secretRaw, DevLoadConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0010") {
		t.Fatalf("expected ELEN-ART-0010 forbidden secret error, got %v", err)
	}

	elbc := buildSyntheticArtifact(t, KindELBC, "", nil)
	if _, err := LoadBytes(elbc, DevLoadConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0004") {
		t.Fatalf("expected ELEN-ART-0004 for .elbc passed to proxy loader, got %v", err)
	}

	badSig := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(badSig[len(badSig)-4:], 99)
	if _, err := LoadBytes(badSig, DefaultLoadConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0008") {
		t.Fatalf("expected ELEN-ART-0008 on signature length mismatch, got %v", err)
	}
}

func TestLoadFileBoundsAndRegularFile(t *testing.T) {
	dir := t.TempDir()
	cfg := DevLoadConfig()
	cfg.MaxArtifactSize = 1024

	oversized := filepath.Join(dir, "huge.elrp")
	if err := os.WriteFile(oversized, make([]byte, cfg.MaxArtifactSize+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(oversized, cfg); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0003") {
		t.Fatalf("expected ELEN-ART-0003 for oversized file, got %v", err)
	}

	if _, err := LoadFile(dir, cfg); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0003") {
		t.Fatalf("expected ELEN-ART-0003 for non-regular directory path, got %v", err)
	}
}
