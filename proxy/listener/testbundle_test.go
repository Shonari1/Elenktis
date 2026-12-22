package listener

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"elenktis/internal/version"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
)

func appendBinStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func buildTestBundle(t *testing.T, backendURL, tlsMode, authMode string) *artifacts.VerifiedBundle {
	t.Helper()
	u, err := url.Parse(backendURL)
	if err != nil {
		t.Fatal(err)
	}

	var meta []byte
	meta = appendBinStr(meta, "edge_test")
	meta = binary.BigEndian.AppendUint32(meta, 0)

	var emptyU32 []byte
	emptyU32 = binary.BigEndian.AppendUint32(emptyU32, 0)

	titleConstraint := &blueprint.ConstraintSpec{
		Expr: "length(title) >= 3 && length(title) <= 40",
		AST: &blueprint.PredicateNode{
			Op:  "binary",
			Str: "&&",
			Left: &blueprint.PredicateNode{
				Op:  "binary",
				Str: ">=",
				Left: &blueprint.PredicateNode{
					Op:   "call",
					Arg:  &blueprint.PredicateNode{Op: "ident", Str: "length"},
					Args: []*blueprint.PredicateNode{{Op: "ident", Str: "title"}},
				},
				Right: &blueprint.PredicateNode{Op: "lit", Kind: "int", Int: 3},
			},
			Right: &blueprint.PredicateNode{
				Op:  "binary",
				Str: "<=",
				Left: &blueprint.PredicateNode{
					Op:   "call",
					Arg:  &blueprint.PredicateNode{Op: "ident", Str: "length"},
					Args: []*blueprint.PredicateNode{{Op: "ident", Str: "title"}},
				},
				Right: &blueprint.PredicateNode{Op: "lit", Kind: "int", Int: 40},
			},
		},
	}

	authzSpec := &blueprint.AuthorizeSpec{
		Required: true,
		Expr:     "subject.authenticated && subject.id == resource.owner_id",
		AST: &blueprint.PredicateNode{
			Op:  "binary",
			Str: "&&",
			Left: &blueprint.PredicateNode{
				Op:  "member",
				Str: "authenticated",
				Arg: &blueprint.PredicateNode{Op: "ident", Str: "subject"},
			},
			Right: &blueprint.PredicateNode{
				Op:  "binary",
				Str: "==",
				Left: &blueprint.PredicateNode{
					Op:  "member",
					Str: "id",
					Arg: &blueprint.PredicateNode{Op: "ident", Str: "subject"},
				},
				Right: &blueprint.PredicateNode{
					Op:  "member",
					Str: "owner_id",
					Arg: &blueprint.PredicateNode{Op: "ident", Str: "resource"},
				},
			},
		},
	}

	sigMode := "required"
	if authMode == "none" {
		sigMode = "disabled"
	}

	man := blueprint.Manifest{
		SchemaVersion: blueprint.ManifestSchemaVersion,
		Module:        "edge_test",
		Backends: []blueprint.BackendSpec{{
			Name:             "BackendAPI",
			Module:           "edge_test",
			Pub:              true,
			Origin:           backendURL,
			Scheme:           u.Scheme,
			Host:             u.Host,
			TLS:              tlsMode,
			ConnectTimeoutNs: int64(time.Second),
			RequestTimeoutNs: int64(2 * time.Second),
			MaxConnections:   32,
			AllowRedirects:   false,
		}},
		Proxies: []blueprint.ProxySpec{{
			Name:       "Edge",
			Module:     "edge_test",
			Pub:        true,
			Listen:     "127.0.0.1:9001",
			UseBackend: "BackendAPI",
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
				Name:            "UpdateDoc",
				ID:              "docs.update.v1",
				Method:          "POST",
				Path:            "/v1/docs/{id}",
				CanonicalPath:   "/v1/docs/{id}",
				Segments:        []blueprint.RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "docs"}, {Kind: "param", Value: "id"}},
				ContentType:     "application/json",
				Authentication:  authMode,
				Signature:       sigMode,
				UnknownFields:   "reject",
				DuplicateFields: "reject",
				ForwardTo:       "BackendAPI",
				Body: []blueprint.FieldSpec{{
					Name:       "title",
					Type:       "String",
					Required:   true,
					Constraint: titleConstraint,
				}},
				ReplayProtection: &blueprint.ReplaySpec{
					Enabled:       true,
					NonceRequired: true,
					MaxAgeNs:      int64(60 * time.Second),
					ClockSkewNs:   int64(5 * time.Second),
					Store:         "memory",
				},
				Authorize: authzSpec,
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

	var hdr []byte
	hdr = append(hdr, version.ArtifactMagic[:]...)
	hdr = append(hdr, byte(artifacts.KindELRP))
	hdr = binary.BigEndian.AppendUint16(hdr, version.ArtifactFormatVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, version.BytecodeVersion)
	hdr = appendBinStr(hdr, version.LanguageVersion)
	hdr = appendBinStr(hdr, "test-build")
	hdr = appendBinStr(hdr, version.TargetVMVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(secs)))

	curOff := uint64(len(hdr) + len(secs)*20)
	raw := append([]byte(nil), hdr...)
	for _, s := range secs {
		raw = binary.BigEndian.AppendUint16(raw, uint16(s.kind))
		raw = binary.BigEndian.AppendUint16(raw, 0x0001)
		raw = binary.BigEndian.AppendUint64(raw, curOff)
		raw = binary.BigEndian.AppendUint64(raw, uint64(len(s.data)))
		curOff += uint64(len(s.data))
	}
	for _, s := range secs {
		raw = append(raw, s.data...)
	}
	digest := sha512.Sum512(raw)
	raw = append(raw, digest[:]...)
	raw = binary.BigEndian.AppendUint32(raw, 0)

	bundle, err := artifacts.LoadBytes(raw, artifacts.DefaultLoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}
