package blueprint

import (
	"bytes"
	"strings"
	"testing"
)

func sampleValidManifest() *Manifest {
	return &Manifest{
		SchemaVersion: ManifestSchemaVersion,
		Module:        "account_proxy",
		Backends: []BackendSpec{
			{
				Name:             "AccountService",
				Module:           "account_proxy",
				Pub:              true,
				Origin:           "https://account.internal",
				Scheme:           "https",
				Host:             "account.internal",
				TLS:              "required",
				ConnectTimeoutNs: 2_000_000_000,
				RequestTimeoutNs: 10_000_000_000,
				MaxConnections:   300,
				AllowRedirects:   false,
			},
		},
		Proxies: []ProxySpec{
			{
				Name:       "AccountProxy",
				Module:     "account_proxy",
				Pub:        true,
				Listen:     "0.0.0.0:9000",
				UseBackend: "AccountService",
				Limits: LimitsSpec{
					MaxHeaderBytes:        16384,
					MaxBodyBytes:          65536,
					MaxResponseBytes:      262144,
					MaxQueryBytes:         8192,
					MaxConcurrentRequests: 2000,
					MaxTasksPerRequest:    8,
					MaxHookFuel:           100000,
					MaxHookMemoryBytes:    2097152,
					RequestTimeoutNs:      10_000_000_000,
					QueueCapacity:         500,
					MaxJSONDepth:          64,
					MaxArrayItems:         1024,
				},
				Hooks: []HookBinding{
					{Stage: "after_schema_validation", Function: "validate_profile", Module: "account_proxy", FuncID: 0, ExpectsBody: true},
				},
				Requests: []RequestSpec{
					{
						Name:            "GetUser",
						ID:              "account.get_user.v1",
						Method:          "GET",
						Path:            "/v1/users/{id}",
						CanonicalPath:   "/v1/users/{id}",
						Segments:        []RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "users"}, {Kind: "param", Value: "id"}},
						Authentication:  "jwt",
						Signature:       "required",
						UnknownFields:   "reject",
						DuplicateFields: "reject",
						ForwardTo:       "AccountService",
						ReplayProtection: &ReplaySpec{
							Enabled:       true,
							NonceRequired: true,
							MaxAgeNs:      60_000_000_000,
							ClockSkewNs:   5_000_000_000,
							Store:         "distributed",
						},
						Authorize: &AuthorizeSpec{
							Required: true,
							Expr:     "subject.id == resource.owner_id",
							AST:      &PredicateNode{Op: "binary", Str: "=="},
						},
					},
					{
						Name:            "GetMe",
						ID:              "account.get_me.v1",
						Method:          "GET",
						Path:            "/v1/users/me",
						CanonicalPath:   "/v1/users/me",
						Segments:        []RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "users"}, {Kind: "literal", Value: "me"}},
						Authentication:  "session",
						Signature:       "required",
						UnknownFields:   "reject",
						DuplicateFields: "reject",
						ForwardTo:       "AccountService",
					},
				},
			},
		},
	}
}

func TestRegistryLookupAndRouteMatchingPriority(t *testing.T) {
	m := sampleValidManifest()
	raw, err := m.MarshalCanonical()
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	parsed, err := ParseManifest(raw)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	reg, err := NewRegistry(parsed)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Literal /v1/users/me must match GetMe rather than /v1/users/{id}.
	cr, params, ok := reg.MatchRoute("AccountProxy", "GET", "/v1/users/me")
	if !ok || cr.Request.ID != "account.get_me.v1" || len(params) != 0 {
		t.Fatalf("expected literal route GetMe, got %+v params=%v ok=%v", cr, params, ok)
	}

	cr, params, ok = reg.MatchRoute("AccountProxy", "GET", "/v1/users/usr_42/")
	if !ok || cr.Request.ID != "account.get_user.v1" || params["id"] != "usr_42" {
		t.Fatalf("expected param route GetUser with id=usr_42, got %+v params=%v ok=%v", cr, params, ok)
	}
}

func TestPublicManifestStripsInternalDetailsDeterministically(t *testing.T) {
	m := sampleValidManifest()
	pub1, err := m.MarshalPublicCanonical("deadbeef")
	if err != nil {
		t.Fatalf("MarshalPublicCanonical: %v", err)
	}
	pub2, err := m.MarshalPublicCanonical("deadbeef")
	if err != nil {
		t.Fatalf("MarshalPublicCanonical second pass: %v", err)
	}
	if !bytes.Equal(pub1, pub2) {
		t.Fatalf("public manifest non-deterministic")
	}
	s := string(pub1)
	for _, forbidden := range []string{
		"account.internal",
		"0.0.0.0:9000",
		"validate_profile",
		"forward_to",
		"use_backend",
		"subject.id",
		"distributed",
		"clock_skew_ns",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("public manifest leaked internal field/value %q:\n%s", forbidden, s)
		}
	}
	for _, expected := range []string{
		PublicManifestSchemaVersion,
		"account.get_user.v1",
		"account.get_me.v1",
		`"artifact_digest": "deadbeef"`,
	} {
		if !strings.Contains(s, expected) {
			t.Fatalf("public manifest missing expected value %q:\n%s", expected, s)
		}
	}
}

func TestRegistryRejectsInvalidManifests(t *testing.T) {
	base := func() *Manifest { return sampleValidManifest() }

	m1 := base()
	m1.Proxies[0].Requests[1].ID = m1.Proxies[0].Requests[0].ID
	if _, err := NewRegistry(m1); err == nil || !strings.Contains(err.Error(), "ELEN-PRX-0007") {
		t.Fatalf("expected ELEN-PRX-0007 on duplicate request id, got %v", err)
	}

	m2 := base()
	m2.Backends[0].AllowRedirects = true
	if _, err := NewRegistry(m2); err == nil || !strings.Contains(err.Error(), "ELEN-PRX-0003") {
		t.Fatalf("expected ELEN-PRX-0003 on allow_redirects=true, got %v", err)
	}

	m3 := base()
	m3.Proxies[0].Requests[1].CanonicalPath = "/v1/users/{other}"
	m3.Proxies[0].Requests[1].Segments = []RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "users"}, {Kind: "param", Value: "other"}}
	if _, err := NewRegistry(m3); err == nil || !strings.Contains(err.Error(), "ELEN-PRX-0010") {
		t.Fatalf("expected ELEN-PRX-0010 on ambiguous param tie, got %v", err)
	}

	m4 := base()
	m4.Proxies[0].Requests[0].ForwardTo = "MissingBackend"
	if _, err := NewRegistry(m4); err == nil || !strings.Contains(err.Error(), "ELEN-PRX-0005") {
		t.Fatalf("expected ELEN-PRX-0005 on missing backend, got %v", err)
	}
}
