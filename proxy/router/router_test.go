package router

import (
	"strings"
	"testing"

	"elenktis/proxy/blueprint"
)

func TestRouterMatchAndNotFound(t *testing.T) {
	m := &blueprint.Manifest{
		SchemaVersion: blueprint.ManifestSchemaVersion,
		Module:        "app",
		Backends: []blueprint.BackendSpec{{
			Name:             "API",
			Module:           "app",
			Origin:           "https://api.internal",
			TLS:              "required",
			ConnectTimeoutNs: 1_000_000_000,
		}},
		Proxies: []blueprint.ProxySpec{{
			Name:       "Edge",
			Module:     "app",
			Listen:     "127.0.0.1:8080",
			UseBackend: "API",
			Limits: blueprint.LimitsSpec{
				MaxHeaderBytes: 16384, MaxBodyBytes: 4096, MaxResponseBytes: 4096, MaxQueryBytes: 1024,
				MaxConcurrentRequests: 10, MaxTasksPerRequest: 4, MaxHookFuel: 1000, MaxHookMemoryBytes: 4096,
				RequestTimeoutNs: 1_000_000_000, QueueCapacity: 10, MaxJSONDepth: 16, MaxArrayItems: 64,
			},
			Requests: []blueprint.RequestSpec{
				{
					Name: "GetUser", ID: "users.get", Method: "GET", Path: "/users/{id}", CanonicalPath: "/users/{id}",
					Segments:       []blueprint.RouteSegment{{Kind: "literal", Value: "users"}, {Kind: "param", Value: "id"}},
					Authentication: "jwt", Signature: "required", UnknownFields: "reject", DuplicateFields: "reject", ForwardTo: "API",
				},
			},
		}},
	}
	reg, err := blueprint.NewRegistry(m)
	if err != nil {
		t.Fatal(err)
	}

	res, err := Match(reg, "", "GET", "/users/u99")
	if err != nil || res.Route.Request.ID != "users.get" || res.Params["id"] != "u99" {
		t.Fatalf("unexpected match result: res=%+v err=%v", res, err)
	}

	if _, err := Match(reg, "", "POST", "/users/u99"); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_ROUTE_NOT_FOUND") {
		t.Fatalf("expected 404 ELEN_PROXY_ROUTE_NOT_FOUND on wrong method, got %v", err)
	}
}
