package openapi

import (
	"encoding/json"
	"strings"
	"testing"

	"elenktis/proxy/blueprint"
)

func TestExportAndImportOpenAPI(t *testing.T) {
	m := &blueprint.Manifest{
		SchemaVersion: blueprint.ManifestSchemaVersion,
		Module:        "shop",
		Backends: []blueprint.BackendSpec{
			{Name: "Api", Origin: "https://api.example.com", TLS: "required", RequestTimeoutNs: 5e9},
		},
		Proxies: []blueprint.ProxySpec{
			{
				Name:   "ShopProxy",
				Listen: "127.0.0.1:8443",
				Requests: []blueprint.RequestSpec{
					{
						Name:            "CreateOrder",
						ID:              "orders_create",
						Method:          "POST",
						Path:            "/v1/orders/{id}",
						CanonicalPath:   "/v1/orders/{id}",
						Segments:        []blueprint.RouteSegment{{Kind: "literal", Value: "v1"}, {Kind: "literal", Value: "orders"}, {Kind: "param", Value: "id"}},
						ContentType:     "application/json",
						Authentication:  "jwt",
						UnknownFields:   "reject",
						DuplicateFields: "reject",
						Body: []blueprint.FieldSpec{
							{Name: "sku", Type: "String", Required: true},
							{Name: "qty", Type: "Int", Required: false},
						},
					},
				},
			},
		},
	}

	raw, err := ExportOpenAPI31(m)
	if err != nil {
		t.Fatalf("ExportOpenAPI31 failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid exported JSON: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("expected OpenAPI 3.1.0, got %v", doc["openapi"])
	}

	elenSrc, err := ImportOpenAPIToElen(raw, "ImportedShop", "Api")
	if err != nil {
		t.Fatalf("ImportOpenAPIToElen failed: %v", err)
	}
	for _, want := range []string{"proxy ImportedShop", "request OrdersCreate", "method = POST", "sku: String", "qty: Int?"} {
		if !strings.Contains(elenSrc, want) {
			t.Fatalf("expected %q in generated .elen:\n%s", want, elenSrc)
		}
	}
}
