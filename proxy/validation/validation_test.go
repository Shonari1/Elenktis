package validation

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"elenktis/proxy/blueprint"
	"elenktis/proxy/normalize"
)

func TestValidationStrictJSONTypesUnknownDuplicatesAndWhere(t *testing.T) {
	spec := blueprint.RequestSpec{
		ID:              "acct.update.v1",
		ContentType:     "application/json",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
		Body: []blueprint.FieldSpec{
			{
				Name:     "name",
				Type:     "String",
				Required: true,
				Constraint: &blueprint.ConstraintSpec{
					Expr: "length(name) >= 2 && length(name) <= 20",
					AST: &blueprint.PredicateNode{
						Op: "binary", Str: "&&",
						Left: &blueprint.PredicateNode{
							Op: "binary", Str: ">=",
							Left:  &blueprint.PredicateNode{Op: "call", Arg: &blueprint.PredicateNode{Op: "ident", Str: "length"}, Args: []*blueprint.PredicateNode{{Op: "ident", Str: "name"}}},
							Right: &blueprint.PredicateNode{Op: "lit", Kind: "int", Int: 2},
						},
						Right: &blueprint.PredicateNode{
							Op: "binary", Str: "<=",
							Left:  &blueprint.PredicateNode{Op: "call", Arg: &blueprint.PredicateNode{Op: "ident", Str: "length"}, Args: []*blueprint.PredicateNode{{Op: "ident", Str: "name"}}},
							Right: &blueprint.PredicateNode{Op: "lit", Kind: "int", Int: 20},
						},
					},
				},
			},
			{Name: "age", Type: "Int", Required: false},
		},
	}
	lim := blueprint.LimitsSpec{MaxBodyBytes: 4096, MaxJSONDepth: 16, MaxArrayItems: 32}

	makeNorm := func(body string, ct string) *normalize.NormalizedRequest {
		return &normalize.NormalizedRequest{
			Method:      http.MethodPost,
			Headers:     make(http.Header),
			QueryParams: url.Values{},
			ContentType: ct,
			Body:        []byte(body),
		}
	}

	// 1. Valid request succeeds and emits canonical JSON.
	val, err := ValidateRequest(makeNorm(`{"name":"Alice","age":30}`, "application/json"), spec, lim)
	if err != nil || string(val.NormalizedJSON) == "" || val.Body["name"] != "Alice" {
		t.Fatalf("expected valid validation, got val=%+v err=%v", val, err)
	}

	// 2. Duplicate JSON key rejected (differential attack).
	if _, err := ValidateRequest(makeNorm(`{"name":"Alice","name":"Mallory"}`, "application/json"), spec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_MALFORMED_REQUEST") {
		t.Fatalf("expected duplicate JSON key rejection, got %v", err)
	}

	// 3. Unknown field rejected.
	if _, err := ValidateRequest(makeNorm(`{"name":"Alice","admin":true}`, "application/json"), spec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected unknown field rejection, got %v", err)
	}

	// 4. No type coercion: "30" rejected for Int.
	if _, err := ValidateRequest(makeNorm(`{"name":"Alice","age":"30"}`, "application/json"), spec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected no-coercion rejection, got %v", err)
	}

	// 5. Where constraint enforced (length < 2).
	if _, err := ValidateRequest(makeNorm(`{"name":"A"}`, "application/json"), spec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected where constraint rejection, got %v", err)
	}

	// 6. Wrong media type -> 415.
	if _, err := ValidateRequest(makeNorm(`{"name":"Alice"}`, "text/plain"), spec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNSUPPORTED_MEDIA") {
		t.Fatalf("expected 415 unsupported media rejection, got %v", err)
	}
}

func TestValidationStrictFailClosedEdgeCases(t *testing.T) {
	lim := blueprint.LimitsSpec{MaxBodyBytes: 4096, MaxJSONDepth: 16, MaxArrayItems: 32}

	// 1. Query-less route rejects undeclared query parameters.
	noQuerySpec := blueprint.RequestSpec{
		ID:              "items.list.v1",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
	}
	reqWithQuery := &normalize.NormalizedRequest{
		Method:      http.MethodGet,
		Headers:     make(http.Header),
		QueryParams: url.Values{"admin": {"1"}},
	}
	if _, err := ValidateRequest(reqWithQuery, noQuerySpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected unknown query parameter rejection on query-less route, got %v", err)
	}

	// 2. Body-less route rejects unexpected body when unknown_fields=reject.
	reqWithBody := &normalize.NormalizedRequest{
		Method:      http.MethodPost,
		Headers:     make(http.Header),
		QueryParams: url.Values{},
		ContentType: "application/json",
		Body:        []byte(`{"unexpected":true}`),
	}
	if _, err := ValidateRequest(reqWithBody, noQuerySpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected unexpected body rejection on body-less route, got %v", err)
	}

	// 3. Unsupported non-JSON structured media type fails closed (415) instead of passing raw body.
	xmlSpec := blueprint.RequestSpec{
		ID:              "xml.reject.v1",
		ContentType:     "application/xml",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
		Body:            []blueprint.FieldSpec{{Name: "name", Type: "String", Required: true}},
	}
	if _, err := ValidateRequest(&normalize.NormalizedRequest{
		Method:      http.MethodPost,
		Headers:     make(http.Header),
		QueryParams: url.Values{},
		ContentType: "application/xml",
		Body:        []byte(`<name>Alice</name>`),
	}, xmlSpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNSUPPORTED_MEDIA") {
		t.Fatalf("expected 415 fail-closed on unsupported structured content type, got %v", err)
	}

	// 4. application/x-www-form-urlencoded strictly validates fields and emits CanonicalBody.
	formSpec := blueprint.RequestSpec{
		ID:              "form.submit.v1",
		ContentType:     "application/x-www-form-urlencoded",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
		Body: []blueprint.FieldSpec{
			{Name: "count", Type: "U8", Required: true},
			{Name: "label", Type: "String", Required: true},
		},
	}
	val, err := ValidateRequest(&normalize.NormalizedRequest{
		Method:      http.MethodPost,
		Headers:     make(http.Header),
		QueryParams: url.Values{},
		ContentType: "application/x-www-form-urlencoded",
		Body:        []byte("label=hello%20world&count=7"),
	}, formSpec, lim)
	if err != nil || string(val.CanonicalBody) != "count=7&label=hello+world" {
		t.Fatalf("unexpected form validation result val=%+v err=%v", val, err)
	}
	if _, err := ValidateRequest(&normalize.NormalizedRequest{
		Method:      http.MethodPost,
		Headers:     make(http.Header),
		QueryParams: url.Values{},
		ContentType: "application/x-www-form-urlencoded",
		Body:        []byte("count=300&label=ok"),
	}, formSpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected U8 overflow rejection in form body, got %v", err)
	}

	// 5. Bit-width bounds, null on non-optional, and unknown schema types reject fail-closed.
	typedSpec := blueprint.RequestSpec{
		ID:              "typed.strict.v1",
		ContentType:     "application/json",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
		Body: []blueprint.FieldSpec{
			{Name: "tiny", Type: "I8", Required: true},
		},
	}
	makeJSON := func(s string) *normalize.NormalizedRequest {
		return &normalize.NormalizedRequest{
			Method:      http.MethodPost,
			Headers:     make(http.Header),
			QueryParams: url.Values{},
			ContentType: "application/json",
			Body:        []byte(s),
		}
	}
	if _, err := ValidateRequest(makeJSON(`{"tiny":128}`), typedSpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected I8 overflow rejection, got %v", err)
	}
	if _, err := ValidateRequest(makeJSON(`{"tiny":null}`), typedSpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected null rejection for non-optional I8, got %v", err)
	}
	unknownTypeSpec := blueprint.RequestSpec{
		ID:              "unknown.type.v1",
		ContentType:     "application/json",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
		Body:            []blueprint.FieldSpec{{Name: "x", Type: "CustomUnknownType", Required: true}},
	}
	if _, err := ValidateRequest(makeJSON(`{"x":"anything"}`), unknownTypeSpec, lim); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_SCHEMA_INVALID") {
		t.Fatalf("expected unknown schema type to fail closed, got %v", err)
	}
}
