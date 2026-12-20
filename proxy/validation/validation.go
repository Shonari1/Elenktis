package validation

import (
	"fmt"
	"net/url"
	"strings"

	"elenktis/proxy/blueprint"
	"elenktis/proxy/normalize"
	"elenktis/runtime/errors"
	"elenktis/stdlib/encoding"
)

// ValidatedPayload holds exact validated headers, query, body values and canonical serialized bytes.
type ValidatedPayload struct {
	Headers        map[string]any
	Query          map[string]any
	Body           map[string]any
	NormalizedJSON []byte
	CanonicalBody  []byte
}

// ValidateRequest enforces strict content-type, single-pass strict JSON/form parsing,
// unknown/duplicate field policies, exact type matching, and where constraints.
func ValidateRequest(req *normalize.NormalizedRequest, spec blueprint.RequestSpec, lim blueprint.LimitsSpec) (*ValidatedPayload, error) {
	out := &ValidatedPayload{
		Headers: make(map[string]any),
		Query:   make(map[string]any),
		Body:    make(map[string]any),
	}

	if err := validateHeaderFields(req, spec.Headers, out.Headers); err != nil {
		return nil, err
	}
	if err := validateKeyValueFields(req.QueryParams, spec.Query, spec.UnknownFields, spec.DuplicateFields, out.Query, "query parameter"); err != nil {
		return nil, err
	}

	expectedCT := normalizeCT(spec.ContentType)
	if expectedCT != "" && req.ContentType != "" && req.ContentType != expectedCT {
		return nil, errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia,
			fmt.Sprintf("unsupported Content-Type %q (expected %q)", req.ContentType, expectedCT))
	}

	if len(spec.Body) == 0 {
		if len(req.Body) == 0 {
			return out, nil
		}
		if spec.UnknownFields != "ignore" {
			return nil, errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, "unexpected request body: route does not declare a body schema")
		}
		effectiveCT := expectedCT
		if effectiveCT == "" {
			effectiveCT = req.ContentType
		}
		switch {
		case effectiveCT == "" || isJSONMediaType(effectiveCT):
			obj, canon, err := decodeAndReencodeJSON(req.Body, nil, "ignore", lim, out.Body, false)
			if err != nil {
				return nil, err
			}
			out.Body = obj
			out.NormalizedJSON = canon
			out.CanonicalBody = canon
		case effectiveCT == "application/x-www-form-urlencoded":
			canonForm, err := decodeAndValidateFormBody(req.Body, nil, "ignore", spec.DuplicateFields, out.Body)
			if err != nil {
				return nil, err
			}
			out.CanonicalBody = canonForm
		default:
			return nil, errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia,
				fmt.Sprintf("unsupported request Content-Type %q", effectiveCT))
		}
		return out, nil
	}

	if expectedCT != "" && req.ContentType != expectedCT {
		return nil, errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia,
			fmt.Sprintf("unsupported Content-Type %q (expected %q)", req.ContentType, expectedCT))
	}
	if expectedCT == "" && req.ContentType != "" && !isJSONMediaType(req.ContentType) {
		return nil, errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia,
			fmt.Sprintf("unsupported Content-Type %q (expected application/json)", req.ContentType))
	}
	if len(req.Body) == 0 {
		return nil, errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, "missing required request body")
	}

	switch {
	case expectedCT == "" || isJSONMediaType(expectedCT):
		obj, canon, err := decodeAndReencodeJSON(req.Body, spec.Body, spec.UnknownFields, lim, out.Body, true)
		if err != nil {
			return nil, err
		}
		out.Body = obj
		out.NormalizedJSON = canon
		out.CanonicalBody = canon
	case expectedCT == "application/x-www-form-urlencoded":
		canonForm, err := decodeAndValidateFormBody(req.Body, spec.Body, spec.UnknownFields, spec.DuplicateFields, out.Body)
		if err != nil {
			return nil, err
		}
		out.CanonicalBody = canonForm
	default:
		return nil, errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia,
			fmt.Sprintf("unsupported structured body Content-Type %q", expectedCT))
	}
	return out, nil
}

func decodeAndReencodeJSON(raw []byte, fields []blueprint.FieldSpec, unknownPolicy string, lim blueprint.LimitsSpec, dst map[string]any, validateSchema bool) (map[string]any, []byte, error) {
	strictLim := encoding.StrictJSONLimits{
		MaxBytes:       int(lim.MaxBodyBytes),
		MaxDepth:       int(lim.MaxJSONDepth),
		MaxArrayLength: int(lim.MaxArrayItems),
		MaxObjectKeys:  4096,
	}
	parsed, err := encoding.DecodeJSONStrict(raw, strictLim)
	if err != nil {
		return nil, nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, err.Error())
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return nil, nil, errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, "JSON request body must be an object")
	}
	if validateSchema {
		if err := validateObjectAgainstFields(obj, fields, unknownPolicy, dst); err != nil {
			return nil, nil, err
		}
	} else {
		for k, v := range obj {
			dst[k] = v
		}
	}
	canon, err := encoding.EncodeJSONStrict(dst)
	if err != nil {
		return nil, nil, errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, "failed encoding canonical JSON body")
	}
	b := []byte(canon)
	return dst, b, nil
}

const maxFormFields = 1024

func decodeAndValidateFormBody(raw []byte, fields []blueprint.FieldSpec, unknownPolicy, dupPolicy string, dst map[string]any) ([]byte, error) {
	bodyStr := string(raw)
	if strings.Contains(bodyStr, ";") || containsCtlString(bodyStr) {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "disallowed character in form body")
	}
	if strings.Count(bodyStr, "&") >= maxFormFields {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "form body exceeds maximum field count")
	}
	vals, err := url.ParseQuery(bodyStr)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "malformed form-urlencoded body").WithCause(err)
	}
	if len(vals) > maxFormFields {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "form body exceeds maximum field count")
	}
	if err := validateKeyValueFields(vals, fields, unknownPolicy, dupPolicy, dst, "body field"); err != nil {
		return nil, err
	}
	canonVals := make(url.Values)
	if unknownPolicy == "ignore" {
		for k, vs := range vals {
			if len(vs) > 0 {
				if dupPolicy == "last" {
					canonVals.Set(k, vs[len(vs)-1])
				} else {
					canonVals.Set(k, vs[0])
				}
			}
		}
	} else {
		for _, f := range fields {
			if vs := vals[f.Name]; len(vs) > 0 {
				if dupPolicy == "last" {
					canonVals.Set(f.Name, vs[len(vs)-1])
				} else {
					canonVals.Set(f.Name, vs[0])
				}
			}
		}
	}
	return []byte(canonVals.Encode()), nil
}

func validateHeaderFields(req *normalize.NormalizedRequest, fields []blueprint.FieldSpec, dst map[string]any) error {
	for _, f := range fields {
		vals := req.Headers.Values(f.Name)
		if len(vals) > 1 {
			return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("duplicate header %q", f.Name))
		}
		if len(vals) == 0 || vals[0] == "" {
			if f.Required {
				return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("missing required header %q", f.Name))
			}
			continue
		}
		if err := checkType(vals[0], f.Type); err != nil {
			return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("header %q: %v", f.Name, err))
		}
		if err := checkConstraint(f.Name, vals[0], f.Constraint, map[string]any{f.Name: vals[0]}); err != nil {
			return err
		}
		dst[f.Name] = vals[0]
	}
	return nil
}

func validateKeyValueFields(params url.Values, fields []blueprint.FieldSpec, unknownPolicy, dupPolicy string, dst map[string]any, kindLabel string) error {
	declared := make(map[string]blueprint.FieldSpec, len(fields))
	for _, f := range fields {
		declared[f.Name] = f
	}
	for k, vals := range params {
		if len(vals) > 1 && dupPolicy != "last" {
			return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("duplicate %s %q rejected", kindLabel, k))
		}
		if _, ok := declared[k]; !ok && unknownPolicy != "ignore" {
			return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("unknown %s %q rejected", kindLabel, k))
		}
	}
	for _, f := range fields {
		vals := params[f.Name]
		if len(vals) == 0 {
			if f.Required {
				return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("missing required %s %q", kindLabel, f.Name))
			}
			continue
		}
		raw := vals[0]
		if dupPolicy == "last" {
			raw = vals[len(vals)-1]
		}
		typed, err := parseTypedQueryScalar(raw, f.Type)
		if err != nil {
			return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("%s %q: %v", kindLabel, f.Name, err))
		}
		dst[f.Name] = typed
	}
	for _, f := range fields {
		if val, ok := dst[f.Name]; ok {
			if err := checkConstraint(f.Name, val, f.Constraint, dst); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateObjectAgainstFields(obj map[string]any, fields []blueprint.FieldSpec, unknownPolicy string, dst map[string]any) error {
	declared := make(map[string]blueprint.FieldSpec, len(fields))
	for _, f := range fields {
		declared[f.Name] = f
	}
	if unknownPolicy != "ignore" {
		for k := range obj {
			if _, ok := declared[k]; !ok {
				return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("unknown body field %q rejected", k))
			}
		}
	}
	for _, f := range fields {
		val, exists := obj[f.Name]
		if !exists {
			if f.Required {
				return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("missing required body field %q", f.Name))
			}
			continue
		}
		if val == nil {
			if f.Required {
				return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("missing required body field %q", f.Name))
			}
			if !isOptionalType(f.Type) {
				return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("field %q: unexpected null for non-optional %s", f.Name, f.Type))
			}
			dst[f.Name] = nil
			continue
		}
		if err := checkType(val, f.Type); err != nil {
			return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("field %q: %v", f.Name, err))
		}
		dst[f.Name] = val
	}
	if unknownPolicy == "ignore" {
		for k, v := range obj {
			if _, ok := declared[k]; !ok {
				dst[k] = v
			}
		}
	}
	for _, f := range fields {
		if val, ok := dst[f.Name]; ok && val != nil {
			if err := checkConstraint(f.Name, val, f.Constraint, dst); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkConstraint(fieldName string, val any, c *blueprint.ConstraintSpec, env map[string]any) error {
	if c == nil || c.AST == nil {
		return nil
	}
	res, err := EvalPredicate(c.AST, env)
	if err != nil {
		return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("constraint error on %q", fieldName)).WithCause(err)
	}
	ok, isBool := res.(bool)
	if !isBool || !ok {
		return errors.New(errors.CodeSchemaInvalid, errors.StatusSchemaInvalid, fmt.Sprintf("field %q failed schema constraint (%s)", fieldName, c.Expr))
	}
	return nil
}

func normalizeCT(ct string) string {
	ct = strings.TrimSpace(ct)
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = ct[:idx]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func isJSONMediaType(ct string) bool {
	return ct == "application/json" || strings.HasSuffix(ct, "+json")
}

func containsCtlString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}
