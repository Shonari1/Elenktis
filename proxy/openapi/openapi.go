// Package openapi exports OpenAPI 3.1 specifications from Elenktis proxy manifests
// and scaffolds draft .elen request blocks from OpenAPI 3.x JSON documents.
package openapi

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"elenktis/proxy/blueprint"
)

type openAPIDoc struct {
	OpenAPI    string                    `json:"openapi"`
	Info       openAPIInfo               `json:"info"`
	Paths      map[string]map[string]any `json:"paths"`
	Components map[string]map[string]any `json:"components,omitempty"`
}

type openAPIInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

// ExportOpenAPI31 generates deterministic OpenAPI 3.1.0 JSON from a compiled proxy Manifest.
func ExportOpenAPI31(m *blueprint.Manifest) ([]byte, error) {
	if m == nil {
		return nil, fmt.Errorf("nil proxy manifest")
	}
	title := m.Module
	if title == "" {
		title = "elenktis-proxy"
	}
	doc := openAPIDoc{
		OpenAPI: "3.1.0",
		Info: openAPIInfo{
			Title:   title,
			Version: "1.0.0",
		},
		Paths: make(map[string]map[string]any),
		Components: map[string]map[string]any{
			"securitySchemes": {
				"bearerAuth":  map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
				"sessionAuth": map[string]any{"type": "apiKey", "in": "header", "name": "Authorization"},
				"mtlsAuth":    map[string]any{"type": "mutualTLS"},
			},
		},
	}

	for _, p := range m.Proxies {
		for _, r := range p.Requests {
			path := r.CanonicalPath
			if path == "" {
				path = r.Path
			}
			if path == "" {
				continue
			}
			method := strings.ToLower(r.Method)
			if doc.Paths[path] == nil {
				doc.Paths[path] = make(map[string]any)
			}
			op := map[string]any{
				"operationId": r.ID,
				"summary":     r.Name,
				"tags":        []string{p.Name},
				"responses": map[string]any{
					"200": map[string]any{"description": "OK"},
					"400": map[string]any{"description": "Validation error"},
					"401": map[string]any{"description": "Authentication or signature required"},
					"429": map[string]any{"description": "Rate limit or quota exceeded"},
				},
			}
			var params []map[string]any
			for _, seg := range r.Segments {
				if seg.Kind == "param" || seg.Kind == "wildcard" {
					params = append(params, map[string]any{
						"name":     seg.Value,
						"in":       "path",
						"required": true,
						"schema":   map[string]any{"type": "string"},
					})
				}
			}
			for _, q := range r.Query {
				params = append(params, map[string]any{
					"name":     q.Name,
					"in":       "query",
					"required": q.Required,
					"schema":   fieldToJSONSchema(q),
				})
			}
			for _, h := range r.Headers {
				params = append(params, map[string]any{
					"name":     h.Name,
					"in":       "header",
					"required": h.Required,
					"schema":   fieldToJSONSchema(h),
				})
			}
			if len(params) > 0 {
				op["parameters"] = params
			}
			if len(r.Body) > 0 {
				ct := r.ContentType
				if ct == "" {
					ct = "application/json"
				}
				props := make(map[string]any, len(r.Body))
				var reqFields []string
				for _, f := range r.Body {
					props[f.Name] = fieldToJSONSchema(f)
					if f.Required {
						reqFields = append(reqFields, f.Name)
					}
				}
				schema := map[string]any{"type": "object", "properties": props}
				if r.UnknownFields == "reject" {
					schema["additionalProperties"] = false
				}
				if len(reqFields) > 0 {
					sort.Strings(reqFields)
					schema["required"] = reqFields
				}
				op["requestBody"] = map[string]any{
					"required": true,
					"content":  map[string]any{ct: map[string]any{"schema": schema}},
				}
			}
			switch r.Authentication {
			case "jwt", "oidc", "introspection":
				op["security"] = []map[string][]string{{"bearerAuth": {}}}
			case "session":
				op["security"] = []map[string][]string{{"sessionAuth": {}}}
			case "mtls":
				op["security"] = []map[string][]string{{"mtlsAuth": {}}}
			}
			doc.Paths[path][method] = op
		}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ImportOpenAPIToElen parses an OpenAPI 3.x JSON document and emits a draft .elen proxy file.
func ImportOpenAPIToElen(raw []byte, proxyName, backendName string) (string, error) {
	var parsed struct {
		Info struct {
			Title string `json:"title"`
		} `json:"info"`
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Parameters  []struct {
				Name     string `json:"name"`
				In       string `json:"in"`
				Required bool   `json:"required"`
				Schema   struct {
					Type   string `json:"type"`
					Format string `json:"format"`
				} `json:"schema"`
			} `json:"parameters"`
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Required   []string `json:"required"`
						Properties map[string]struct {
							Type   string `json:"type"`
							Format string `json:"format"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("invalid OpenAPI JSON: %w", err)
	}
	if proxyName == "" {
		proxyName = sanitizeIdent(parsed.Info.Title, "ImportedProxy")
	} else {
		proxyName = sanitizeIdent(proxyName, "ImportedProxy")
	}
	if backendName == "" {
		backendName = "Upstream"
	} else {
		backendName = sanitizeIdent(backendName, "Upstream")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "module %s\n\n", strings.ToLower(proxyName))
	fmt.Fprintf(&b, "backend %s {\n    origin = \"https://api.example.com\"\n    tls = required\n    connect_timeout = 3s\n    request_timeout = 10s\n    max_connections = 64\n}\n\n", backendName)
	fmt.Fprintf(&b, "proxy %s {\n    listen = \"127.0.0.1:8443\"\n    use_backend = %s\n\n", proxyName, backendName)
	b.WriteString("    limits {\n        max_header_bytes = 16KB\n        max_body_bytes = 1MB\n        max_response_bytes = 4MB\n        request_timeout = 15s\n        rate_limit_rpm = 120\n    }\n\n")

	paths := make([]string, 0, len(parsed.Paths))
	for p := range parsed.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, path := range paths {
		ops := parsed.Paths[path]
		methods := make([]string, 0, len(ops))
		for m := range ops {
			methods = append(methods, strings.ToUpper(m))
		}
		sort.Strings(methods)
		for _, method := range methods {
			switch method {
			case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			default:
				continue
			}
			op := ops[strings.ToLower(method)]
			opID := op.OperationID
			if opID == "" {
				opID = strings.ToLower(method) + "_" + strings.Trim(strings.ReplaceAll(path, "/", "_"), "_")
			}
			reqName := sanitizeIdent(opID, "Route")
			fmt.Fprintf(&b, "    request %s {\n", reqName)
			fmt.Fprintf(&b, "        id = %q\n", opID)
			fmt.Fprintf(&b, "        method = %s\n", method)
			fmt.Fprintf(&b, "        path = %q\n", path)
			b.WriteString("        authentication = session\n")
			b.WriteString("        signature = required\n")
			b.WriteString("        unknown_fields = reject\n")
			b.WriteString("        duplicate_fields = reject\n")
			b.WriteString("        replay_protection {\n            enabled = true\n            nonce_required = true\n            max_age = 60s\n            store = memory\n        }\n")
			var queryLines []string
			for _, param := range op.Parameters {
				if param.In == "query" {
					t := jsonSchemaToElenType(param.Schema.Type, param.Schema.Format)
					if !param.Required {
						t += "?"
					}
					queryLines = append(queryLines, fmt.Sprintf("            %s: %s", sanitizeField(param.Name), t))
				}
			}
			if len(queryLines) > 0 {
				b.WriteString("        query {\n" + strings.Join(queryLines, "\n") + "\n        }\n")
			}
			if jsonBody, ok := op.RequestBody.Content["application/json"]; ok && len(jsonBody.Schema.Properties) > 0 {
				reqSet := make(map[string]bool, len(jsonBody.Schema.Required))
				for _, rk := range jsonBody.Schema.Required {
					reqSet[rk] = true
				}
				keys := make([]string, 0, len(jsonBody.Schema.Properties))
				for k := range jsonBody.Schema.Properties {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				b.WriteString("        content_type = \"application/json\"\n        body {\n")
				for _, k := range keys {
					prop := jsonBody.Schema.Properties[k]
					t := jsonSchemaToElenType(prop.Type, prop.Format)
					if !reqSet[k] {
						t += "?"
					}
					fmt.Fprintf(&b, "            %s: %s\n", sanitizeField(k), t)
				}
				b.WriteString("        }\n")
			}
			b.WriteString("    }\n\n")
		}
	}
	b.WriteString("}\n")
	return b.String(), nil
}

func fieldToJSONSchema(f blueprint.FieldSpec) map[string]any {
	base := strings.TrimSuffix(f.Type, "?")
	switch base {
	case "Bool":
		return map[string]any{"type": "boolean"}
	case "I8", "I16", "I32", "I64", "Int", "U8", "U16", "U32", "U64", "UInt":
		return map[string]any{"type": "integer"}
	case "F32", "F64":
		return map[string]any{"type": "number"}
	case "UUID":
		return map[string]any{"type": "string", "format": "uuid"}
	case "Timestamp":
		return map[string]any{"type": "string", "format": "date-time"}
	case "URL":
		return map[string]any{"type": "string", "format": "uri"}
	default:
		if strings.HasPrefix(base, "[") && strings.HasSuffix(base, "]") {
			return map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
		}
		return map[string]any{"type": "string"}
	}
}

func jsonSchemaToElenType(typ, format string) string {
	switch format {
	case "uuid":
		return "UUID"
	case "date-time":
		return "Timestamp"
	case "uri":
		return "URL"
	}
	switch typ {
	case "boolean":
		return "Bool"
	case "integer":
		return "Int"
	case "number":
		return "F64"
	case "array":
		return "[String]"
	default:
		return "String"
	}
}

func sanitizeIdent(raw, fallback string) string {
	var parts []string
	var cur strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			parts = append(parts, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	if len(parts) == 0 {
		return fallback
	}
	for i, p := range parts {
		r, size := utf8.DecodeRuneInString(p)
		parts[i] = string(unicode.ToUpper(r)) + p[size:]
	}
	out := strings.Join(parts, "")
	first, _ := utf8.DecodeRuneInString(out)
	if unicode.IsDigit(first) {
		out = "R" + out
	}
	return out
}

func sanitizeField(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "field"
	}
	if unicode.IsDigit(rune(out[0])) {
		return "f_" + out
	}
	return out
}
