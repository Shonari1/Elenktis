package response

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
)

const (
	redactedValue = "[REDACTED]"
	maxDLPDepth   = 64
)

var (
	emailPattern = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	ssnPattern   = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	tokenPattern = regexp.MustCompile(`(?i)\b(bearer\s+[a-z0-9._\-]{16,}|sk[_-][a-z0-9_\-]{12,}|ghp_[a-z0-9]{20,}|glpat-[a-z0-9_\-]{20,}|AIza[a-z0-9_\-]{20,}|eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,})\b`)
	stackPattern = regexp.MustCompile(`(?m)(goroutine \d+ \[|^\s+at\s+\S+\(|Traceback \(most recent call last\):)`)
)

// DefaultSensitiveFields lists keys always redacted when RedactPatterns is enabled.
var DefaultSensitiveFields = map[string]bool{
	"password":      true,
	"password_hash": true,
	"secret":        true,
	"client_secret": true,
	"api_key":       true,
	"access_token":  true,
	"refresh_token": true,
	"private_key":   true,
	"ssn":           true,
	"stack":         true,
	"stack_trace":   true,
}

// ApplyResponseDLP validates outbound JSON shape and strips/redacts sensitive fields.
// Non-JSON payloads pass through unchanged unless a Schema is explicitly required.
func ApplyResponseDLP(up *UpstreamResponse, policy *blueprint.ResponsePolicySpec) error {
	if up == nil || policy == nil || len(up.Body) == 0 {
		return nil
	}
	ct := strings.ToLower(up.Headers.Get("Content-Type"))
	trimmed := bytes.TrimSpace(up.Body)
	isJSON := strings.Contains(ct, "json") || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '['))
	if !isJSON {
		if len(policy.Schema) > 0 {
			return errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response is not JSON")
		}
		return nil
	}

	var doc any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		if len(policy.Schema) > 0 {
			return errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response JSON invalid").WithCause(err)
		}
		if policy.RedactPatterns {
			up.Body = []byte(redactString(string(up.Body)))
			up.Headers.Del("Content-Length")
		}
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		if len(policy.Schema) > 0 {
			return errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response contains trailing JSON content")
		}
		if policy.RedactPatterns {
			up.Body = []byte(redactString(string(up.Body)))
			up.Headers.Del("Content-Length")
		}
		return nil
	}

	if len(policy.Schema) > 0 {
		obj, ok := doc.(map[string]any)
		if !ok {
			return errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response JSON object required")
		}
		if err := checkResponseSchema(obj, policy.Schema); err != nil {
			return err
		}
	}

	allow := toLowerSet(policy.AllowFields)
	strip := toLowerSet(policy.StripFields)
	redact := toLowerSet(policy.RedactFields)
	cleaned := scrubValue(doc, allow, strip, redact, policy.RedactPatterns, true, 0)

	encoded, err := json.Marshal(cleaned)
	if err != nil {
		return errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "failed encoding sanitized response").WithCause(err)
	}
	up.Body = encoded
	up.Headers.Del("Content-Length")
	if up.Headers.Get("Content-Type") == "" {
		up.Headers.Set("Content-Type", "application/json; charset=utf-8")
	}
	return nil
}

func checkResponseSchema(obj map[string]any, fields []blueprint.FieldSpec) error {
	for _, f := range fields {
		v, exists := obj[f.Name]
		if !exists || v == nil {
			if f.Required {
				return errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "upstream response missing required field "+f.Name)
			}
			continue
		}
		if !matchesFieldType(v, f.Type) {
			return errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "upstream response field type mismatch: "+f.Name)
		}
	}
	return nil
}

func matchesFieldType(v any, typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "", "any":
		return true
	case "string", "str":
		_, ok := v.(string)
		return ok
	case "bool", "boolean":
		_, ok := v.(bool)
		return ok
	case "int", "int64", "uint", "uint64", "float", "float64", "number":
		_, ok := v.(json.Number)
		if ok {
			return true
		}
		_, ok = v.(float64)
		return ok
	case "object", "map":
		_, ok := v.(map[string]any)
		return ok
	case "array", "list":
		_, ok := v.([]any)
		return ok
	default:
		return false
	}
}

func scrubValue(v any, allow, strip, redact map[string]bool, patterns bool, root bool, depth int) any {
	if depth >= maxDLPDepth {
		return redactedValue
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			if root && len(allow) > 0 && !allow[lk] {
				continue
			}
			if strip[lk] {
				continue
			}
			if redact[lk] || (patterns && DefaultSensitiveFields[lk]) {
				out[k] = redactedValue
				continue
			}
			out[k] = scrubValue(val, nil, strip, redact, patterns, false, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = scrubValue(item, nil, strip, redact, patterns, false, depth+1)
		}
		return out
	case string:
		if !patterns {
			return x
		}
		return redactString(x)
	default:
		return v
	}
}

// ScrubStreamBytes applies sensitive pattern redaction to streaming responses when RedactPatterns is enabled.
func ScrubStreamBytes(chunk []byte, policy *blueprint.ResponsePolicySpec) []byte {
	if policy == nil || !policy.RedactPatterns || len(chunk) == 0 {
		return chunk
	}
	return []byte(redactString(string(chunk)))
}

func redactString(s string) string {
	if stackPattern.MatchString(s) {
		return redactedValue
	}
	s = emailPattern.ReplaceAllString(s, redactedValue)
	s = ssnPattern.ReplaceAllString(s, redactedValue)
	s = tokenPattern.ReplaceAllString(s, redactedValue)
	return s
}

func toLowerSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]bool, len(items))
	for _, it := range items {
		if t := strings.ToLower(strings.TrimSpace(it)); t != "" {
			out[t] = true
		}
	}
	return out
}
