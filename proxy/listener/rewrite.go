package listener

import (
	"net/http"
	"net/url"
	"strings"

	"elenktis/proxy/blueprint"
)

var blockedRewriteHeaders = map[string]bool{
	"host":                  true,
	"content-length":        true,
	"transfer-encoding":     true,
	"connection":            true,
	"upgrade":               true,
	"te":                    true,
	"trailer":               true,
	"keep-alive":            true,
	"proxy-connection":      true,
	"proxy-authenticate":    true,
	"proxy-authorization":   true,
	"authorization":         true,
	"cookie":                true,
	"set-cookie":            true,
	"x-api-key":             true,
	"x-auth-token":          true,
	"x-elenktis-session":    true,
	"x-elenktis-subject":    true,
	"x-elenktis-nonce":      true,
	"x-elenktis-timestamp":  true,
	"x-elenktis-request-id": true,
	"signature":             true,
	"signature-input":       true,
	"content-digest":        true,
	"forwarded":             true,
	"x-forwarded-for":       true,
	"x-forwarded-host":      true,
	"x-forwarded-proto":     true,
	"x-forwarded-port":      true,
	"x-real-ip":             true,
	"x-device-managed":      true,
	"x-device-os-version":   true,
	"x-identity-groups":     true,
}

func isSafeRewriteHeader(name string) bool {
	lk := strings.ToLower(strings.TrimSpace(name))
	if lk == "" || strings.ContainsAny(lk, "\r\n\t\x00: ") {
		return false
	}
	if strings.HasPrefix(lk, "x-elenktis-internal-") || lk == "x-elenktis-mirror" {
		return false
	}
	return !blockedRewriteHeaders[lk]
}

// ApplyRewrite mutates forward path, raw query, and headers according to a validated RewriteSpec.
// Protected hop-by-hop, host, and authentication headers are never overwritten or renamed.
func ApplyRewrite(spec *blueprint.RewriteSpec, path, rawQuery string, hdrs http.Header) (string, string) {
	if spec == nil {
		return path, rawQuery
	}
	outPath := path
	if spec.StripPrefix != "" && strings.HasPrefix(outPath, spec.StripPrefix) {
		trimmed := strings.TrimPrefix(outPath, spec.StripPrefix)
		if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
			trimmed = "/" + trimmed
		}
		if !strings.Contains(trimmed, "..") && !strings.Contains(trimmed, "\\") && !strings.Contains(trimmed, "//") {
			outPath = trimmed
		}
	}
	outQuery := rawQuery
	if len(spec.AllowQueryParams) > 0 && rawQuery != "" {
		allowed := make(map[string]bool, len(spec.AllowQueryParams))
		for _, k := range spec.AllowQueryParams {
			allowed[k] = true
		}
		if vals, err := url.ParseQuery(rawQuery); err == nil {
			filtered := make(url.Values)
			for k, v := range vals {
				if allowed[k] {
					filtered[k] = v
				}
			}
			outQuery = filtered.Encode()
		} else {
			outQuery = ""
		}
	}
	if hdrs != nil {
		for _, name := range spec.StripHeaders {
			if isSafeRewriteHeader(name) {
				hdrs.Del(name)
			}
		}
		for from, to := range spec.RenameHeaders {
			if !isSafeRewriteHeader(from) || !isSafeRewriteHeader(to) {
				continue
			}
			if vals := hdrs.Values(from); len(vals) > 0 {
				hdrs.Del(from)
				hdrs.Del(to)
				for _, v := range vals {
					if !strings.ContainsAny(v, "\r\n\x00") {
						hdrs.Add(to, v)
					}
				}
			}
		}
		for k, v := range spec.AddHeaders {
			if isSafeRewriteHeader(k) && !strings.ContainsAny(v, "\r\n\x00") {
				hdrs.Set(k, v)
			}
		}
	}
	return outPath, outQuery
}
