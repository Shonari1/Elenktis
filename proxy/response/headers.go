package response

import (
	"net/http"
	"strconv"
	"strings"

	"elenktis/proxy/blueprint"
)

// ApplySecurityHeaders sets declarative browser/transport security headers when configured.
func ApplySecurityHeaders(h http.Header, sec *blueprint.SecurityHeadersSpec) {
	if h == nil || sec == nil {
		return
	}
	if v := strings.TrimSpace(sec.CSP); v != "" {
		h.Set("Content-Security-Policy", v)
	}
	if v := strings.TrimSpace(sec.HSTS); v != "" {
		h.Set("Strict-Transport-Security", v)
	}
	if v := strings.TrimSpace(sec.PermissionsPolicy); v != "" {
		h.Set("Permissions-Policy", v)
	}
	if v := strings.TrimSpace(sec.ReferrerPolicy); v != "" {
		h.Set("Referrer-Policy", v)
	}
	if v := strings.TrimSpace(sec.XFrameOptions); v != "" {
		h.Set("X-Frame-Options", v)
	}
}

// HandleCORS applies strict declarative CORS headers and handles OPTIONS preflight requests.
// It returns handled=true when the request was fully answered (e.g., preflight or rejected origin).
// Wildcard "*" origins are never allowed when AllowCredentials is true.
func HandleCORS(w http.ResponseWriter, r *http.Request, policy *blueprint.CORSPolicySpec) (handled bool) {
	handled, _ = HandleCORSWithStatus(w, r, policy)
	return handled
}

// HandleCORSWithStatus applies strict declarative CORS rules and returns the HTTP status
// written when handled is true so audit logs report 403 vs 204 accurately.
func HandleCORSWithStatus(w http.ResponseWriter, r *http.Request, policy *blueprint.CORSPolicySpec) (handled bool, status int) {
	if policy == nil || r == nil || w == nil {
		return false, 0
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false, 0
	}
	h := w.Header()
	h.Add("Vary", "Origin")
	matched, allowOriginHeader := matchCORSOrigin(origin, policy.AllowOrigins, policy.AllowCredentials)
	if !matched {
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusForbidden)
			return true, http.StatusForbidden
		}
		return false, 0
	}

	h.Set("Access-Control-Allow-Origin", allowOriginHeader)
	if policy.AllowCredentials && allowOriginHeader != "*" {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	if len(policy.ExposeHeaders) > 0 {
		h.Set("Access-Control-Expose-Headers", strings.Join(policy.ExposeHeaders, ", "))
	}

	if r.Method != http.MethodOptions || r.Header.Get("Access-Control-Request-Method") == "" {
		return false, 0
	}
	methods := policy.AllowMethods
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
	reqMethod := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
	if !containsFold(methods, reqMethod) {
		w.WriteHeader(http.StatusForbidden)
		return true, http.StatusForbidden
	}
	if reqHdrs := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")); reqHdrs != "" && len(policy.AllowHeaders) > 0 {
		for _, rh := range strings.Split(reqHdrs, ",") {
			if tok := strings.TrimSpace(rh); tok != "" && !containsFold(policy.AllowHeaders, tok) {
				w.WriteHeader(http.StatusForbidden)
				return true, http.StatusForbidden
			}
		}
	}
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	h.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
	if len(policy.AllowHeaders) > 0 {
		h.Set("Access-Control-Allow-Headers", strings.Join(policy.AllowHeaders, ", "))
	}
	if policy.MaxAgeSeconds > 0 {
		h.Set("Access-Control-Max-Age", strconv.Itoa(policy.MaxAgeSeconds))
	}
	w.WriteHeader(http.StatusNoContent)
	return true, http.StatusNoContent
}

func containsFold(items []string, target string) bool {
	for _, it := range items {
		if strings.EqualFold(strings.TrimSpace(it), target) {
			return true
		}
	}
	return false
}

func matchCORSOrigin(origin string, allowed []string, allowCredentials bool) (bool, string) {
	for _, raw := range allowed {
		cand := strings.TrimSpace(raw)
		if cand == "" {
			continue
		}
		if cand == "*" {
			if allowCredentials {
				continue
			}
			return true, "*"
		}
		if strings.EqualFold(cand, origin) {
			return true, origin
		}
	}
	return false, ""
}
