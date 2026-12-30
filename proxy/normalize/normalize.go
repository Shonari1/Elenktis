package normalize

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"elenktis/runtime/errors"
)

// Limits bounds HTTP header, query, and body parsing to prevent smuggling and DoS.
type Limits struct {
	MaxHeaderBytes uint64
	MaxQueryBytes  uint64
	MaxBodyBytes   uint64
}

// NormalizedRequest holds a canonicalized, smuggling-checked inbound HTTP request.
type NormalizedRequest struct {
	Method        string
	Host          string
	RawPath       string
	CanonicalPath string
	RawQuery      string
	QueryParams   url.Values
	Headers       http.Header
	ContentType   string
	Body          []byte
	ClientIP      string
}

var allowedMethods = map[string]bool{
	http.MethodGet:     true,
	http.MethodPost:    true,
	http.MethodPut:     true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodHead:    true,
	http.MethodOptions: true,
}

var singletonSecurityHeaders = []string{
	"Authorization",
	"Signature",
	"Signature-Input",
	"Content-Digest",
	"X-Elenktis-Nonce",
	"X-Elenktis-Timestamp",
	"X-Elenktis-Request-Id",
	"X-Elenktis-Session",
	"Idempotency-Key",
	"Content-Type",
	"Cookie",
}

var strippedHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"x-forwarded-for":     true,
	"x-forwarded-host":    true,
	"x-forwarded-proto":   true,
	"x-forwarded-port":    true,
	"forwarded":           true,
	"x-real-ip":           true,
	"x-elenktis-subject":  true,
	"x-request-id":        true,
	"x-device-managed":    true,
	"x-device-os-version": true,
	"x-identity-groups":   true,
}

// ParseTrustedProxyCIDRs parses CIDR blocks or single IP addresses for trusted reverse proxies.
func ParseTrustedProxyCIDRs(entries []string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, ipNet, err := net.ParseCIDR(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", s, err)
			}
			nets = append(nets, ipNet)
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q", s)
		}
		bits := 128
		if v4 := ip.To4(); v4 != nil {
			ip = v4
			bits = 32
		}
		nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return nets, nil
}

// NormalizeRequest strictly validates and canonicalizes an inbound HTTP request before routing or forwarding.
func NormalizeRequest(r *http.Request, lim Limits) (*NormalizedRequest, error) {
	return NormalizeRequestWithConfig(r, lim, nil)
}

// NormalizeRequestWithConfig validates and canonicalizes an inbound HTTP request using trusted reverse-proxy CIDRs for client IP resolution.
func NormalizeRequestWithConfig(r *http.Request, lim Limits, trustedProxies []*net.IPNet) (*NormalizedRequest, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "malformed HTTP request")
	}
	if r.ProtoMajor < 1 || (r.ProtoMajor == 1 && r.ProtoMinor < 1) {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "HTTP/1.1 or newer is required")
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if !allowedMethods[method] {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "unsupported HTTP method")
	}
	if strings.TrimSpace(r.Host) == "" || len(r.Header.Values("Host")) > 1 || containsCtl(r.Host) {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "invalid or duplicate Host header")
	}
	if r.URL.User != nil || r.URL.Fragment != "" {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "URL userinfo and fragments are forbidden")
	}
	if r.URL.Host != "" && !strings.EqualFold(r.URL.Host, r.Host) {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "mismatched request-target authority and Host header")
	}

	if err := checkSmugglingAndHeaderLimits(r, lim); err != nil {
		return nil, err
	}

	canonPath, err := canonicalizeRequestPath(r.URL)
	if err != nil {
		return nil, err
	}

	if lim.MaxQueryBytes > 0 && uint64(len(r.URL.RawQuery)) > lim.MaxQueryBytes {
		return nil, errors.New(errors.CodePayloadTooLarge, errors.StatusPayloadTooLarge, "query string exceeds size limit")
	}
	if strings.Contains(r.URL.RawQuery, ";") || containsCtl(r.URL.RawQuery) {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "disallowed character in query string")
	}
	qVals, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "malformed query encoding").WithCause(err)
	}

	maxBody := lim.MaxBodyBytes
	if maxBody == 0 {
		maxBody = 65536
	}
	if r.ContentLength > int64(maxBody) {
		return nil, errors.New(errors.CodePayloadTooLarge, errors.StatusPayloadTooLarge, "request body exceeds limit")
	}
	var body []byte
	if r.Body != nil {
		lr := io.LimitReader(r.Body, int64(maxBody)+1)
		rawBody, readErr := io.ReadAll(lr)
		if readErr != nil {
			return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "failed to read request body").WithCause(readErr)
		}
		if uint64(len(rawBody)) > maxBody {
			return nil, errors.New(errors.CodePayloadTooLarge, errors.StatusPayloadTooLarge, "request body exceeds limit")
		}
		body = rawBody
	}

	return &NormalizedRequest{
		Method:        method,
		Host:          r.Host,
		RawPath:       r.URL.Path,
		CanonicalPath: canonPath,
		RawQuery:      r.URL.RawQuery,
		QueryParams:   qVals,
		Headers:       cleanHeaders(r.Header),
		ContentType:   normalizeMediaType(r.Header.Get("Content-Type")),
		Body:          body,
		ClientIP:      extractClientIPWithProxies(r, trustedProxies),
	}, nil
}

func checkSmugglingAndHeaderLimits(r *http.Request, lim Limits) error {
	hasTE := len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0
	hasCL := r.ContentLength >= 0 || len(r.Header.Values("Content-Length")) > 0
	if hasTE && hasCL {
		return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "conflicting Transfer-Encoding and Content-Length headers")
	}
	if len(r.Header.Values("Transfer-Encoding")) > 1 {
		return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "duplicate Transfer-Encoding headers")
	}
	if len(r.Header.Values("Content-Length")) > 1 {
		return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "duplicate Content-Length headers")
	}
	for _, te := range r.TransferEncoding {
		if !strings.EqualFold(strings.TrimSpace(te), "chunked") {
			return errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia, fmt.Sprintf("unsupported Transfer-Encoding %q", te))
		}
	}
	ceVals := r.Header.Values("Content-Encoding")
	if len(ceVals) > 1 {
		return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "duplicate Content-Encoding headers")
	}
	for _, rawCE := range ceVals {
		for _, tok := range strings.Split(rawCE, ",") {
			enc := strings.ToLower(strings.TrimSpace(tok))
			if enc != "" && enc != "identity" {
				return errors.New(errors.CodeUnsupportedMedia, errors.StatusUnsupportedMedia, "compressed request Content-Encoding is unsupported")
			}
		}
	}
	for _, h := range singletonSecurityHeaders {
		if len(r.Header.Values(h)) > 1 {
			return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, fmt.Sprintf("duplicate security header %q", h))
		}
	}

	var totalHeaderBytes uint64 = uint64(len(r.Method) + len(r.RequestURI) + len(r.Host))
	for name, vals := range r.Header {
		if containsCtl(name) {
			return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "control character in header name")
		}
		for _, v := range vals {
			if containsCtl(v) {
				return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "control character in header value")
			}
			totalHeaderBytes += uint64(len(name) + len(v) + 4)
		}
	}
	if lim.MaxHeaderBytes > 0 && totalHeaderBytes > lim.MaxHeaderBytes {
		return errors.New(errors.CodePayloadTooLarge, errors.StatusPayloadTooLarge, "request headers exceed size limit")
	}
	return nil
}

func canonicalizeRequestPath(u *url.URL) (string, error) {
	rawCheck := u.RawPath
	if rawCheck == "" {
		rawCheck = u.EscapedPath()
	}
	if err := checkPathEncoding(rawCheck); err != nil {
		return "", err
	}
	if containsCtl(u.Path) || strings.Contains(u.Path, "\\") || strings.Contains(u.Path, "//") {
		return "", errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "disallowed separator or control character in path")
	}
	if !utf8.ValidString(u.Path) {
		return "", errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "invalid UTF-8 in request path")
	}
	p := u.Path
	if p == "" {
		return "/", nil
	}
	if p[0] != '/' {
		return "", errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "request path must start with '/'")
	}
	if hasDotSegment(p) {
		return "", errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "path dot-segment traversal rejected")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p, nil
}

func checkPathEncoding(raw string) error {
	const maxDecodePasses = 4
	cur := raw
	for pass := 0; pass <= maxDecodePasses; pass++ {
		if containsCtl(cur) {
			return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "control character in request path")
		}
		if !utf8.ValidString(cur) {
			return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "invalid UTF-8 sequence in request path")
		}
		lower := strings.ToLower(cur)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") ||
			strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") ||
			strings.Contains(cur, "\\") || strings.Contains(cur, "//") ||
			hasDotSegment(cur) {
			return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "disallowed encoded traversal or separator in path")
		}
		if !strings.ContainsRune(cur, '%') {
			return nil
		}
		next, err := url.PathUnescape(cur)
		if err != nil {
			return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "malformed percent-encoding in request path")
		}
		if next == cur {
			return nil
		}
		cur = next
	}
	return errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "ambiguous multi-encoded request path rejected")
}

func hasDotSegment(p string) bool {
	s := p
	if strings.HasPrefix(s, "/") {
		s = s[1:]
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func cleanHeaders(src http.Header) http.Header {
	connDrop := make(map[string]bool)
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connDrop[t] = true
			}
		}
	}
	dst := make(http.Header, len(src))
	for k, vals := range src {
		lk := strings.ToLower(k)
		if strippedHeaders[lk] || connDrop[lk] || strings.HasPrefix(lk, "x-elenktis-internal-") || lk == "x-elenktis-mirror" {
			continue
		}
		dst[k] = append([]string(nil), vals...)
	}
	return dst
}

func normalizeMediaType(ct string) string {
	ct = strings.TrimSpace(ct)
	if idx := strings.IndexByte(ct, ';'); idx >= 0 {
		ct = ct[:idx]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}

func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func extractClientIPWithProxies(r *http.Request, trusted []*net.IPNet) string {
	peerStr := extractClientIP(r.RemoteAddr)
	if len(trusted) == 0 || r == nil {
		return peerStr
	}
	peerIP := net.ParseIP(peerStr)
	if peerIP == nil || !ipInTrustedNets(peerIP, trusted) {
		return peerStr
	}
	// Walk X-Forwarded-For right-to-left: skip trusted proxies and stop at the first untrusted client IP.
	xffVals := r.Header.Values("X-Forwarded-For")
	var hops []string
	for _, h := range xffVals {
		for _, part := range strings.Split(h, ",") {
			if p := strings.TrimSpace(part); p != "" {
				hops = append(hops, p)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(hops[i])
		if ip == nil {
			return peerStr
		}
		if !ipInTrustedNets(ip, trusted) {
			return ip.String()
		}
	}
	return peerStr
}

// IsTrustedPeer reports whether remoteAddr belongs to any configured trusted proxy CIDR.
func IsTrustedPeer(remoteAddr string, trusted []*net.IPNet) bool {
	if len(trusted) == 0 {
		return false
	}
	peerIP := net.ParseIP(extractClientIP(remoteAddr))
	return peerIP != nil && ipInTrustedNets(peerIP, trusted)
}

func ipInTrustedNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func containsCtl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}
