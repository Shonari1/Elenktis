package semantic

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

type routeSegKind uint8

const (
	segLiteral routeSegKind = iota
	segParam
	segWildcard
)

type routeSegment struct {
	Kind  routeSegKind
	Value string
}

type parsedRoute struct {
	RequestName string
	Method      string
	RawPath     string
	Canonical   string
	Segments    []routeSegment
	HasWildcard bool
	LiteralCnt  int
	ParamCnt    int
	Span        source.Span
}

func validateRoutePath(raw string) ([]routeSegment, string, bool, error) {
	if raw == "" || raw[0] != '/' {
		return nil, "", false, fmt.Errorf("route path %q must start with '/'", raw)
	}
	if strings.ContainsAny(raw, "?#\r\n\t ") {
		return nil, "", false, fmt.Errorf("route path %q must not contain query, fragment, or whitespace", raw)
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(raw, "\\") {
		return nil, "", false, fmt.Errorf("route path %q contains disallowed escape or separator", raw)
	}
	if strings.Contains(raw, "//") {
		return nil, "", false, fmt.Errorf("route path %q contains empty segment '//'", raw)
	}
	trimmed := raw
	if len(trimmed) > 1 && strings.HasSuffix(trimmed, "/") {
		trimmed = strings.TrimRight(trimmed, "/")
		if trimmed == "" {
			trimmed = "/"
		}
	}
	if trimmed == "/" {
		return nil, "/", false, nil
	}

	rawParts := strings.Split(trimmed[1:], "/")
	segs := make([]routeSegment, 0, len(rawParts))
	seenParams := make(map[string]bool)
	hasWildcard := false
	var canonParts []string

	for i, part := range rawParts {
		if part == "" || part == "." || part == ".." {
			return nil, "", false, fmt.Errorf("route path %q has invalid segment %q", raw, part)
		}
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			inner := part[1 : len(part)-1]
			if strings.HasSuffix(inner, "...") {
				name := strings.TrimSuffix(inner, "...")
				if !token.IsValidIdentifier(name) {
					return nil, "", false, fmt.Errorf("invalid wildcard parameter %q in path %q", part, raw)
				}
				if i != len(rawParts)-1 {
					return nil, "", false, fmt.Errorf("wildcard segment %q must be the final segment in %q", part, raw)
				}
				if seenParams[name] {
					return nil, "", false, fmt.Errorf("duplicate path parameter %q in %q", name, raw)
				}
				seenParams[name] = true
				hasWildcard = true
				segs = append(segs, routeSegment{Kind: segWildcard, Value: name})
				canonParts = append(canonParts, "{"+name+"...}")
				continue
			}
			if !token.IsValidIdentifier(inner) {
				return nil, "", false, fmt.Errorf("invalid path parameter %q in %q", part, raw)
			}
			if seenParams[inner] {
				return nil, "", false, fmt.Errorf("duplicate path parameter %q in %q", inner, raw)
			}
			seenParams[inner] = true
			segs = append(segs, routeSegment{Kind: segParam, Value: inner})
			canonParts = append(canonParts, "{"+inner+"}")
			continue
		}
		if strings.HasPrefix(part, ":") {
			name := part[1:]
			if !token.IsValidIdentifier(name) {
				return nil, "", false, fmt.Errorf("invalid path parameter %q in %q", part, raw)
			}
			if seenParams[name] {
				return nil, "", false, fmt.Errorf("duplicate path parameter %q in %q", name, raw)
			}
			seenParams[name] = true
			segs = append(segs, routeSegment{Kind: segParam, Value: name})
			canonParts = append(canonParts, "{"+name+"}")
			continue
		}
		if strings.ContainsAny(part, "{}") {
			return nil, "", false, fmt.Errorf("malformed placeholder segment %q in %q", part, raw)
		}
		segs = append(segs, routeSegment{Kind: segLiteral, Value: part})
		canonParts = append(canonParts, part)
	}
	return segs, "/" + strings.Join(canonParts, "/"), hasWildcard, nil
}

func routesAmbiguous(a, b parsedRoute) bool {
	if a.Method != b.Method {
		return false
	}
	if a.Canonical == b.Canonical {
		return true
	}
	if !patternsIntersect(a.Segments, b.Segments) {
		return false
	}
	// Wildcards and wildcard prefixes overlap ambiguously.
	if a.HasWildcard && b.HasWildcard && len(a.Segments) == len(b.Segments) {
		return true
	}
	if a.HasWildcard != b.HasWildcard {
		// Wildcard route overlaps concrete/param route if wildcard prefix covers the same or deeper path.
		minLen := len(a.Segments)
		if len(b.Segments) < minLen {
			minLen = len(b.Segments)
		}
		if a.HasWildcard && len(a.Segments) <= len(b.Segments) && minLen > 0 {
			return true
		}
		if b.HasWildcard && len(b.Segments) <= len(a.Segments) && minLen > 0 {
			return true
		}
		return false
	}
	// Equal-length parameterized routes: ambiguous if equal literal count (same specificity tie).
	return len(a.Segments) == len(b.Segments) && a.LiteralCnt == b.LiteralCnt
}

func patternsIntersect(a, b []routeSegment) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		sa, sb := a[i], b[j]
		if sa.Kind == segWildcard || sb.Kind == segWildcard {
			return true
		}
		if sa.Kind == segLiteral && sb.Kind == segLiteral && sa.Value != sb.Value {
			return false
		}
		i++
		j++
	}
	if i == len(a) && j == len(b) {
		return true
	}
	if i < len(a) && a[i].Kind == segWildcard {
		return true
	}
	if j < len(b) && b[j].Kind == segWildcard {
		return true
	}
	return false
}

func parseBackendOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("origin %q must use https:// or http:// scheme", raw)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("origin %q missing host", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("origin %q must not embed user credentials", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("origin %q must not include query or fragment", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("origin %q must not include a base path (%q)", raw, u.Path)
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateListenAddr(addr string) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return fmt.Errorf("listen address %q must be valid host:port", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("listen address %q has invalid port %q", addr, portStr)
	}
	return nil
}
