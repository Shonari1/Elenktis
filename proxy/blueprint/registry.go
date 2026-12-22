package blueprint

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// BlueprintError reports manifest or route validation failures before runtime startup.
type BlueprintError struct {
	Code    string
	Message string
}

func (e *BlueprintError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func bpErr(code, msg string) error {
	return &BlueprintError{Code: code, Message: msg}
}

// CompiledRoute represents one validated, unambiguous request route bound to its backend.
type CompiledRoute struct {
	ProxyName    string
	Request      RequestSpec
	Backend      BackendSpec
	LiteralCount int
	ParamCount   int
	HasWildcard  bool
}

// Registry provides validated runtime lookup for backends, proxies, and routes.
type Registry struct {
	Manifest      *Manifest
	Backends      map[string]BackendSpec
	Proxies       map[string]ProxySpec
	RoutesByID    map[string]*CompiledRoute
	RoutesByProxy map[string][]*CompiledRoute
}

var validHookStages = map[string]bool{
	"after_authentication":    true,
	"after_schema_validation": true,
	"before_forward":          true,
	"after_response":          true,
}

var validMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true,
}

var validAuthModes = map[string]bool{
	"session": true, "jwt": true, "oidc": true, "mtls": true, "introspection": true, "none": true,
}

// NewRegistry performs defense-in-depth validation of a parsed Manifest and builds lookup tables.
func NewRegistry(m *Manifest) (*Registry, error) {
	if m == nil || m.SchemaVersion != ManifestSchemaVersion {
		return nil, bpErr("ELEN-PRX-0014", "invalid or nil proxy manifest")
	}
	reg := &Registry{
		Manifest:      m,
		Backends:      make(map[string]BackendSpec, len(m.Backends)),
		Proxies:       make(map[string]ProxySpec, len(m.Proxies)),
		RoutesByID:    make(map[string]*CompiledRoute),
		RoutesByProxy: make(map[string][]*CompiledRoute, len(m.Proxies)),
	}
	for _, b := range m.Backends {
		if err := validateBackendSpec(b); err != nil {
			return nil, err
		}
		reg.Backends[b.Name] = b
		if b.Module != "" {
			reg.Backends[b.Module+"."+b.Name] = b
		}
	}
	for _, p := range m.Proxies {
		if err := validateProxySpec(p); err != nil {
			return nil, err
		}
		if _, dup := reg.Proxies[p.Name]; dup {
			return nil, bpErr("ELEN-PRX-0005", fmt.Sprintf("duplicate proxy %q in manifest", p.Name))
		}
		reg.Proxies[p.Name] = p

		var compiled []*CompiledRoute
		for _, r := range p.Requests {
			if r.Signature == "required" && p.Limits.MaxHeaderBytes < 8000 {
				return nil, bpErr("ELEN-PRX-0006", fmt.Sprintf("proxy %q max_header_bytes (%d) must be at least 8000 when request %q requires signatures", p.Name, p.Limits.MaxHeaderBytes, r.Name))
			}
			cr, err := validateAndCompileRoute(p.Name, r, p.UseBackend, reg.Backends)
			if err != nil {
				return nil, err
			}
			if _, dup := reg.RoutesByID[r.ID]; dup {
				return nil, bpErr("ELEN-PRX-0007", fmt.Sprintf("duplicate request id %q in manifest", r.ID))
			}
			for _, prev := range compiled {
				if compiledRoutesAmbiguous(prev, cr) {
					return nil, bpErr("ELEN-PRX-0010", fmt.Sprintf("ambiguous routes %s %s and %s %s in proxy %q",
						prev.Request.Method, prev.Request.CanonicalPath, cr.Request.Method, cr.Request.CanonicalPath, p.Name))
				}
			}
			reg.RoutesByID[r.ID] = cr
			compiled = append(compiled, cr)
		}
		sort.Slice(compiled, func(i, j int) bool {
			if compiled[i].HasWildcard != compiled[j].HasWildcard {
				return !compiled[i].HasWildcard
			}
			if compiled[i].LiteralCount != compiled[j].LiteralCount {
				return compiled[i].LiteralCount > compiled[j].LiteralCount
			}
			if len(compiled[i].Request.Segments) != len(compiled[j].Request.Segments) {
				return len(compiled[i].Request.Segments) > len(compiled[j].Request.Segments)
			}
			return compiled[i].Request.CanonicalPath < compiled[j].Request.CanonicalPath
		})
		reg.RoutesByProxy[p.Name] = compiled
	}
	return reg, nil
}

// RouteByID returns the compiled route for a unique request ID.
func (r *Registry) RouteByID(id string) (*CompiledRoute, bool) {
	cr, ok := r.RoutesByID[id]
	return cr, ok
}

// MatchRoute matches an incoming proxy request method and normalized path against compiled routes.
func (r *Registry) MatchRoute(proxyName, method, reqPath string) (*CompiledRoute, map[string]string, bool) {
	routes := r.RoutesByProxy[proxyName]
	if len(routes) == 0 {
		return nil, nil, false
	}
	trimmed := reqPath
	if len(trimmed) > 1 {
		trimmed = strings.TrimRight(trimmed, "/")
		if trimmed == "" {
			trimmed = "/"
		}
	}
	var parts []string
	if trimmed != "/" && strings.HasPrefix(trimmed, "/") {
		parts = strings.Split(trimmed[1:], "/")
	}
	for _, cr := range routes {
		if cr.Request.Method != method {
			continue
		}
		if params, ok := matchSegments(cr.Request.Segments, parts); ok {
			return cr, params, true
		}
	}
	return nil, nil, false
}

func matchSegments(segs []RouteSegment, parts []string) (map[string]string, bool) {
	if len(segs) == 0 {
		return nil, len(parts) == 0
	}
	var params map[string]string
	for i, seg := range segs {
		switch seg.Kind {
		case "wildcard":
			if i >= len(parts) {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string)
			}
			params[seg.Value] = strings.Join(parts[i:], "/")
			return params, true
		case "param":
			if i >= len(parts) || parts[i] == "" {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string)
			}
			params[seg.Value] = parts[i]
		default:
			if i >= len(parts) || parts[i] != seg.Value {
				return nil, false
			}
		}
	}
	return params, len(parts) == len(segs)
}

func validateBackendSpec(b BackendSpec) error {
	if strings.TrimSpace(b.Name) == "" {
		return bpErr("ELEN-PRX-0002", "backend missing name")
	}
	u, err := url.Parse(b.Origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return bpErr("ELEN-PRX-0002", fmt.Sprintf("backend %q has invalid origin %q", b.Name, b.Origin))
	}
	tls := b.TLS
	if tls == "" {
		tls = "required"
	}
	if tls != "required" && tls != "optional" && tls != "disabled" {
		return bpErr("ELEN-PRX-0003", fmt.Sprintf("backend %q has invalid tls policy %q", b.Name, b.TLS))
	}
	if u.Scheme == "https" && tls == "disabled" {
		return bpErr("ELEN-PRX-0003", fmt.Sprintf("backend %q disables TLS on https:// origin", b.Name))
	}
	if u.Scheme == "http" {
		if tls != "disabled" {
			return bpErr("ELEN-PRX-0003", fmt.Sprintf("backend %q uses plaintext http:// with tls = %s", b.Name, tls))
		}
		if !isLoopbackHost(u.Hostname()) && !b.InsecureAllowHTTP {
			return bpErr("ELEN-PRX-0003", fmt.Sprintf("backend %q plaintext http:// forbidden for non-loopback host %q", b.Name, u.Hostname()))
		}
	}
	if b.AllowRedirects {
		return bpErr("ELEN-PRX-0003", fmt.Sprintf("backend %q must not enable allow_redirects", b.Name))
	}
	if b.ConnectTimeoutNs <= 0 && b.RequestTimeoutNs <= 0 {
		return bpErr("ELEN-PRX-0004", fmt.Sprintf("backend %q must define positive bounded timeouts", b.Name))
	}
	return validateBackendPoolPolicies(b)
}

func validateProxySpec(p ProxySpec) error {
	if strings.TrimSpace(p.Name) == "" {
		return bpErr("ELEN-PRX-0005", "proxy missing name")
	}
	host, portStr, err := net.SplitHostPort(p.Listen)
	if err != nil || host == "" {
		return bpErr("ELEN-PRX-0005", fmt.Sprintf("proxy %q invalid listen address %q", p.Name, p.Listen))
	}
	if port, pErr := strconv.Atoi(portStr); pErr != nil || port < 1 || port > 65535 {
		return bpErr("ELEN-PRX-0005", fmt.Sprintf("proxy %q invalid listen port %q", p.Name, portStr))
	}
	l := p.Limits
	if l.MaxHeaderBytes == 0 || l.MaxBodyBytes == 0 || l.MaxResponseBytes == 0 || l.MaxQueryBytes == 0 ||
		l.MaxConcurrentRequests <= 0 || l.MaxTasksPerRequest <= 0 || l.MaxHookFuel <= 0 ||
		l.MaxHookMemoryBytes == 0 || l.RequestTimeoutNs <= 0 || l.QueueCapacity <= 0 ||
		l.MaxJSONDepth <= 0 || l.MaxArrayItems <= 0 {
		return bpErr("ELEN-PRX-0006", fmt.Sprintf("proxy %q has zero or non-positive resource limits", p.Name))
	}
	seenHooks := make(map[string]bool, len(p.Hooks))
	for _, h := range p.Hooks {
		if !validHookStages[h.Stage] {
			return bpErr("ELEN-SEM-0011", fmt.Sprintf("proxy %q has invalid hook stage %q", p.Name, h.Stage))
		}
		if seenHooks[h.Stage] {
			return bpErr("ELEN-SEM-0006", fmt.Sprintf("proxy %q has duplicate hook stage %q", p.Name, h.Stage))
		}
		seenHooks[h.Stage] = true
	}
	if err := validateCORS(p.Name, p.CORS); err != nil {
		return err
	}
	if err := validateCachePolicy(fmt.Sprintf("proxy %q", p.Name), p.Cache); err != nil {
		return err
	}
	return validateMirrorPolicy(fmt.Sprintf("proxy %q", p.Name), p.Mirror)
}

func validateAndCompileRoute(proxyName string, r RequestSpec, defaultBackend string, backends map[string]BackendSpec) (*CompiledRoute, error) {
	if strings.TrimSpace(r.ID) == "" {
		return nil, bpErr("ELEN-PRX-0002", fmt.Sprintf("request %q missing id", r.Name))
	}
	if !validMethods[r.Method] {
		return nil, bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q invalid method %q", r.Name, r.Method))
	}
	if r.CanonicalPath == "" || r.CanonicalPath[0] != '/' {
		return nil, bpErr("ELEN-PRX-0008", fmt.Sprintf("request %q invalid canonical path %q", r.Name, r.CanonicalPath))
	}
	if !validAuthModes[r.Authentication] {
		return nil, bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q invalid authentication mode %q", r.Name, r.Authentication))
	}
	if r.DuplicateFields == "last" {
		return nil, bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q unsafe duplicate_fields=last rejected", r.Name))
	}
	if r.Signature == "required" && r.Authentication == "none" {
		return nil, bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q requires signature without authentication", r.Name))
	}
	if r.ReplayProtection != nil {
		if !r.ReplayProtection.Enabled && r.Signature == "required" {
			return nil, bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q requires signature with replay_protection disabled", r.Name))
		}
		if !r.ReplayProtection.Enabled && r.ReplayProtection.NonceRequired {
			return nil, bpErr("ELEN-PRX-0013", fmt.Sprintf("request %q requires nonce with replay_protection disabled", r.Name))
		}
		if r.ReplayProtection.Enabled && r.ReplayProtection.MaxAgeNs > 0 && r.ReplayProtection.ClockSkewNs >= r.ReplayProtection.MaxAgeNs {
			return nil, bpErr("ELEN-PRX-0013", fmt.Sprintf("request %q replay clock_skew must be less than max_age", r.Name))
		}
	}
	if err := validateRequestTrafficPolicies(r); err != nil {
		return nil, err
	}
	target := r.ForwardTo
	if target == "" {
		target = defaultBackend
	}
	backend, ok := backends[target]
	if !ok {
		return nil, bpErr("ELEN-PRX-0005", fmt.Sprintf("request %q in proxy %q references unknown backend %q", r.Name, proxyName, target))
	}
	cr := &CompiledRoute{
		ProxyName: proxyName,
		Request:   r,
		Backend:   backend,
	}
	for _, s := range r.Segments {
		switch s.Kind {
		case "literal":
			cr.LiteralCount++
		case "param":
			cr.ParamCount++
		case "wildcard":
			cr.HasWildcard = true
		}
	}
	return cr, nil
}

func compiledRoutesAmbiguous(a, b *CompiledRoute) bool {
	if a.Request.Method != b.Request.Method {
		return false
	}
	if a.Request.CanonicalPath == b.Request.CanonicalPath {
		return true
	}
	sa, sb := a.Request.Segments, b.Request.Segments
	if !segsIntersect(sa, sb) {
		return false
	}
	if a.HasWildcard && b.HasWildcard && len(sa) == len(sb) {
		return true
	}
	if a.HasWildcard != b.HasWildcard {
		if a.HasWildcard && len(sa) <= len(sb) {
			return true
		}
		if b.HasWildcard && len(sb) <= len(sa) {
			return true
		}
		return false
	}
	return len(sa) == len(sb) && a.LiteralCount == b.LiteralCount
}

func segsIntersect(a, b []RouteSegment) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i].Kind == "wildcard" || b[j].Kind == "wildcard" {
			return true
		}
		if a[i].Kind == "literal" && b[j].Kind == "literal" && a[i].Value != b[j].Value {
			return false
		}
		i++
		j++
	}
	if i == len(a) && j == len(b) {
		return true
	}
	if i < len(a) && a[i].Kind == "wildcard" {
		return true
	}
	if j < len(b) && b[j].Kind == "wildcard" {
		return true
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
