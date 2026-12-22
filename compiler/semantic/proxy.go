package semantic

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

var allowedBackendProps = map[string]bool{
	"origin":              true,
	"upstream":            true,
	"tls":                 true,
	"connect_timeout":     true,
	"request_timeout":     true,
	"timeout":             true,
	"max_connections":     true,
	"allow_redirects":     true,
	"insecure_allow_http": true,
}

var allowedProxyProps = map[string]bool{
	"listen":      true,
	"use_backend": true,
	"tls":         true,
	"timeout":     true,
	"max_body":    true,
}

var allowedLimitProps = map[string]bool{
	"max_header_bytes":        true,
	"max_body_bytes":          true,
	"max_response_bytes":      true,
	"max_query_bytes":         true,
	"max_body":                true,
	"max_concurrent_requests": true,
	"max_tasks_per_request":   true,
	"max_hook_fuel":           true,
	"max_hook_memory":         true,
	"request_timeout":         true,
	"timeout":                 true,
	"queue_capacity":          true,
	"max_json_depth":          true,
	"max_array_items":         true,
	"rate_limit_rpm":          true,
}

func (v *validator) validateBackend(decl *ast.BackendDecl) {
	v.checkDuplicateProps("backend "+decl.Name, decl.Properties)
	var originVal, tlsVal string
	var originSpan, tlsSpan source.Span
	hasTimeout, insecureHTTP := false, false
	for _, p := range decl.Properties {
		v.validateExpr(p.Value)
		if !allowedBackendProps[p.Name] {
			v.err("ELEN-PRX-0001", fmt.Sprintf("unknown backend property %q in backend %q", p.Name, decl.Name), p.Span)
			continue
		}
		switch p.Name {
		case "origin", "upstream":
			s, ok := extractStringLit(p.Value)
			if !ok || strings.TrimSpace(s) == "" {
				v.err("ELEN-PRX-0002", fmt.Sprintf("backend %q origin must be a non-empty string literal", decl.Name), p.Span)
			} else {
				originVal = s
				originSpan = p.Span
			}
		case "tls":
			tlsSpan = p.Span
			if id, ok := p.Value.(*ast.IdentExpr); ok {
				if id.Name != "required" && id.Name != "optional" && id.Name != "disabled" {
					v.err("ELEN-PRX-0012", fmt.Sprintf("invalid tls policy %q in backend %q (expected required, optional, or disabled)", id.Name, decl.Name), p.Span)
				}
				tlsVal = id.Name
			} else if s, ok := extractStringLit(p.Value); ok && s == "none" {
				v.err("ELEN-PRX-0003", fmt.Sprintf("backend %q disables TLS ('tls = \"none\"')", decl.Name), p.Span)
				tlsVal = "none"
			}
		case "connect_timeout", "request_timeout", "timeout":
			hasTimeout = true
			if ns, ok := extractDurationLit(p.Value); ok && ns <= 0 {
				v.err("ELEN-PRX-0004", fmt.Sprintf("backend %q %s must be greater than zero", decl.Name, p.Name), p.Span)
			}
		case "max_connections":
			if n, ok := extractIntLit(p.Value); ok && n <= 0 {
				v.err("ELEN-PRX-0004", fmt.Sprintf("backend %q max_connections must be greater than zero", decl.Name), p.Span)
			}
		case "allow_redirects":
			if b, ok := extractBoolLit(p.Value); ok && b {
				v.err("ELEN-PRX-0003", fmt.Sprintf("backend %q sets allow_redirects = true (SSRF redirect bypass risk)", decl.Name), p.Span)
			}
		case "insecure_allow_http":
			if b, ok := extractBoolLit(p.Value); ok {
				insecureHTTP = b
			}
		}
	}
	v.validatePolicyBlocks("backend "+decl.Name, decl.Policies, backendPolicySchemas, map[string]bool{"origin_pool": true})
	hasOriginPool := false
	for _, blk := range decl.Policies {
		if blk.Name == "origin_pool" {
			hasOriginPool = true
			break
		}
	}
	if originVal == "" && !hasOriginPool {
		v.err("ELEN-PRX-0002", fmt.Sprintf("backend %q is missing required 'origin' URL", decl.Name), decl.Span)
	} else if originVal != "" {
		if u, err := parseBackendOrigin(originVal); err != nil {
			v.err("ELEN-PRX-0002", fmt.Sprintf("backend %q invalid origin: %v", decl.Name, err), originSpan)
		} else {
			effTLS := tlsVal
			if effTLS == "" {
				effTLS = "required"
			}
			if u.Scheme == "https" && effTLS == "disabled" {
				v.err("ELEN-PRX-0003", fmt.Sprintf("backend %q has https origin with tls = disabled", decl.Name), tlsSpan)
			}
			if u.Scheme == "http" {
				if effTLS == "required" || effTLS == "optional" {
					v.err("ELEN-PRX-0003", fmt.Sprintf("backend %q uses plaintext http:// with tls = %s", decl.Name, effTLS), originSpan)
				} else if !isLoopbackHost(u.Hostname()) && !insecureHTTP {
					v.err("ELEN-PRX-0003", fmt.Sprintf("backend %q plaintext http:// forbidden for non-loopback host %q", decl.Name, u.Hostname()), originSpan)
				}
			}
		}
	}
	if !hasTimeout {
		v.err("ELEN-PRX-0004", fmt.Sprintf("backend %q must configure bounded timeouts (connect_timeout / request_timeout)", decl.Name), decl.Span)
	}
}

func (v *validator) validateProxy(decl *ast.ProxyDecl) {
	v.checkDuplicateProps("proxy "+decl.Name, decl.Properties)
	hasListen, defaultBackend := false, false
	for _, p := range decl.Properties {
		v.validateExpr(p.Value)
		if !allowedProxyProps[p.Name] {
			v.err("ELEN-PRX-0001", fmt.Sprintf("unknown proxy property %q in proxy %q", p.Name, decl.Name), p.Span)
			continue
		}
		switch p.Name {
		case "listen":
			hasListen = true
			s, ok := extractStringLit(p.Value)
			if !ok {
				v.err("ELEN-PRX-0002", fmt.Sprintf("proxy %q listen address must be a string literal", decl.Name), p.Span)
			} else if err := validateListenAddr(s); err != nil {
				v.err("ELEN-PRX-0002", fmt.Sprintf("proxy %q: %v", decl.Name, err), p.Span)
			}
		case "use_backend":
			defaultBackend = true
		}
	}
	if !hasListen {
		v.err("ELEN-PRX-0005", fmt.Sprintf("proxy %q is missing required 'listen' address", decl.Name), decl.Span)
	}
	var maxHeaderBytes uint64
	var maxHeaderSpan source.Span
	if decl.Limits == nil {
		v.err("ELEN-PRX-0006", fmt.Sprintf("proxy %q is missing mandatory 'limits' block", decl.Name), decl.Span)
	} else {
		maxHeaderBytes, maxHeaderSpan = v.validateLimits(decl.Name, decl.Limits)
	}
	v.validatePolicyBlocks("proxy "+decl.Name, decl.Policies, proxyPolicySchemas, nil)
	seenHooks := make(map[string]source.Span)
	for _, hk := range decl.Hooks {
		if !allowedHookStages[hk.Stage] {
			v.err("ELEN-SEM-0011", fmt.Sprintf("invalid hook stage %q (expected after_authentication, after_schema_validation, before_forward, or after_response)", hk.Stage), hk.Span)
		}
		if prev, dup := seenHooks[hk.Stage]; dup {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0006", source.SeverityError,
				fmt.Sprintf("duplicate hook registration for stage %q", hk.Stage), hk.Span).
				WithNote(source.DiagnosticNote{Message: "previous hook registered here", File: prev.File, StartLine: prev.Start.Line, StartColumn: prev.Start.Column}))
		} else {
			seenHooks[hk.Stage] = hk.Span
		}
		v.validateExpr(hk.Target)
	}
	var routes []parsedRoute
	for _, req := range decl.Requests {
		if pr, ok := v.validateRequest(req, defaultBackend); ok {
			for _, prev := range routes {
				if routesAmbiguous(prev, pr) {
					v.diags.Add(source.NewDiagnostic("ELEN-PRX-0010", source.SeverityError,
						fmt.Sprintf("ambiguous route %s %s in request %q conflicts with %s %s in request %q",
							pr.Method, pr.RawPath, pr.RequestName, prev.Method, prev.RawPath, prev.RequestName), pr.Span).
						WithNote(source.DiagnosticNote{Message: "conflicting route declared here", File: prev.Span.File, StartLine: prev.Span.Start.Line, StartColumn: prev.Span.Start.Column}))
					break
				}
			}
			routes = append(routes, pr)
		}
	}
	if maxHeaderBytes > 0 && maxHeaderBytes < 8000 {
		for _, req := range decl.Requests {
			for _, prop := range req.Properties {
				if prop.Name == "signature" {
					if mode, ok := extractIdentOrString(prop.Value); ok && mode == "required" {
						v.err("ELEN-PRX-0006", fmt.Sprintf("proxy %q limits.max_header_bytes (%d) must be at least 8000 when request %q requires signatures", decl.Name, maxHeaderBytes, req.Name), maxHeaderSpan)
						break
					}
				}
			}
		}
	}
}

func (v *validator) validateLimits(proxyName string, lim *ast.LimitsDecl) (uint64, source.Span) {
	v.checkDuplicateProps("limits", lim.Properties)
	var maxHeaderBytes uint64
	var maxHeaderSpan source.Span
	for _, p := range lim.Properties {
		v.validateExpr(p.Value)
		if !allowedLimitProps[p.Name] {
			v.err("ELEN-PRX-0001", fmt.Sprintf("unknown limits property %q in proxy %q", p.Name, proxyName), p.Span)
			continue
		}
		switch p.Name {
		case "request_timeout", "timeout":
			if ns, ok := extractDurationLit(p.Value); ok && ns <= 0 {
				v.err("ELEN-PRX-0006", fmt.Sprintf("proxy %q limits.%s must be positive", proxyName, p.Name), p.Span)
			}
		case "max_header_bytes", "max_body_bytes", "max_response_bytes", "max_query_bytes", "max_body", "max_hook_memory":
			if sz, ok := extractSizeOrUint(p.Value); ok {
				if sz == 0 {
					v.err("ELEN-PRX-0006", fmt.Sprintf("proxy %q limits.%s must be greater than zero", proxyName, p.Name), p.Span)
				} else if p.Name == "max_header_bytes" {
					maxHeaderBytes = sz
					maxHeaderSpan = p.Span
				}
			} else if n, ok := extractIntLit(p.Value); ok && n <= 0 {
				v.err("ELEN-PRX-0006", fmt.Sprintf("proxy %q limits.%s must be greater than zero", proxyName, p.Name), p.Span)
			}
		default:
			if n, ok := extractIntLit(p.Value); ok && n <= 0 {
				v.err("ELEN-PRX-0006", fmt.Sprintf("proxy %q limits.%s must be greater than zero", proxyName, p.Name), p.Span)
			}
		}
	}
	return maxHeaderBytes, maxHeaderSpan
}

func (v *validator) err(code, msg string, span source.Span) {
	v.diags.Add(source.NewDiagnostic(code, source.SeverityError, msg, span))
}

func extractIdentOrString(e ast.Expr) (string, bool) {
	if id, ok := e.(*ast.IdentExpr); ok {
		return id.Name, true
	}
	return extractStringLit(e)
}
