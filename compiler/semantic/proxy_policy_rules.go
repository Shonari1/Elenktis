package semantic

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

func (v *validator) checkPolicyInvariants(scope string, blk ast.PolicyBlock) {
	switch blk.Name {
	case "cors":
		v.checkCORSInvariant(scope, blk)
	case "rewrite":
		v.checkRewriteInvariant(scope, blk)
	case "retry":
		v.checkRetryInvariant(scope, blk)
	case "cache":
		for _, p := range blk.Properties {
			if (p.Name == "ttl" || p.Name == "max_entries" || p.Name == "max_object_bytes") && isNonPositive(p.Value) {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s.cache.%s must be greater than zero", scope, p.Name), p.Span)
			}
		}
	case "mirror":
		v.checkMirrorInvariant(scope, blk)
	case "load_balance":
		for _, p := range blk.Properties {
			if p.Name == "strategy" {
				if s, ok := extractIdentOrString(p.Value); ok {
					switch s {
					case "round_robin", "weighted", "least_latency", "region_affinity":
					default:
						v.err("ELEN-PRX-0012", fmt.Sprintf("%s.load_balance.strategy %q is invalid", scope, s), p.Span)
					}
				}
			}
			if p.Name == "canary_percent" {
				if n, ok := extractIntLit(p.Value); ok && (n < 0 || n > 100) {
					v.err("ELEN-PRX-0012", fmt.Sprintf("%s.load_balance.canary_percent must be 0..100", scope), p.Span)
				}
			}
		}
	case "origin_pool":
		v.checkOriginPoolInvariant(scope, blk)
	case "idempotency":
		for _, p := range blk.Properties {
			if p.Name == "store" {
				if s, ok := extractIdentOrString(p.Value); ok && s != "distributed" && s != "memory" {
					v.err("ELEN-PRX-0012", fmt.Sprintf("%s.idempotency.store must be distributed or memory", scope), p.Span)
				}
			}
		}
	case "threat", "quota", "upload", "websocket", "grpc":
		for _, p := range blk.Properties {
			switch p.Name {
			case "block_threshold", "tarpit_threshold", "cost", "burst", "window_rpm", "daily_limit",
				"max_gzip_ratio", "max_decompressed_bytes", "max_frame_bytes", "messages_per_minute", "max_message_bytes":
				if isNonPositive(p.Value) {
					v.err("ELEN-PRX-0012", fmt.Sprintf("%s.%s.%s must be greater than zero", scope, blk.Name, p.Name), p.Span)
				}
			}
		}
	}
}

func (v *validator) checkCORSInvariant(scope string, blk ast.PolicyBlock) {
	allowCreds, hasWildcard := false, false
	for _, p := range blk.Properties {
		if p.Name == "allow_credentials" {
			if b, ok := extractBoolLit(p.Value); ok {
				allowCreds = b
			}
		}
		if p.Name == "allow_origins" {
			if arr, ok := p.Value.(*ast.ArrayLiteralExpr); ok {
				for _, el := range arr.Elements {
					if s, ok := extractStringLit(el); ok && strings.TrimSpace(s) == "*" {
						hasWildcard = true
					}
				}
			}
		}
		if p.Name == "max_age_seconds" {
			if n, ok := extractIntLit(p.Value); ok && n < 0 {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s.cors.max_age_seconds cannot be negative", scope), p.Span)
			}
		}
	}
	if allowCreds && hasWildcard {
		v.err("ELEN-PRX-0012", fmt.Sprintf("%s.cors cannot combine allow_origins='*' with allow_credentials=true", scope), blk.Span)
	}
}

func (v *validator) checkRewriteInvariant(scope string, blk ast.PolicyBlock) {
	for _, p := range blk.Properties {
		if p.Name == "strip_prefix" {
			if s, ok := extractStringLit(p.Value); ok && s != "" && !strings.HasPrefix(s, "/") {
				v.err("ELEN-PRX-0008", fmt.Sprintf("%s.rewrite.strip_prefix must start with '/'", scope), p.Span)
			}
		}
		if p.Name == "strip_headers" {
			if arr, ok := p.Value.(*ast.ArrayLiteralExpr); ok {
				for _, el := range arr.Elements {
					name, _ := extractStringLit(el)
					if unsafeRewriteHeaders[strings.ToLower(strings.TrimSpace(name))] {
						v.err("ELEN-PRX-0012", fmt.Sprintf("%s.rewrite.strip_headers cannot remove protected header %q", scope, name), el.NodeSpan())
					}
				}
			}
		}
		if p.Name == "add_headers" || p.Name == "rename_headers" {
			if m, ok := p.Value.(*ast.MapLiteralExpr); ok {
				for _, entry := range m.Entries {
					k, _ := extractStringLit(entry.Key)
					val, _ := extractStringLit(entry.Value)
					if strings.ContainsAny(k, "\r\n\t\x00: ") {
						v.err("ELEN-PRX-0012", fmt.Sprintf("%s.rewrite.%s contains invalid header name %q", scope, p.Name, k), entry.Key.NodeSpan())
					}
					if unsafeRewriteHeaders[strings.ToLower(strings.TrimSpace(k))] {
						v.err("ELEN-PRX-0012", fmt.Sprintf("%s.rewrite.%s cannot modify protected header %q", scope, p.Name, k), entry.Key.NodeSpan())
					}
					if strings.ContainsAny(val, "\r\n\x00") {
						v.err("ELEN-PRX-0012", fmt.Sprintf("%s.rewrite.%s value for %q contains control characters", scope, p.Name, k), entry.Value.NodeSpan())
					}
					if p.Name == "rename_headers" && unsafeRewriteHeaders[strings.ToLower(strings.TrimSpace(val))] {
						v.err("ELEN-PRX-0012", fmt.Sprintf("%s.rewrite.rename_headers cannot target protected header %q", scope, val), entry.Value.NodeSpan())
					}
				}
			}
		}
	}
}

func (v *validator) checkRetryInvariant(scope string, blk ast.PolicyBlock) {
	for _, p := range blk.Properties {
		switch p.Name {
		case "max_attempts":
			if n, ok := extractIntLit(p.Value); ok && (n < 1 || n > 5) {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s.retry.max_attempts must be 1..5", scope), p.Span)
			}
		case "budget_percent":
			if n, ok := extractIntLit(p.Value); ok && (n < 0 || n > 100) {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s.retry.budget_percent must be 0..100", scope), p.Span)
			}
		case "base_delay", "max_delay":
			if isNonPositive(p.Value) {
				v.err("ELEN-PRX-0004", fmt.Sprintf("%s.retry.%s must be greater than zero", scope, p.Name), p.Span)
			}
		}
	}
}

func (v *validator) checkMirrorInvariant(scope string, blk ast.PolicyBlock) {
	var target string
	var targetSpan source.Span
	insecure := false
	for _, p := range blk.Properties {
		switch p.Name {
		case "target":
			target, _ = extractStringLit(p.Value)
			targetSpan = p.Span
		case "insecure_allow_http":
			insecure, _ = extractBoolLit(p.Value)
		case "sample_percent":
			if n, ok := extractIntLit(p.Value); ok && (n < 0 || n > 100) {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s.mirror.sample_percent must be 0..100", scope), p.Span)
			}
		case "timeout":
			if isNonPositive(p.Value) {
				v.err("ELEN-PRX-0004", fmt.Sprintf("%s.mirror.timeout must be greater than zero", scope), p.Span)
			}
		}
	}
	if target != "" {
		u, err := parseBackendOrigin(target)
		if err != nil {
			v.err("ELEN-PRX-0002", fmt.Sprintf("%s.mirror.target invalid: %v", scope, err), targetSpan)
		} else if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !insecure {
			v.err("ELEN-PRX-0003", fmt.Sprintf("%s.mirror.target plaintext http:// forbidden for non-loopback host %q", scope, u.Hostname()), targetSpan)
		}
	}
}

func (v *validator) checkOriginPoolInvariant(scope string, blk ast.PolicyBlock) {
	var origin string
	var originSpan source.Span
	insecure := false
	for _, p := range blk.Properties {
		switch p.Name {
		case "origin":
			origin, _ = extractStringLit(p.Value)
			originSpan = p.Span
		case "insecure_allow_http":
			insecure, _ = extractBoolLit(p.Value)
		case "weight":
			if n, ok := extractIntLit(p.Value); ok && n <= 0 {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s.origin_pool.weight must be greater than zero", scope), p.Span)
			}
		}
	}
	if origin == "" {
		v.err("ELEN-PRX-0002", fmt.Sprintf("%s.origin_pool requires 'origin'", scope), blk.Span)
		return
	}
	u, err := parseBackendOrigin(origin)
	if err != nil {
		v.err("ELEN-PRX-0002", fmt.Sprintf("%s.origin_pool invalid origin: %v", scope, err), originSpan)
	} else if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !insecure {
		v.err("ELEN-PRX-0003", fmt.Sprintf("%s.origin_pool plaintext http:// forbidden for non-loopback host %q", scope, u.Hostname()), originSpan)
	}
}

func isNonPositive(e ast.Expr) bool {
	if ns, ok := extractDurationLit(e); ok {
		return ns <= 0
	}
	if n, ok := extractIntLit(e); ok {
		return n <= 0
	}
	if sz, ok := extractSizeOrUint(e); ok {
		return sz == 0
	}
	return false
}
