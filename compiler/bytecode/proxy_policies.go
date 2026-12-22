package bytecode

import (
	"encoding/json"
	"net/url"

	"elenktis/compiler/ast"
)

// durationPropKeys maps .elen duration property names to their JSON *_ns field names.
var durationPropKeys = map[string]string{
	"health_interval": "health_interval_ns",
	"health_timeout":  "health_timeout_ns",
	"tarpit_delay":    "tarpit_delay_ns",
	"cooldown":        "cooldown_ns",
	"ttl":             "ttl_ns",
	"max_cert_age":    "max_cert_age_ns",
	"max_timeout":     "max_timeout_ns",
	"base_delay":      "base_delay_ns",
	"max_delay":       "max_delay_ns",
	"timeout":         "timeout_ns",
}

func compilePolicyMap(blk ast.PolicyBlock) json.RawMessage {
	out := make(map[string]any, len(blk.Properties))
	for _, prop := range blk.Properties {
		if key, isDur := durationPropKeys[prop.Name]; isDur {
			if ns, ok := litDuration(prop.Value); ok {
				out[key] = ns
			}
			continue
		}
		if v, ok := lowerPolicyValue(prop.Value); ok {
			out[prop.Name] = v
		}
	}
	b, _ := json.Marshal(out)
	return b
}

func lowerPolicyValue(e ast.Expr) (any, bool) {
	if s, ok := litString(e); ok {
		return s, true
	}
	if b, ok := litBool(e); ok {
		return b, true
	}
	if ns, ok := litDuration(e); ok {
		return ns, true
	}
	if sz, ok := litSizeOrUint(e); ok {
		return sz, true
	}
	if n, ok := litInt(e); ok {
		return n, true
	}
	if id, ok := e.(*ast.IdentExpr); ok {
		return id.Name, true
	}
	if arr, ok := e.(*ast.ArrayLiteralExpr); ok {
		out := make([]any, 0, len(arr.Elements))
		for _, el := range arr.Elements {
			if v, ok := lowerPolicyValue(el); ok {
				out = append(out, v)
			}
		}
		return out, true
	}
	if m, ok := e.(*ast.MapLiteralExpr); ok {
		out := make(map[string]string, len(m.Entries))
		for _, entry := range m.Entries {
			k, okK := litString(entry.Key)
			val, okV := litString(entry.Value)
			if okK && okV {
				out[k] = val
			}
		}
		return out, true
	}
	return nil, false
}

func applyBackendPolicies(mb *ManifestBackend, blocks []ast.PolicyBlock) {
	var origins []json.RawMessage
	for _, blk := range blocks {
		switch blk.Name {
		case "load_balance":
			mb.LoadBalance = compilePolicyMap(blk)
		case "origin_pool":
			raw := compilePolicyMap(blk)
			origins = append(origins, raw)
			if mb.Origin == "" {
				for _, p := range blk.Properties {
					if p.Name == "origin" {
						if s, ok := litString(p.Value); ok {
							mb.Origin = s
							if u, err := url.Parse(s); err == nil {
								mb.Scheme = u.Scheme
								mb.Host = u.Host
							}
						}
					}
				}
			}
		}
	}
	if len(origins) > 0 {
		b, _ := json.Marshal(origins)
		mb.Origins = b
	}
}

func applyProxyPolicies(mp *ManifestProxy, blocks []ast.PolicyBlock) {
	for _, blk := range blocks {
		switch blk.Name {
		case "cors":
			mp.CORS = compilePolicyMap(blk)
		case "security_headers":
			mp.SecurityHeaders = compilePolicyMap(blk)
		case "threat":
			mp.Threat = compilePolicyMap(blk)
		case "cache":
			mp.Cache = compilePolicyMap(blk)
		case "mirror":
			mp.Mirror = compilePolicyMap(blk)
		}
	}
}

func applyRequestPolicies(mr *ManifestRequest, blocks []ast.PolicyBlock) {
	for _, blk := range blocks {
		switch blk.Name {
		case "response_policy":
			mr.ResponsePolicy = compilePolicyMap(blk)
		case "field_crypto":
			mr.FieldCrypto = compilePolicyMap(blk)
		case "idempotency":
			mr.Idempotency = compilePolicyMap(blk)
		case "upload":
			mr.Upload = compilePolicyMap(blk)
		case "access":
			mr.Access = compilePolicyMap(blk)
		case "websocket":
			mr.WebSocket = compilePolicyMap(blk)
		case "grpc":
			mr.GRPC = compilePolicyMap(blk)
		case "quota":
			mr.Quota = compilePolicyMap(blk)
		case "rewrite":
			mr.Rewrite = compilePolicyMap(blk)
		case "retry":
			mr.Retry = compilePolicyMap(blk)
		case "cache":
			mr.Cache = compilePolicyMap(blk)
		case "mirror":
			mr.Mirror = compilePolicyMap(blk)
		}
	}
}
