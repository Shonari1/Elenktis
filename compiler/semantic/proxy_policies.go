package semantic

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

type policyKind uint8

const (
	pkString policyKind = iota
	pkStringList
	pkStringMap
	pkBool
	pkInt
	pkIntList
	pkDuration
	pkSize
	pkIdentOrString
)

type policySchema map[string]policyKind

var backendPolicySchemas = map[string]policySchema{
	"load_balance": {
		"strategy":        pkIdentOrString,
		"local_region":    pkString,
		"canary_percent":  pkInt,
		"health_interval": pkDuration,
		"health_timeout":  pkDuration,
	},
	"origin_pool": {
		"origin":              pkString,
		"weight":              pkInt,
		"region":              pkString,
		"health_path":         pkString,
		"canary":              pkBool,
		"insecure_allow_http": pkBool,
	},
}

var proxyPolicySchemas = map[string]policySchema{
	"cors": {
		"allow_origins":     pkStringList,
		"allow_methods":     pkStringList,
		"allow_headers":     pkStringList,
		"expose_headers":    pkStringList,
		"allow_credentials": pkBool,
		"max_age_seconds":   pkInt,
	},
	"security_headers": {
		"csp":                pkString,
		"hsts":               pkString,
		"permissions_policy": pkString,
		"referrer_policy":    pkString,
		"x_frame_options":    pkString,
	},
	"threat": {
		"enabled":          pkBool,
		"block_threshold":  pkInt,
		"tarpit_threshold": pkInt,
		"tarpit_delay":     pkDuration,
		"cooldown":         pkDuration,
	},
	"cache":  cachePolicySchema,
	"mirror": mirrorPolicySchema,
}

var requestPolicySchemas = map[string]policySchema{
	"response_policy": {
		"allow_fields":    pkStringList,
		"strip_fields":    pkStringList,
		"redact_fields":   pkStringList,
		"redact_patterns": pkBool,
	},
	"field_crypto": {
		"encrypt_fields":             pkStringList,
		"tokenize_fields":            pkStringList,
		"detokenize_response_fields": pkStringList,
	},
	"idempotency": {
		"required": pkBool,
		"header":   pkString,
		"ttl":      pkDuration,
		"store":    pkIdentOrString,
	},
	"upload": {
		"allowed_mime":           pkStringList,
		"max_gzip_ratio":         pkInt,
		"max_decompressed_bytes": pkSize,
		"require_digest":         pkBool,
	},
	"access": {
		"required":               pkBool,
		"require_managed_device": pkBool,
		"min_os_version":         pkString,
		"max_cert_age":           pkDuration,
		"allowed_groups":         pkStringList,
	},
	"websocket": {
		"enabled":             pkBool,
		"allowed_origins":     pkStringList,
		"max_frame_bytes":     pkSize,
		"messages_per_minute": pkInt,
		"allowed_json_fields": pkStringList,
	},
	"grpc": {
		"enabled":           pkBool,
		"allowed_methods":   pkStringList,
		"max_message_bytes": pkSize,
		"max_timeout":       pkDuration,
	},
	"quota": {
		"cost":        pkInt,
		"tier":        pkString,
		"burst":       pkInt,
		"window_rpm":  pkInt,
		"daily_limit": pkInt,
	},
	"rewrite": {
		"strip_prefix":       pkString,
		"add_headers":        pkStringMap,
		"strip_headers":      pkStringList,
		"rename_headers":     pkStringMap,
		"allow_query_params": pkStringList,
	},
	"retry": {
		"enabled":         pkBool,
		"max_attempts":    pkInt,
		"base_delay":      pkDuration,
		"max_delay":       pkDuration,
		"retry_on_status": pkIntList,
		"budget_percent":  pkInt,
	},
	"cache":  cachePolicySchema,
	"mirror": mirrorPolicySchema,
}

var cachePolicySchema = policySchema{
	"enabled":          pkBool,
	"ttl":              pkDuration,
	"max_entries":      pkInt,
	"max_object_bytes": pkSize,
	"vary_headers":     pkStringList,
	"respect_etag":     pkBool,
}

var mirrorPolicySchema = policySchema{
	"enabled":             pkBool,
	"target":              pkString,
	"sample_percent":      pkInt,
	"timeout":             pkDuration,
	"insecure_allow_http": pkBool,
}

var unsafeRewriteHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true,
	"connection": true, "upgrade": true, "te": true, "trailer": true,
	"keep-alive": true, "proxy-connection": true,
	"proxy-authenticate": true, "proxy-authorization": true,
	"authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "x-auth-token": true,
	"x-elenktis-session": true, "x-elenktis-subject": true,
	"x-elenktis-nonce": true, "x-elenktis-timestamp": true, "x-elenktis-request-id": true,
	"signature": true, "signature-input": true, "content-digest": true,
	"forwarded": true, "x-forwarded-for": true, "x-forwarded-host": true,
	"x-forwarded-proto": true, "x-forwarded-port": true, "x-real-ip": true,
	"x-device-managed": true, "x-device-os-version": true, "x-identity-groups": true,
}

func (v *validator) validatePolicyBlocks(scope string, blocks []ast.PolicyBlock, schemas map[string]policySchema, repeatable map[string]bool) {
	seen := make(map[string]source.Span, len(blocks))
	for _, blk := range blocks {
		schema, ok := schemas[blk.Name]
		if !ok {
			v.err("ELEN-PRX-0001", fmt.Sprintf("unknown policy block %q in %s", blk.Name, scope), blk.Span)
			continue
		}
		if !repeatable[blk.Name] {
			if prev, dup := seen[blk.Name]; dup {
				v.diags.Add(source.NewDiagnostic("ELEN-SEM-0006", source.SeverityError,
					fmt.Sprintf("duplicate policy block %q in %s", blk.Name, scope), blk.Span).
					WithNote(source.DiagnosticNote{Message: "previous policy block declared here", File: prev.File, StartLine: prev.Start.Line, StartColumn: prev.Start.Column}))
				continue
			}
			seen[blk.Name] = blk.Span
		}
		v.checkDuplicateProps(scope+"."+blk.Name, blk.Properties)
		for _, p := range blk.Properties {
			v.validateExpr(p.Value)
			kind, known := schema[p.Name]
			if !known {
				v.err("ELEN-PRX-0001", fmt.Sprintf("unknown property %q in %s.%s", p.Name, scope, blk.Name), p.Span)
				continue
			}
			v.checkPolicyPropType(scope+"."+blk.Name+"."+p.Name, kind, p.Value, p.Span)
		}
		v.checkPolicyInvariants(scope, blk)
	}
}

func (v *validator) checkPolicyPropType(field string, kind policyKind, e ast.Expr, span source.Span) {
	switch kind {
	case pkString:
		if _, ok := extractStringLit(e); !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be a string literal", field), span)
		}
	case pkIdentOrString:
		if _, ok := extractIdentOrString(e); !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be an identifier or string literal", field), span)
		}
	case pkBool:
		if _, ok := extractBoolLit(e); !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be a boolean literal", field), span)
		}
	case pkInt:
		if _, ok := extractIntLit(e); !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be an integer literal", field), span)
		}
	case pkDuration:
		if _, ok := extractDurationLit(e); !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be a duration literal", field), span)
		}
	case pkSize:
		if _, ok := extractSizeOrUint(e); !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be a size or unsigned integer literal", field), span)
		}
	case pkStringList:
		arr, ok := e.(*ast.ArrayLiteralExpr)
		if !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be an array of string literals", field), span)
			return
		}
		for _, el := range arr.Elements {
			if _, ok := extractStringLit(el); !ok {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s elements must be string literals", field), el.NodeSpan())
			}
		}
	case pkIntList:
		arr, ok := e.(*ast.ArrayLiteralExpr)
		if !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be an array of integer literals", field), span)
			return
		}
		for _, el := range arr.Elements {
			if _, ok := extractIntLit(el); !ok {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s elements must be integer literals", field), el.NodeSpan())
			}
		}
	case pkStringMap:
		m, ok := e.(*ast.MapLiteralExpr)
		if !ok {
			v.err("ELEN-PRX-0012", fmt.Sprintf("%s must be a map literal of string keys and values", field), span)
			return
		}
		for _, entry := range m.Entries {
			if _, ok := extractStringLit(entry.Key); !ok {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s keys must be string literals", field), entry.Key.NodeSpan())
			}
			if _, ok := extractStringLit(entry.Value); !ok {
				v.err("ELEN-PRX-0012", fmt.Sprintf("%s values must be string literals", field), entry.Value.NodeSpan())
			}
		}
	}
}
