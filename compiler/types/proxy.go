package types

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
)

func authContextType(name string) (Type, bool) {
	switch name {
	case "subject":
		return opaqueUser, true
	case "resource":
		return &StructType{
			Module: "proxy",
			Name:   "AuthResource",
			Fields: []FieldInfo{
				{Name: "id", Pub: true, Type: TypUUID},
				{Name: "owner_id", Pub: true, Type: TypUUID},
				{Name: "tenant", Pub: true, Type: TypString},
				{Name: "owner", Pub: true, Type: TypUUID},
			},
			FieldIndex: map[string]FieldInfo{
				"id":       {Name: "id", Pub: true, Type: TypUUID},
				"owner_id": {Name: "owner_id", Pub: true, Type: TypUUID},
				"tenant":   {Name: "tenant", Pub: true, Type: TypString},
				"owner":    {Name: "owner", Pub: true, Type: TypUUID},
			},
		}, true
	case "request":
		return opaqueRequest, true
	case "tenant":
		return TypString, true
	}
	return nil, false
}

func (c *checker) checkBackendDecl(decl *ast.BackendDecl) {
	for _, prop := range decl.Properties {
		switch prop.Name {
		case "origin", "upstream":
			c.checkExpr(prop.Value, TypString, c.curScope)
		case "tls":
			if _, ok := prop.Value.(*ast.IdentExpr); !ok {
				c.checkExpr(prop.Value, TypString, c.curScope)
			}
		case "timeout", "connect_timeout", "request_timeout":
			c.checkExpr(prop.Value, TypDuration, c.curScope)
		case "max_connections":
			c.checkExpr(prop.Value, TypInt, c.curScope)
		case "allow_redirects", "insecure_allow_http":
			c.checkExpr(prop.Value, TypBool, c.curScope)
		}
	}
}

func (c *checker) checkProxyDecl(decl *ast.ProxyDecl) {
	for _, prop := range decl.Properties {
		switch prop.Name {
		case "listen":
			c.checkExpr(prop.Value, TypString, c.curScope)
		case "timeout":
			c.checkExpr(prop.Value, TypDuration, c.curScope)
		case "max_body":
			c.checkExpr(prop.Value, TypUInt, c.curScope)
		case "tls":
			if _, ok := prop.Value.(*ast.IdentExpr); !ok {
				c.checkExpr(prop.Value, TypString, c.curScope)
			}
		}
	}
	if decl.Limits != nil {
		for _, prop := range decl.Limits.Properties {
			switch prop.Name {
			case "max_body", "max_body_bytes", "max_header_bytes", "max_query_bytes", "max_response_bytes", "max_hook_memory":
				c.checkExpr(prop.Value, TypUInt, c.curScope)
			case "timeout", "request_timeout":
				c.checkExpr(prop.Value, TypDuration, c.curScope)
			case "max_json_depth", "max_array_items", "rate_limit_rpm", "max_concurrent_requests", "max_tasks_per_request", "max_hook_fuel", "queue_capacity":
				c.checkExpr(prop.Value, TypInt, c.curScope)
			}
		}
	}
	for _, req := range decl.Requests {
		c.checkRequestDecl(req)
	}
	for _, hk := range decl.Hooks {
		c.checkHookSignature(hk)
	}
}

func (c *checker) checkRequestDecl(req *ast.RequestDecl) {
	if req == nil {
		return
	}
	for _, prop := range req.Properties {
		switch prop.Name {
		case "id", "path", "content_type":
			c.checkExpr(prop.Value, TypString, c.curScope)
		case "method", "authentication", "signature", "unknown_fields", "duplicate_fields":
			if _, ok := prop.Value.(*ast.IdentExpr); !ok {
				c.checkExpr(prop.Value, TypString, c.curScope)
			}
		}
	}
	for _, blk := range []*ast.SchemaBlock{req.Headers, req.Query, req.Body} {
		if blk == nil {
			continue
		}
		schemaScope := c.newChildScope(c.curScope, resolver.ScopeSchema)
		for _, f := range blk.Fields {
			ft := c.resolveTypeExpr(f.Type, nil, c.curScope)
			sym := &resolver.Symbol{
				Name:   f.Name,
				Kind:   resolver.SymField,
				Module: c.curMod,
				Span:   f.Span,
			}
			_, _ = schemaScope.Define(sym)
			c.localTypes[sym] = ft
			if f.Constraint != nil {
				c.checkExpr(f.Constraint, TypBool, schemaScope)
			}
		}
	}
	if req.Replay != nil {
		for _, prop := range req.Replay.Properties {
			switch prop.Name {
			case "enabled", "nonce_required":
				c.checkExpr(prop.Value, TypBool, c.curScope)
			case "window", "max_age", "clock_skew":
				c.checkExpr(prop.Value, TypDuration, c.curScope)
			case "store":
				if _, ok := prop.Value.(*ast.IdentExpr); !ok {
					c.checkExpr(prop.Value, TypString, c.curScope)
				}
			}
		}
	}
	if req.Authorize != nil && req.Authorize.Body != nil {
		prevAuth := c.curInAuth
		c.curInAuth = true
		c.checkBlock(req.Authorize.Body, c.curScope)
		c.curInAuth = prevAuth
	}
}

func (c *checker) checkHookSignature(hk ast.HookDecl) {
	if hk.Target == nil {
		return
	}
	t := c.inferExpr(hk.Target, c.curScope)
	if t.Kind() == KindError {
		return
	}
	ft, ok := t.(*FuncType)
	if !ok {
		c.err("ELEN-TYP-0017", fmt.Sprintf("hook %q target must be a function, got %s", hk.Stage, t.String()), hk.Span)
		return
	}
	if !isPermittedHookSignature(ft) {
		c.err("ELEN-TYP-0017", fmt.Sprintf("invalid signature for hook %q: got %s, expected fn(HookContext[, ValidatedBody]) -> HookDecision | Result<HookDecision, Error>", hk.Stage, ft.String()), hk.Span)
	}
}

func isPermittedHookSignature(ft *FuncType) bool {
	if ft.Async {
		return false
	}
	switch len(ft.Params) {
	case 1:
		if ft.Params[0].Kind() != KindHookContext {
			return false
		}
	case 2:
		if ft.Params[0].Kind() != KindHookContext || ft.Params[1].Kind() != KindValidatedBody {
			return false
		}
	default:
		return false
	}
	if ft.Return.Kind() == KindHookDecision {
		return true
	}
	if gt, ok := ft.Return.(*GenericType); ok && gt.kind == KindResult && len(gt.Args) == 2 {
		return gt.Args[0].Kind() == KindHookDecision && gt.Args[1].Kind() == KindErrorValue
	}
	return false
}
