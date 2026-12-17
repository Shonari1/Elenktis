package resolver

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

func (c *resolverCtx) resolveDecl(d ast.Decl, scope *Scope) {
	switch decl := d.(type) {
	case *ast.FuncDecl:
		fnScope := c.pushGenericParams(decl.GenericParams, scope)
		paramScope := NewScope(fnScope, ScopeFunc, c.curMod.Name)
		for _, param := range decl.Params {
			c.resolveTypeExpr(param.Type, fnScope)
			sym := &Symbol{
				Name:     param.Name,
				Kind:     SymParam,
				Module:   c.curMod.Name,
				Span:     param.Span,
				TypeExpr: param.Type,
			}
			if prev, ok := paramScope.Define(sym); !ok {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
					fmt.Sprintf("duplicate parameter %q in function %q", param.Name, decl.Name), param.Span).
					WithNote(source.DiagnosticNote{
						Message:     "previous parameter declared here",
						File:        prev.Span.File,
						StartLine:   prev.Span.Start.Line,
						StartColumn: prev.Span.Start.Column,
					}))
			}
		}
		if decl.ReturnType != nil {
			c.resolveTypeExpr(decl.ReturnType, fnScope)
		}
		if decl.Body != nil {
			c.resolveBlock(decl.Body, paramScope)
		}
	case *ast.TypeDecl:
		typeScope := c.pushGenericParams(decl.GenericParams, scope)
		if decl.Alias != nil {
			c.resolveTypeExpr(decl.Alias, typeScope)
		}
		switch body := decl.Body.(type) {
		case *ast.StructDecl:
			for _, f := range body.Fields {
				c.resolveTypeExpr(f.Type, typeScope)
			}
		case *ast.EnumDecl:
			for _, v := range body.Variants {
				for _, t := range v.TupleTypes {
					c.resolveTypeExpr(t, typeScope)
				}
				for _, f := range v.Fields {
					c.resolveTypeExpr(f.Type, typeScope)
				}
			}
		}
	case *ast.ConstDecl:
		c.resolveTypeExpr(decl.Type, scope)
		c.resolveExpr(decl.Value, scope)
	case *ast.GlobalDecl:
		c.resolveTypeExpr(decl.Type, scope)
		c.resolveExpr(decl.Value, scope)
	case *ast.BackendDecl:
		for _, prop := range decl.Properties {
			c.resolveProxyPropertyValue(prop.Name, prop.Value, scope)
		}
	case *ast.ProxyDecl:
		c.resolveProxyDecl(decl, scope)
	}
}

func (c *resolverCtx) pushGenericParams(gps []ast.GenericParam, parent *Scope) *Scope {
	if len(gps) == 0 {
		return parent
	}
	gs := NewScope(parent, ScopeGeneric, c.curMod.Name)
	for _, gp := range gps {
		sym := &Symbol{
			Name:   gp.Name,
			Kind:   SymGenericParam,
			Module: c.curMod.Name,
			Span:   gp.Span,
		}
		if prev, ok := gs.Define(sym); !ok {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
				fmt.Sprintf("duplicate generic type parameter %q", gp.Name), gp.Span).
				WithNote(source.DiagnosticNote{
					Message:     "previous type parameter declared here",
					File:        prev.Span.File,
					StartLine:   prev.Span.Start.Line,
					StartColumn: prev.Span.Start.Column,
				}))
		}
		for _, b := range gp.Bounds {
			c.resolveQualifiedSymbol(b, parent, true)
		}
	}
	return gs
}

func (c *resolverCtx) resolveProxyDecl(decl *ast.ProxyDecl, scope *Scope) {
	pScope := NewScope(scope, ScopeProxy, c.curMod.Name)
	for _, prop := range decl.Properties {
		if prop.Name == "use_backend" {
			c.resolveBackendRef(prop.Value, scope)
		} else {
			c.resolveProxyPropertyValue(prop.Name, prop.Value, pScope)
		}
	}
	if decl.Limits != nil {
		for _, prop := range decl.Limits.Properties {
			c.resolveProxyPropertyValue(prop.Name, prop.Value, pScope)
		}
	}
	seenReqs := make(map[string]source.Span)
	for _, req := range decl.Requests {
		if prevSpan, dup := seenReqs[req.Name]; dup {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
				fmt.Sprintf("duplicate request blueprint %q in proxy %q", req.Name, decl.Name), req.Span).
				WithNote(source.DiagnosticNote{
					Message:     "previous request blueprint declared here",
					File:        prevSpan.File,
					StartLine:   prevSpan.Start.Line,
					StartColumn: prevSpan.Start.Column,
				}))
		} else {
			seenReqs[req.Name] = req.Span
		}
		c.resolveRequestDecl(req, pScope)
	}
	for _, hk := range decl.Hooks {
		sym := c.resolveExpr(hk.Target, scope)
		if hk.Target != nil && sym != nil && sym.Kind != SymFunc {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0008", source.SeverityError,
				fmt.Sprintf("hook %q target must reference a function, got %s", hk.Stage, sym.Kind), hk.Span))
		}
	}
}

func (c *resolverCtx) resolveRequestDecl(req *ast.RequestDecl, scope *Scope) {
	rScope := NewScope(scope, ScopeRequest, c.curMod.Name)
	for _, prop := range req.Properties {
		if prop.Name == "forward_to" {
			c.resolveBackendRef(prop.Value, scope)
		} else {
			c.resolveProxyPropertyValue(prop.Name, prop.Value, rScope)
		}
	}
	for _, blk := range []*ast.SchemaBlock{req.Headers, req.Query, req.Body} {
		if blk == nil {
			continue
		}
		sScope := NewScope(rScope, ScopeSchema, c.curMod.Name)
		for _, f := range blk.Fields {
			c.resolveTypeExpr(f.Type, scope)
			_, _ = sScope.Define(&Symbol{
				Name:     f.Name,
				Kind:     SymField,
				Module:   c.curMod.Name,
				Span:     f.Span,
				TypeExpr: f.Type,
			})
			if f.Constraint != nil {
				c.resolveExpr(f.Constraint, sScope)
			}
		}
	}
	if req.Replay != nil {
		for _, prop := range req.Replay.Properties {
			c.resolveProxyPropertyValue(prop.Name, prop.Value, rScope)
		}
	}
	if req.Authorize != nil && req.Authorize.Body != nil {
		authScope := NewScope(rScope, ScopeBlock, c.curMod.Name)
		for _, ctxName := range []string{"subject", "resource", "request", "tenant"} {
			_, _ = authScope.Define(&Symbol{
				Name:   ctxName,
				Kind:   SymBuiltinValue,
				Module: c.curMod.Name,
			})
		}
		c.resolveBlock(req.Authorize.Body, authScope)
	}
}

func (c *resolverCtx) resolveBackendRef(expr ast.Expr, scope *Scope) {
	if expr == nil {
		return
	}
	sym := c.resolveExpr(expr, scope)
	if sym != nil && sym.Kind != SymBackend {
		c.diags.Add(source.NewDiagnostic("ELEN-RES-0008", source.SeverityError,
			fmt.Sprintf("expected backend declaration, got %s %q", sym.Kind, sym.Name), expr.NodeSpan()))
	}
}

var proxyConfigLiterals = map[string]map[string]bool{
	"tls":              {"required": true, "optional": true, "disabled": true},
	"method":           {"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true},
	"authentication":   {"session": true, "jwt": true, "oidc": true, "mtls": true, "introspection": true, "none": true},
	"signature":        {"required": true, "disabled": true},
	"unknown_fields":   {"reject": true, "ignore": true},
	"duplicate_fields": {"reject": true, "last": true},
	"store":            {"distributed": true, "memory": true},
}

func (c *resolverCtx) resolveProxyPropertyValue(propName string, val ast.Expr, scope *Scope) {
	if val == nil {
		return
	}
	if _, isEnumProp := proxyConfigLiterals[propName]; isEnumProp {
		if _, ok := val.(*ast.IdentExpr); ok {
			return
		}
	}
	c.resolveExpr(val, scope)
}

func (c *resolverCtx) resolveTypeExpr(te ast.TypeExpr, scope *Scope) {
	if te == nil {
		return
	}
	switch t := te.(type) {
	case *ast.NamedType:
		sym := c.resolveQualifiedSymbol(t.Name, scope, true)
		if sym != nil && !sym.Kind.IsType() {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0008", source.SeverityError,
				fmt.Sprintf("%q is a %s, not a type", sym.Name, sym.Kind), t.Span))
		} else if sym != nil {
			c.prog.Resolutions[t] = sym
		}
		for _, arg := range t.TypeArgs {
			c.resolveTypeExpr(arg, scope)
		}
	case *ast.UnionType:
		for _, opt := range t.Options {
			c.resolveTypeExpr(opt, scope)
		}
	case *ast.OptionalType:
		c.resolveTypeExpr(t.Inner, scope)
	case *ast.ArrayType:
		c.resolveTypeExpr(t.Elem, scope)
	case *ast.TupleType:
		for _, el := range t.Elements {
			c.resolveTypeExpr(el, scope)
		}
	}
}

func (c *resolverCtx) resolveQualifiedSymbol(qn ast.QualifiedName, scope *Scope, reportUndefined bool) *Symbol {
	if len(qn.Parts) == 0 {
		return nil
	}
	first, ok := scope.Lookup(qn.Parts[0])
	if !ok {
		if reportUndefined {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
				fmt.Sprintf("undefined symbol %q", qn.Parts[0]), qn.Span))
		}
		return nil
	}
	if len(qn.Parts) == 1 {
		return first
	}

	cur := first
	for i := 1; i < len(qn.Parts); i++ {
		memberName := qn.Parts[i]
		switch cur.Kind {
		case SymModule:
			sym, found := cur.AllMember[memberName]
			if !found {
				if reportUndefined {
					c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
						fmt.Sprintf("undefined symbol %q in module %q", memberName, cur.Module), qn.Span))
				}
				return nil
			}
			if !sym.Pub && sym.Module != c.curMod.Name {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0006", source.SeverityError,
					fmt.Sprintf("cannot access private %s %q in module %q", sym.Kind, memberName, cur.Module), qn.Span))
				return nil
			}
			cur = sym
		case SymEnum:
			v, found := cur.Variants[memberName]
			if !found {
				if reportUndefined {
					c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
						fmt.Sprintf("undefined variant %q on enum %q", memberName, cur.Name), qn.Span))
				}
				return nil
			}
			cur = v
		default:
			if reportUndefined {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
					fmt.Sprintf("cannot qualify %q on %s %q", memberName, cur.Kind, cur.Name), qn.Span))
			}
			return nil
		}
	}
	return cur
}
