package hir

import (
	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func (l *lowerer) lowerExpr(expr ast.Expr) Expr {
	if expr == nil {
		return nil
	}
	et := l.nodeType(expr)
	switch e := expr.(type) {
	case *ast.LiteralExpr:
		return &LiteralExpr{TokenKind: e.TokenKind, Raw: e.Raw, Type: et, Span: e.Span}
	case *ast.IdentExpr:
		sym := l.lookupLocal(e.Name)
		if sym == nil {
			sym = l.res.Resolutions[e]
		}
		if sym != nil {
			sym = l.canonicalSym(sym, sym.Name)
		}
		return &VarExpr{Symbol: sym, Name: e.Name, Moved: l.own.MovedNodes[e], Type: et, Span: e.Span}
	case *ast.UnaryExpr:
		if e.Op == token.Minus {
			if lit, ok := e.Operand.(*ast.LiteralExpr); ok && lit.TokenKind == token.IntLit {
				return &LiteralExpr{TokenKind: lit.TokenKind, Raw: lit.Raw, Negated: true, Type: et, Span: e.Span}
			}
		}
		return &UnaryExpr{Op: e.Op, Operand: l.lowerExpr(e.Operand), Type: et, Span: e.Span}
	case *ast.BinaryExpr:
		return &BinaryExpr{Left: l.lowerExpr(e.Left), Op: e.Op, Right: l.lowerExpr(e.Right), Type: et, Span: e.Span}
	case *ast.ParenExpr:
		return l.lowerExpr(e.Inner)
	case *ast.CallExpr:
		args := make([]Expr, len(e.Args))
		for i, a := range e.Args {
			args[i] = l.lowerExpr(a)
		}
		call := &CallExpr{Args: args, Type: et, Span: e.Span}
		if id, ok := e.Callee.(*ast.IdentExpr); ok {
			switch id.Name {
			case "Ok", "Err", "Some", "Error", "length", "spawn", "yield":
				call.Builtin = id.Name
			default:
				call.Callee = l.lowerExpr(e.Callee)
				call.TargetSym = l.res.Resolutions[id]
			}
		} else if mem, ok := e.Callee.(*ast.MemberExpr); ok {
			sym := l.res.Resolutions[mem]
			if sym != nil && sym.IsStdlib {
				call.StdlibMod = sym.Module
				call.StdlibMember = sym.Name
				call.TargetSym = sym
			} else if sym != nil && sym.Kind == resolver.SymEnumVariant {
				call.EnumVariant = mem.Member
				if en, ok := et.(*types.EnumType); ok {
					call.EnumType = en
				}
			} else {
				call.Callee = l.lowerExpr(e.Callee)
				call.TargetSym = sym
			}
		} else {
			call.Callee = l.lowerExpr(e.Callee)
		}
		return call
	case *ast.MemberExpr:
		sym := l.res.Resolutions[e]
		me := &MemberExpr{Member: e.Member, Symbol: sym, Type: et, Span: e.Span}
		if sym == nil || sym.Kind == resolver.SymField {
			me.Object = l.lowerExpr(e.Object)
		}
		if sym != nil && sym.Kind == resolver.SymEnumVariant {
			me.EnumVariant = e.Member
			if en, ok := et.(*types.EnumType); ok {
				me.EnumType = en
			}
		}
		return me
	case *ast.IndexExpr:
		return &IndexExpr{Target: l.lowerExpr(e.Target), Index: l.lowerExpr(e.Index), Type: et, Span: e.Span}
	case *ast.TryExpr:
		return &TryExpr{Expr: l.lowerExpr(e.Expr), Type: et, Span: e.Span}
	case *ast.ArrayLiteralExpr:
		els := make([]Expr, len(e.Elements))
		for i, el := range e.Elements {
			els[i] = l.lowerExpr(el)
		}
		return &ArrayExpr{Elements: els, Type: et, Span: e.Span}
	case *ast.MapLiteralExpr:
		entries := make([]MapEntry, len(e.Entries))
		for i, en := range e.Entries {
			entries[i] = MapEntry{Key: l.lowerExpr(en.Key), Value: l.lowerExpr(en.Value)}
		}
		return &MapExpr{Entries: entries, Type: et, Span: e.Span}
	case *ast.StructLiteralExpr:
		fields := make([]FieldInit, len(e.Fields))
		for i, f := range e.Fields {
			fields[i] = FieldInit{Name: f.Name, Value: l.lowerExpr(f.Value)}
		}
		st, _ := et.(*types.StructType)
		return &StructExpr{StructType: st, Fields: fields, Type: et, Span: e.Span}
	case *ast.LambdaExpr:
		l.pushScope()
		params := make([]Param, len(e.Params))
		ft, _ := et.(*types.FuncType)
		for i, p := range e.Params {
			var pt types.Type = types.TypInvalid
			if ft != nil && i < len(ft.Params) {
				pt = ft.Params[i]
			}
			psym := &resolver.Symbol{Name: p.Name, Kind: resolver.SymParam, Module: l.curMod, Span: p.Span}
			l.bindLocal(p.Name, psym)
			params[i] = Param{Symbol: psym, Name: p.Name, Type: pt, Span: p.Span}
		}
		var ret types.Type = types.TypUnit
		if ft != nil && ft.Return != nil {
			ret = ft.Return
		}
		body := l.lowerBlock(e.Body)
		l.popScope()
		rawCaps := l.own.CapturedVars[e]
		caps := make([]*resolver.Symbol, len(rawCaps))
		for i, c := range rawCaps {
			caps[i] = l.canonicalSym(c, c.Name)
		}
		return &LambdaExpr{Params: params, ReturnType: ret, Body: body, Captured: caps, Type: et, Span: e.Span}
	case *ast.AwaitExpr:
		return &AwaitExpr{Expr: l.lowerExpr(e.Expr), Type: et, Span: e.Span}
	case *ast.MatchExpr:
		subj := l.lowerExpr(e.Subject)
		arms := make([]MatchArm, len(e.Arms))
		for i, a := range e.Arms {
			arms[i] = l.lowerMatchArm(a, subj.ExprType())
		}
		return &MatchExpr{Subject: subj, Arms: arms, Type: et, Span: e.Span}
	}
	return nil
}
