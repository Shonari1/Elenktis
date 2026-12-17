package types

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/token"
)

func (c *checker) checkExpr(expr ast.Expr, expected Type, scope *resolver.Scope) Type {
	if expr == nil {
		return TypInvalid
	}
	var res Type
	switch e := expr.(type) {
	case *ast.LiteralExpr:
		res = c.checkLiteralExpr(e, expected, c.unaryNegLit[e])

	case *ast.UnaryExpr:
		if e.Op == token.Minus {
			if lit, ok := e.Operand.(*ast.LiteralExpr); ok && lit.TokenKind == token.IntLit {
				c.unaryNegLit[lit] = true
				res = c.checkLiteralExpr(lit, expected, true)
				c.out.NodeTypes[lit] = res
				c.out.NodeTypes[e] = res
				return res
			}
		}
		actual := c.inferExpr(expr, scope)
		if expected != nil {
			c.expectAssignable(actual, expected, expr.NodeSpan())
		}
		res = actual

	case *ast.IdentExpr:
		if e.Name == "None" && expected != nil {
			if gt, ok := expected.(*GenericType); ok && gt.kind == KindOption {
				c.out.NodeTypes[e] = expected
				return expected
			}
		}
		actual := c.inferExpr(expr, scope)
		if expected != nil {
			c.expectAssignable(actual, expected, expr.NodeSpan())
		}
		res = actual

	case *ast.ArrayLiteralExpr:
		var elemExp Type
		outKind := KindArray
		outName := "Array"
		if expected != nil {
			if gt, ok := expected.(*GenericType); ok && (gt.kind == KindArray || gt.kind == KindList) && len(gt.Args) == 1 {
				elemExp = gt.Args[0]
				outKind = gt.kind
				outName = gt.name
			}
		}
		if len(e.Elements) == 0 {
			if elemExp == nil {
				c.err("ELEN-TYP-0005", "cannot infer element type for empty array literal; add a type annotation", e.Span)
				res = TypError
			} else {
				res = expected
			}
			c.out.NodeTypes[e] = res
			return res
		}
		var elemType Type
		for _, el := range e.Elements {
			var et Type
			if elemExp != nil {
				et = c.checkExpr(el, elemExp, scope)
			} else {
				et = materializeType(c.inferExpr(el, scope))
			}
			if elemType == nil {
				elemType = elemExp
				if elemType == nil {
					elemType = materializeType(et)
				}
			} else {
				c.expectAssignable(et, elemType, el.NodeSpan())
			}
		}
		if elemType == nil {
			elemType = TypError
		}
		res = NewGenericType(outKind, outName, elemType)
		if expected != nil {
			c.expectAssignable(res, expected, e.Span)
		}

	case *ast.MapLiteralExpr:
		var kExp, vExp Type
		outKind := KindMap
		outName := "Map"
		if expected != nil {
			if gt, ok := expected.(*GenericType); ok && (gt.kind == KindMap || gt.kind == KindOrderedMap) && len(gt.Args) == 2 {
				kExp = gt.Args[0]
				vExp = gt.Args[1]
				outKind = gt.kind
				outName = gt.name
			}
		}
		if len(e.Entries) == 0 {
			if kExp == nil || vExp == nil {
				c.err("ELEN-TYP-0005", "cannot infer key/value types for empty map literal; add a type annotation", e.Span)
				res = TypError
			} else {
				res = expected
			}
			c.out.NodeTypes[e] = res
			return res
		}
		var kType, vType Type
		for _, entry := range e.Entries {
			var kt, vt Type
			if kExp != nil {
				kt = c.checkExpr(entry.Key, kExp, scope)
			} else {
				kt = materializeType(c.inferExpr(entry.Key, scope))
			}
			if vExp != nil {
				vt = c.checkExpr(entry.Value, vExp, scope)
			} else {
				vt = materializeType(c.inferExpr(entry.Value, scope))
			}
			if kType == nil {
				kType = kExp
				if kType == nil {
					kType = materializeType(kt)
				}
			} else {
				c.expectAssignable(kt, kType, entry.Key.NodeSpan())
			}
			if vType == nil {
				vType = vExp
				if vType == nil {
					vType = materializeType(vt)
				}
			} else {
				c.expectAssignable(vt, vType, entry.Value.NodeSpan())
			}
		}
		if kType == nil {
			kType = TypError
		}
		if vType == nil {
			vType = TypError
		}
		if kType.Kind() != KindError && kType.Kind() != KindTypeParam && (!Implements(kType, IfaceHash) || !Implements(kType, IfaceEq)) {
			c.err("ELEN-TYP-0007", fmt.Sprintf("map key type %s must implement Hash and Eq", kType.String()), e.Span)
		}
		res = NewGenericType(outKind, outName, kType, vType)
		if expected != nil {
			c.expectAssignable(res, expected, e.Span)
		}

	case *ast.CallExpr:
		res = c.checkCall(e, expected, scope)

	case *ast.ParenExpr:
		res = c.checkExpr(e.Inner, expected, scope)

	case *ast.LambdaExpr:
		ft := c.checkLambda(e, expected, scope)
		if expected != nil {
			c.expectAssignable(ft, expected, e.Span)
		}
		res = ft

	case *ast.MatchExpr:
		res = c.checkMatch(e.Subject, e.Arms, expected, e.Span, scope)

	default:
		actual := c.inferExpr(expr, scope)
		if expected != nil {
			c.expectAssignable(actual, expected, expr.NodeSpan())
		}
		res = actual
	}

	c.out.NodeTypes[expr] = res
	return res
}

func (c *checker) inferExpr(expr ast.Expr, scope *resolver.Scope) Type {
	if expr == nil {
		return TypInvalid
	}
	var res Type
	switch e := expr.(type) {
	case *ast.LiteralExpr:
		res = c.checkLiteralExpr(e, nil, c.unaryNegLit[e])

	case *ast.IdentExpr:
		res = c.inferIdent(e, scope)

	case *ast.UnaryExpr:
		switch e.Op {
		case token.Minus:
			if lit, ok := e.Operand.(*ast.LiteralExpr); ok && lit.TokenKind == token.IntLit {
				c.unaryNegLit[lit] = true
				res = c.checkLiteralExpr(lit, nil, true)
				c.out.NodeTypes[lit] = res
				c.out.NodeTypes[e] = res
				return res
			}
			opT := c.inferExpr(e.Operand, scope)
			mat := materializeType(opT)
			if mat.Kind() != KindError && (!IsNumeric(mat.Kind()) || IsUnsignedInteger(mat.Kind())) {
				c.err("ELEN-TYP-0003", fmt.Sprintf("unary '-' is not valid for type %s", opT.String()), e.Span)
				res = TypError
			} else {
				res = opT
			}
		case token.Plus:
			opT := c.inferExpr(e.Operand, scope)
			mat := materializeType(opT)
			if mat.Kind() != KindError && !IsNumeric(mat.Kind()) {
				c.err("ELEN-TYP-0003", fmt.Sprintf("unary '+' requires numeric type, got %s", opT.String()), e.Span)
				res = TypError
			} else {
				res = opT
			}
		case token.Bang:
			c.checkExpr(e.Operand, TypBool, scope)
			res = TypBool
		case token.Amp:
			inner := c.inferExpr(e.Operand, scope)
			res = &RefType{Mutable: false, Inner: inner}
		case token.AmpMut:
			if id, ok := e.Operand.(*ast.IdentExpr); ok {
				var sym *resolver.Symbol
				if scope != nil {
					sym, _ = scope.Lookup(id.Name)
				}
				if sym == nil {
					sym = c.prog.Resolutions[id]
				}
				if sym != nil && !sym.Mutable && sym.Kind == resolver.SymVar {
					c.err("ELEN-TYP-0003", fmt.Sprintf("cannot take '&mut' of immutable binding %q", id.Name), e.Span)
				}
			}
			inner := c.inferExpr(e.Operand, scope)
			if base := unwrapRefType(inner); base != nil {
				switch base.Kind() {
				case KindHookContext, KindValidatedBody, KindHookDecision:
					c.err("ELEN-TYP-0003", fmt.Sprintf("cannot take mutable reference '&mut' to immutable proxy hook type %s", base.String()), e.Span)
				}
			}
			res = &RefType{Mutable: true, Inner: inner}
		case token.Star:
			opT := c.inferExpr(e.Operand, scope)
			if rt, ok := opT.(*RefType); ok {
				res = rt.Inner
			} else if opT.Kind() == KindError {
				res = TypError
			} else {
				c.err("ELEN-TYP-0010", fmt.Sprintf("cannot dereference non-reference type %s", opT.String()), e.Span)
				res = TypError
			}
		default:
			res = c.inferExpr(e.Operand, scope)
		}

	case *ast.BinaryExpr:
		res = c.checkBinaryExpr(e, scope)

	case *ast.CallExpr:
		res = c.checkCall(e, nil, scope)

	case *ast.MemberExpr:
		res = c.checkMemberExpr(e, scope)

	case *ast.IndexExpr:
		res = c.checkIndexExpr(e, scope)

	case *ast.TryExpr:
		res = c.checkTryExpr(e, scope)

	case *ast.ParenExpr:
		res = c.inferExpr(e.Inner, scope)

	case *ast.ArrayLiteralExpr:
		if len(e.Elements) == 0 {
			c.err("ELEN-TYP-0005", "cannot infer element type for empty array literal; add a type annotation", e.Span)
			res = TypError
			break
		}
		var elem Type
		for _, el := range e.Elements {
			t := c.inferExpr(el, scope)
			if elem == nil {
				elem = materializeType(t)
			} else {
				c.expectAssignable(t, elem, el.NodeSpan())
			}
		}
		res = NewGenericType(KindArray, "Array", elem)

	case *ast.MapLiteralExpr:
		if len(e.Entries) == 0 {
			c.err("ELEN-TYP-0005", "cannot infer key/value types for empty map literal; add a type annotation", e.Span)
			res = TypError
			break
		}
		var kType, vType Type
		for _, entry := range e.Entries {
			kt := c.inferExpr(entry.Key, scope)
			vt := c.inferExpr(entry.Value, scope)
			if kType == nil {
				kType = materializeType(kt)
			} else {
				c.expectAssignable(kt, kType, entry.Key.NodeSpan())
			}
			if vType == nil {
				vType = materializeType(vt)
			} else {
				c.expectAssignable(vt, vType, entry.Value.NodeSpan())
			}
		}
		if kType.Kind() != KindError && (!Implements(kType, IfaceHash) || !Implements(kType, IfaceEq)) {
			c.err("ELEN-TYP-0007", fmt.Sprintf("map key type %s must implement Hash and Eq", kType.String()), e.Span)
		}
		res = NewGenericType(KindMap, "Map", kType, vType)

	case *ast.StructLiteralExpr:
		res = c.checkStructLiteral(e, scope)

	case *ast.LambdaExpr:
		res = c.checkLambda(e, nil, scope)

	case *ast.AwaitExpr:
		if !c.curInAsync {
			c.err("ELEN-TYP-0015", "'await' can only be used inside an 'async fn'", e.Span)
		}
		opT := c.inferExpr(e.Expr, scope)
		if gt, ok := opT.(*GenericType); ok && gt.kind == KindTask && len(gt.Args) == 1 {
			res = gt.Args[0]
		} else if opT.Kind() == KindError {
			res = TypError
		} else {
			c.err("ELEN-TYP-0015", fmt.Sprintf("'await' requires Task<T>, got %s", opT.String()), e.Span)
			res = TypError
		}

	case *ast.MatchExpr:
		res = c.checkMatch(e.Subject, e.Arms, nil, e.Span, scope)

	default:
		res = TypError
	}

	c.out.NodeTypes[expr] = res
	return res
}

func (c *checker) inferIdent(e *ast.IdentExpr, scope *resolver.Scope) Type {
	if scope != nil {
		if sym, ok := scope.Lookup(e.Name); ok {
			if t, exists := c.localTypes[sym]; exists {
				return t
			}
			if t, exists := c.declTypes[sym]; exists {
				return t
			}
		}
	}
	sym := c.prog.Resolutions[e]
	if sym == nil && scope != nil {
		sym, _ = scope.Lookup(e.Name)
	}
	if sym == nil {
		return TypError
	}
	if t, ok := c.localTypes[sym]; ok {
		return t
	}
	if t, ok := c.declTypes[sym]; ok {
		return t
	}
	switch sym.Kind {
	case resolver.SymBuiltinValue:
		if sym.Name == "None" {
			c.err("ELEN-TYP-0005", "cannot infer type parameter T for 'None'; add a type annotation", e.Span)
			return TypError
		}
		if act, ok := authContextType(sym.Name); ok {
			return act
		}
	case resolver.SymModule:
		return &OpaqueType{Module: sym.Module, Name: "<module>"}
	case resolver.SymBuiltinFunc:
		if sc, ok := StdlibFuncSchemes["core"][sym.Name]; ok {
			return &FuncType{Async: sc.Async, Params: sc.Params, Return: sc.Return}
		}
	}
	return TypError
}
