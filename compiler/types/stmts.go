package types

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (c *checker) checkBlock(blk *ast.BlockStmt, scope *resolver.Scope) {
	if blk == nil {
		return
	}
	bScope := c.newChildScope(scope, resolver.ScopeBlock)
	for _, st := range blk.Stmts {
		c.checkStmt(st, bScope)
	}
}

func (c *checker) checkStmt(st ast.Stmt, scope *resolver.Scope) {
	if st == nil {
		return
	}
	switch s := st.(type) {
	case *ast.BlockStmt:
		c.checkBlock(s, scope)
	case *ast.LetStmt:
		valType := c.bindVarInit(s.Name, s.Type, s.Value, false, s.Span, scope)
		sym := &resolver.Symbol{Name: s.Name, Kind: resolver.SymVar, Mutable: false, Module: c.curMod, Span: s.Span, Decl: s}
		_, _ = scope.Define(sym)
		c.localTypes[sym] = valType
		c.out.NodeTypes[s] = valType
	case *ast.VarStmt:
		valType := c.bindVarInit(s.Name, s.Type, s.Value, true, s.Span, scope)
		sym := &resolver.Symbol{Name: s.Name, Kind: resolver.SymVar, Mutable: true, Module: c.curMod, Span: s.Span, Decl: s}
		_, _ = scope.Define(sym)
		c.localTypes[sym] = valType
		c.out.NodeTypes[s] = valType
	case *ast.AssignStmt:
		targetType := c.inferExpr(s.Target, scope)
		if mem, ok := s.Target.(*ast.MemberExpr); ok {
			if recvType := unwrapRefType(c.out.NodeTypes[mem.Object]); recvType != nil {
				switch recvType.Kind() {
				case KindHookContext, KindValidatedBody, KindHookDecision:
					c.err("ELEN-TYP-0003", fmt.Sprintf("cannot mutate field %q of immutable proxy hook type %s", mem.Member, recvType.String()), s.Span)
				}
			}
		}
		if s.Op == token.Assign {
			c.checkExpr(s.Value, targetType, scope)
		} else {
			mat := materializeType(targetType)
			if mat.Kind() != KindError && !IsNumeric(mat.Kind()) {
				c.err("ELEN-TYP-0003", fmt.Sprintf("compound assignment %s requires numeric type, got %s", s.Op, targetType.String()), s.Span)
			}
			c.checkExpr(s.Value, targetType, scope)
		}
	case *ast.ExprStmt:
		t := c.inferExpr(s.Expr, scope)
		if c.curInAuth {
			c.expectAssignable(t, TypBool, s.Span)
		} else if gt, ok := t.(*GenericType); ok && gt.kind == KindResult {
			c.err("ELEN-TYP-0013", "unused Result value; propagate with '?' or handle explicitly", s.Span)
		}
	case *ast.ReturnStmt:
		expected := c.curRetType
		if expected == nil {
			expected = TypUnit
		}
		if s.Value == nil {
			if expected.Kind() != KindUnit && expected.Kind() != KindError {
				c.err("ELEN-TYP-0003", fmt.Sprintf("expected return value of type %s", expected.String()), s.Span)
			}
		} else {
			c.checkExpr(s.Value, expected, scope)
		}
		c.out.NodeTypes[s] = TypNever
	case *ast.IfStmt:
		c.checkExpr(s.Cond, TypBool, scope)
		c.checkBlock(s.Then, scope)
		if s.Else != nil {
			c.checkStmt(s.Else, scope)
		}
	case *ast.WhileStmt:
		c.checkExpr(s.Cond, TypBool, scope)
		c.checkBlock(s.Body, scope)
	case *ast.ForStmt:
		iterType := materializeType(c.inferExpr(s.Iterable, scope))
		elemType := c.extractIterableElem(iterType, s.Iterable.NodeSpan())
		loopScope := c.newChildScope(scope, resolver.ScopeBlock)
		sym := &resolver.Symbol{Name: s.Var, Kind: resolver.SymVar, Module: c.curMod, Span: s.Span, Decl: s}
		_, _ = loopScope.Define(sym)
		c.localTypes[sym] = elemType
		if s.Body != nil {
			for _, inner := range s.Body.Stmts {
				c.checkStmt(inner, loopScope)
			}
		}
	case *ast.MatchStmt:
		c.checkMatch(s.Subject, s.Arms, nil, s.Span, scope)
	case *ast.DeferStmt:
		c.inferExpr(s.Expr, scope)
	}
}

func (c *checker) bindVarInit(name string, typeAnn ast.TypeExpr, init ast.Expr, mutable bool, span source.Span, scope *resolver.Scope) Type {
	if typeAnn != nil {
		ann := c.resolveTypeExpr(typeAnn, nil, scope)
		c.checkExpr(init, ann, scope)
		return ann
	}
	inferred := c.inferExpr(init, scope)
	mat := materializeType(inferred)
	if mat.Kind() == KindInvalid || ContainsTypeParam(mat) {
		c.err("ELEN-TYP-0005", fmt.Sprintf("cannot infer concrete type for %q; add an explicit type annotation", name), span)
		return TypError
	}
	return mat
}

func (c *checker) extractIterableElem(iter Type, span source.Span) Type {
	if iter.Kind() == KindError {
		return TypError
	}
	if iter.Kind() == KindBytes {
		return TypU8
	}
	if gt, ok := iter.(*GenericType); ok {
		switch gt.kind {
		case KindArray, KindList, KindSet, KindOrderedSet, KindChannel:
			return gt.Args[0]
		}
	}
	if iter.Kind() == KindString {
		c.err("ELEN-TYP-0009", "cannot iterate directly over String; call .chars() or .bytes()", span)
		return TypError
	}
	c.err("ELEN-TYP-0009", fmt.Sprintf("type %s is not iterable", iter.String()), span)
	return TypError
}

func (c *checker) checkLambda(e *ast.LambdaExpr, expected Type, scope *resolver.Scope) Type {
	var expFT *FuncType
	if expected != nil {
		expFT, _ = expected.(*FuncType)
	}
	lamScope := c.newChildScope(scope, resolver.ScopeFunc)
	paramTypes := make([]Type, len(e.Params))
	for i, p := range e.Params {
		pt := c.resolveTypeExpr(p.Type, nil, scope)
		paramTypes[i] = pt
		sym := &resolver.Symbol{Name: p.Name, Kind: resolver.SymParam, Module: c.curMod, Span: p.Span}
		_, _ = lamScope.Define(sym)
		c.localTypes[sym] = pt
	}
	ret := Type(TypUnit)
	if e.ReturnType != nil {
		ret = c.resolveTypeExpr(e.ReturnType, nil, scope)
	} else if expFT != nil && expFT.Return != nil {
		ret = expFT.Return
	}
	prevRet := c.curRetType
	prevAsync := c.curInAsync
	lamAsync := c.asyncLambdas[e] || (expFT != nil && expFT.Async)
	c.curRetType = ret
	c.curInAsync = lamAsync
	c.checkBlock(e.Body, lamScope)
	c.curRetType = prevRet
	c.curInAsync = prevAsync

	ft := &FuncType{Async: lamAsync, Params: paramTypes, Return: ret}
	c.out.NodeTypes[e] = ft
	return ft
}

func unwrapRefType(t Type) Type {
	for {
		rt, ok := t.(*RefType)
		if !ok || rt == nil {
			return t
		}
		t = rt.Inner
	}
}
