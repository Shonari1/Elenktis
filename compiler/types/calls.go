package types

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
)

func (c *checker) checkCall(e *ast.CallExpr, expected Type, scope *resolver.Scope) Type {
	if id, ok := e.Callee.(*ast.IdentExpr); ok {
		switch id.Name {
		case "Ok":
			if len(e.Args) != 1 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("Ok expects 1 argument, got %d", len(e.Args)), e.Span)
				return TypError
			}
			if gt, ok := expected.(*GenericType); ok && gt.kind == KindResult && len(gt.Args) == 2 {
				c.checkExpr(e.Args[0], gt.Args[0], scope)
				return expected
			}
			if expected == nil && c.curRetType != nil {
				if gt, ok := c.curRetType.(*GenericType); ok && gt.kind == KindResult && len(gt.Args) == 2 {
					c.checkExpr(e.Args[0], gt.Args[0], scope)
					return gt
				}
			}
			valT := materializeType(c.inferExpr(e.Args[0], scope))
			return NewGenericType(KindResult, "Result", valT, TypErrorValue)

		case "Err":
			if len(e.Args) != 1 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("Err expects 1 argument, got %d", len(e.Args)), e.Span)
				return TypError
			}
			if gt, ok := expected.(*GenericType); ok && gt.kind == KindResult && len(gt.Args) == 2 {
				c.checkExpr(e.Args[0], gt.Args[1], scope)
				return expected
			}
			if expected == nil && c.curRetType != nil {
				if gt, ok := c.curRetType.(*GenericType); ok && gt.kind == KindResult && len(gt.Args) == 2 {
					c.checkExpr(e.Args[0], gt.Args[1], scope)
					return gt
				}
			}
			errT := materializeType(c.inferExpr(e.Args[0], scope))
			return NewGenericType(KindResult, "Result", TypError, errT)

		case "Some":
			if len(e.Args) != 1 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("Some expects 1 argument, got %d", len(e.Args)), e.Span)
				return TypError
			}
			if gt, ok := expected.(*GenericType); ok && gt.kind == KindOption && len(gt.Args) == 1 {
				c.checkExpr(e.Args[0], gt.Args[0], scope)
				return expected
			}
			valT := materializeType(c.inferExpr(e.Args[0], scope))
			return NewGenericType(KindOption, "Option", valT)

		case "Error":
			if len(e.Args) < 1 || len(e.Args) > 2 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("Error expects 1 or 2 arguments, got %d", len(e.Args)), e.Span)
				return TypErrorValue
			}
			for _, arg := range e.Args {
				c.checkExpr(arg, TypString, scope)
			}
			return TypErrorValue

		case "length":
			if len(e.Args) != 1 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("length expects 1 argument, got %d", len(e.Args)), e.Span)
				return TypError
			}
			argT := c.inferExpr(e.Args[0], scope)
			if argT.Kind() == KindString || argT.Kind() == KindBytes {
				return TypInt
			}
			if gt, ok := argT.(*GenericType); ok {
				switch gt.kind {
				case KindArray, KindList, KindMap, KindOrderedMap, KindSet, KindOrderedSet:
					return TypInt
				}
			}
			if argT.Kind() != KindError {
				c.err("ELEN-TYP-0003", fmt.Sprintf("length does not accept type %s", argT.String()), e.Args[0].NodeSpan())
			}
			return TypInt

		case "spawn":
			if len(e.Args) != 1 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("spawn expects 1 argument, got %d", len(e.Args)), e.Span)
				return TypError
			}
			if lam, ok := e.Args[0].(*ast.LambdaExpr); ok {
				c.asyncLambdas[lam] = true
			}
			argT := c.inferExpr(e.Args[0], scope)
			if ft, ok := argT.(*FuncType); ok && len(ft.Params) == 0 {
				return NewGenericType(KindTask, "Task", ft.Return)
			}
			if gt, ok := argT.(*GenericType); ok && gt.kind == KindTask {
				return argT
			}
			return NewGenericType(KindTask, "Task", argT)

		case "yield":
			if len(e.Args) != 0 {
				c.err("ELEN-TYP-0008", fmt.Sprintf("yield expects 0 arguments, got %d", len(e.Args)), e.Span)
			}
			return TypUnit
		}

		// User-defined generic function call.
		if sym := c.prog.Resolutions[id]; sym != nil && sym.Kind == resolver.SymFunc {
			if fd, ok := sym.Decl.(*ast.FuncDecl); ok {
				if sig := c.funcState[fd]; sig != nil && len(sig.TypeParams) > 0 {
					return c.checkGenericCall(sig, e.Args, expected, e.Span, scope)
				}
			}
		}
	}

	if mem, ok := e.Callee.(*ast.MemberExpr); ok {
		if sym := c.prog.Resolutions[mem]; sym != nil {
			if sym.Kind == resolver.SymFunc {
				if fd, ok := sym.Decl.(*ast.FuncDecl); ok {
					if sig := c.funcState[fd]; sig != nil && len(sig.TypeParams) > 0 {
						return c.checkGenericCall(sig, e.Args, expected, e.Span, scope)
					}
				}
			}
			if sym.IsStdlib && sym.Module != "" {
				if modMap, ok := StdlibFuncSchemes[sym.Module]; ok {
					if sc, ok := modMap[sym.Name]; ok {
						return c.checkSchemeCall(sc, e.Args, expected, e.Span, scope)
					}
				}
			}
			if sym.Kind == resolver.SymEnumVariant {
				return c.checkEnumVariantCall(mem, e.Args, expected, e.Span, scope)
			}
		}
	}

	calleeT := c.inferExpr(e.Callee, scope)
	if calleeT.Kind() == KindError {
		for _, a := range e.Args {
			c.inferExpr(a, scope)
		}
		return TypError
	}
	ft, ok := calleeT.(*FuncType)
	if !ok {
		c.err("ELEN-TYP-0009", fmt.Sprintf("cannot call non-function type %s", calleeT.String()), e.Span)
		return TypError
	}
	if len(e.Args) != len(ft.Params) {
		c.err("ELEN-TYP-0008", fmt.Sprintf("expected %d call arguments, got %d", len(ft.Params), len(e.Args)), e.Span)
		return ft.Return
	}
	for i, arg := range e.Args {
		c.checkExpr(arg, ft.Params[i], scope)
	}
	if ft.Return == nil {
		return TypUnit
	}
	return ft.Return
}

func (c *checker) checkSchemeCall(sc *GenericFuncScheme, args []ast.Expr, expected Type, span source.Span, scope *resolver.Scope) Type {
	wrapTask := func(ret Type) Type {
		if sc.Async {
			return NewGenericType(KindTask, "Task", ret)
		}
		return ret
	}
	if sc.VariadicDisplay {
		if len(args) < len(sc.Params) {
			c.err("ELEN-TYP-0008", fmt.Sprintf("expected at least %d arguments, got %d", len(sc.Params), len(args)), span)
			return wrapTask(sc.Return)
		}
		for i, paramT := range sc.Params {
			c.checkExpr(args[i], paramT, scope)
		}
		for _, extra := range args[len(sc.Params):] {
			argT := materializeType(c.inferExpr(extra, scope))
			if argT.Kind() != KindError && !Implements(argT, IfaceDisplay) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("type %s does not implement Display", argT.String()), extra.NodeSpan())
			}
		}
		return wrapTask(sc.Return)
	}
	if len(args) != len(sc.Params) {
		c.err("ELEN-TYP-0008", fmt.Sprintf("expected %d arguments, got %d", len(sc.Params), len(args)), span)
		return wrapTask(sc.Return)
	}
	if len(sc.TypeParams) == 0 {
		for i, arg := range args {
			c.checkExpr(arg, sc.Params[i], scope)
		}
		return wrapTask(sc.Return)
	}

	env := make(map[int]Type, len(sc.TypeParams))
	if expected != nil {
		retPat := wrapTask(sc.Return)
		if msg := unify(retPat, expected, env); msg != "" {
			c.err("ELEN-TYP-0006", fmt.Sprintf("ambiguous generic return type inference: %s", msg), span)
			return TypError
		}
	}
	inferred := make([]Type, len(args))
	for i, arg := range args {
		inferred[i] = c.inferExpr(arg, scope)
		if inferred[i].Kind() != KindUntypedInt && inferred[i].Kind() != KindUntypedFloat {
			if msg := unify(sc.Params[i], inferred[i], env); msg != "" {
				c.err("ELEN-TYP-0006", fmt.Sprintf("ambiguous generic type inference: %s", msg), span)
				return TypError
			}
		}
	}
	for i := range args {
		if inferred[i].Kind() == KindUntypedInt || inferred[i].Kind() == KindUntypedFloat {
			if tp, ok := sc.Params[i].(*TypeParam); ok {
				if _, bound := env[tp.ID]; bound {
					continue
				}
			}
			if msg := unify(sc.Params[i], materializeType(inferred[i]), env); msg != "" {
				c.err("ELEN-TYP-0006", fmt.Sprintf("ambiguous generic type inference: %s", msg), span)
				return TypError
			}
		}
	}
	for _, tp := range sc.TypeParams {
		argT, ok := env[tp.ID]
		if !ok {
			c.err("ELEN-TYP-0005", fmt.Sprintf("cannot infer generic type parameter %q", tp.Name), span)
			return TypError
		}
		for _, bound := range tp.Bounds {
			if !Implements(argT, bound) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("type %s does not satisfy interface bound %s for parameter %q", argT.String(), bound, tp.Name), span)
				return TypError
			}
		}
	}
	for i, arg := range args {
		concreteParam := Subst(sc.Params[i], env)
		c.checkExpr(arg, concreteParam, scope)
	}
	ret := Subst(sc.Return, env)
	return wrapTask(ret)
}

func (c *checker) checkEnumVariantCall(mem *ast.MemberExpr, args []ast.Expr, expected Type, span source.Span, scope *resolver.Scope) Type {
	id, ok := mem.Object.(*ast.IdentExpr)
	if !ok {
		return TypError
	}
	enumSym := c.prog.Resolutions[id]
	if enumSym == nil {
		return TypError
	}
	en, ok := c.declTypes[enumSym].(*EnumType)
	if !ok {
		return TypError
	}
	vi, exists := en.VariantIndex[mem.Member]
	if !exists || vi.VariantKind != ast.EnumVariantTuple {
		c.err("ELEN-TYP-0009", fmt.Sprintf("enum variant %s.%s is not a tuple constructor", en.Name, mem.Member), span)
		return TypError
	}
	if len(args) != len(vi.TupleTypes) {
		c.err("ELEN-TYP-0008", fmt.Sprintf("variant %s.%s expects %d arguments, got %d", en.Name, mem.Member, len(vi.TupleTypes), len(args)), span)
		return en
	}
	for i, arg := range args {
		c.checkExpr(arg, vi.TupleTypes[i], scope)
	}
	return en
}

func (c *checker) checkGenericCall(sig *FuncSignature, args []ast.Expr, expected Type, span source.Span, scope *resolver.Scope) Type {
	if len(args) != len(sig.Params) {
		c.err("ELEN-TYP-0008", fmt.Sprintf("function %q expects %d arguments, got %d", sig.Name, len(sig.Params), len(args)), span)
		return TypError
	}
	env := make(map[int]Type, len(sig.TypeParams))
	for i, arg := range args {
		argT := materializeType(c.inferExpr(arg, scope))
		if msg := unify(sig.Params[i], argT, env); msg != "" {
			c.err("ELEN-TYP-0006", fmt.Sprintf("ambiguous generic type inference for %q: %s", sig.Name, msg), span)
			return TypError
		}
	}
	if expected != nil {
		retPat := sig.Return
		if sig.Async {
			retPat = NewGenericType(KindTask, "Task", sig.Return)
		}
		if msg := unify(retPat, expected, env); msg != "" {
			c.err("ELEN-TYP-0006", fmt.Sprintf("ambiguous generic return type inference for %q: %s", sig.Name, msg), span)
			return TypError
		}
	}

	typeArgs := make([]Type, len(sig.TypeParams))
	for i, tp := range sig.TypeParams {
		argT, ok := env[tp.ID]
		if !ok {
			c.err("ELEN-TYP-0005", fmt.Sprintf("cannot infer generic type parameter %q for function %q", tp.Name, sig.Name), span)
			return TypError
		}
		for _, bound := range tp.Bounds {
			if !Implements(argT, bound) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("type %s does not satisfy interface bound %s for parameter %q of %q", argT.String(), bound, tp.Name, sig.Name), span)
				return TypError
			}
		}
		typeArgs[i] = argT
	}

	if c.monoNest >= c.cfg.MaxInstantiationDepth {
		c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded calling %q", c.cfg.MaxInstantiationDepth, sig.Name), span)
		return TypError
	}
	c.monoNest++
	defer func() { c.monoNest-- }()

	concreteParams := make([]Type, len(sig.Params))
	for i, p := range sig.Params {
		sp, ok := SubstBounded(p, env, c.cfg.MaxInstantiationDepth)
		if !ok {
			c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded calling %q", c.cfg.MaxInstantiationDepth, sig.Name), span)
			return TypError
		}
		concreteParams[i] = sp
	}
	concreteRet, ok := SubstBounded(sig.Return, env, c.cfg.MaxInstantiationDepth)
	if !ok {
		c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded calling %q", c.cfg.MaxInstantiationDepth, sig.Name), span)
		return TypError
	}
	if sig.Async {
		concreteRet = NewGenericType(KindTask, "Task", concreteRet)
	}

	ft := &FuncType{Async: sig.Async, Params: concreteParams, Return: concreteRet}
	key := monomorphKey(sig.Module, sig.Name, typeArgs)
	c.out.InstantiationCache[key] = ft
	if !c.monoSet[key] {
		c.monoSet[key] = true
		c.out.Monomorphs = append(c.out.Monomorphs, MonomorphInstance{
			Key:      key,
			Module:   sig.Module,
			Name:     sig.Name,
			TypeArgs: typeArgs,
			Type:     ft,
			Span:     span,
		})
	}
	return concreteRet
}
