package types

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/token"
)

func (c *checker) checkBinaryExpr(e *ast.BinaryExpr, scope *resolver.Scope) Type {
	switch e.Op {
	case token.AndAnd, token.OrOr:
		c.checkExpr(e.Left, TypBool, scope)
		c.checkExpr(e.Right, TypBool, scope)
		return TypBool

	case token.EqEq, token.BangEq:
		var lt, rt Type
		if isNullExpr(e.Left) && !isNullExpr(e.Right) {
			rt = c.inferExpr(e.Right, scope)
			lt = c.checkExpr(e.Left, rt, scope)
		} else if isNullExpr(e.Right) {
			lt = c.inferExpr(e.Left, scope)
			rt = c.checkExpr(e.Right, lt, scope)
		} else {
			lt = c.inferExpr(e.Left, scope)
			rt = c.inferExpr(e.Right, scope)
		}
		if lt.Kind() == KindError || rt.Kind() == KindError {
			return TypBool
		}
		if lt.Kind() == KindUntypedInt && IsInteger(rt.Kind()) {
			lt = c.checkExpr(e.Left, rt, scope)
		} else if rt.Kind() == KindUntypedInt && IsInteger(lt.Kind()) {
			rt = c.checkExpr(e.Right, lt, scope)
		} else if lt.Kind() == KindUntypedFloat && IsFloat(rt.Kind()) {
			lt = c.checkExpr(e.Left, rt, scope)
		} else if rt.Kind() == KindUntypedFloat && IsFloat(lt.Kind()) {
			rt = c.checkExpr(e.Right, lt, scope)
		}
		lt = materializeType(lt)
		rt = materializeType(rt)
		if !Equal(lt, rt) {
			c.err("ELEN-TYP-0003", fmt.Sprintf("cannot compare %s and %s with %s", lt.String(), rt.String(), e.Op), e.Span)
			return TypBool
		}
		if !Implements(lt, IfaceEq) {
			c.err("ELEN-TYP-0007", fmt.Sprintf("type %s does not implement Eq", lt.String()), e.Span)
		}
		return TypBool

	case token.Lt, token.LtEq, token.Gt, token.GtEq:
		lt := c.inferExpr(e.Left, scope)
		rt := c.inferExpr(e.Right, scope)
		if lt.Kind() == KindError || rt.Kind() == KindError {
			return TypBool
		}
		if lt.Kind() == KindUntypedInt && IsInteger(rt.Kind()) {
			lt = c.checkExpr(e.Left, rt, scope)
		} else if rt.Kind() == KindUntypedInt && IsInteger(lt.Kind()) {
			rt = c.checkExpr(e.Right, lt, scope)
		} else if lt.Kind() == KindUntypedFloat && IsFloat(rt.Kind()) {
			lt = c.checkExpr(e.Left, rt, scope)
		} else if rt.Kind() == KindUntypedFloat && IsFloat(lt.Kind()) {
			rt = c.checkExpr(e.Right, lt, scope)
		}
		lt = materializeType(lt)
		rt = materializeType(rt)
		if !Equal(lt, rt) {
			c.err("ELEN-TYP-0003", fmt.Sprintf("cannot order %s and %s with %s", lt.String(), rt.String(), e.Op), e.Span)
			return TypBool
		}
		if !Implements(lt, IfaceOrd) {
			c.err("ELEN-TYP-0007", fmt.Sprintf("type %s does not implement Ord", lt.String()), e.Span)
		}
		return TypBool

	case token.Plus, token.Minus, token.Star, token.Slash, token.Percent:
		lt := c.inferExpr(e.Left, scope)
		rt := c.inferExpr(e.Right, scope)
		if lt.Kind() == KindError || rt.Kind() == KindError {
			return TypError
		}
		if lt.Kind() == KindUntypedInt && IsInteger(rt.Kind()) && rt.Kind() != KindUntypedInt {
			lt = c.checkExpr(e.Left, rt, scope)
		} else if rt.Kind() == KindUntypedInt && IsInteger(lt.Kind()) && lt.Kind() != KindUntypedInt {
			rt = c.checkExpr(e.Right, lt, scope)
		} else if lt.Kind() == KindUntypedFloat && IsFloat(rt.Kind()) && rt.Kind() != KindUntypedFloat {
			lt = c.checkExpr(e.Left, rt, scope)
		} else if rt.Kind() == KindUntypedFloat && IsFloat(lt.Kind()) && lt.Kind() != KindUntypedFloat {
			rt = c.checkExpr(e.Right, lt, scope)
		}
		if lt.Kind() == KindUntypedInt && rt.Kind() == KindUntypedInt {
			return TypUntypedInt
		}
		if lt.Kind() == KindUntypedFloat && rt.Kind() == KindUntypedFloat {
			return TypUntypedFloat
		}
		lt = materializeType(lt)
		rt = materializeType(rt)
		if !Equal(lt, rt) {
			c.err("ELEN-TYP-0003", fmt.Sprintf("binary operator %s requires matching types, got %s and %s", e.Op, lt.String(), rt.String()), e.Span)
			return TypError
		}
		if e.Op == token.Percent {
			if !IsInteger(lt.Kind()) {
				c.err("ELEN-TYP-0003", fmt.Sprintf("operator %% requires integer type, got %s", lt.String()), e.Span)
				return TypError
			}
			return lt
		}
		if !IsNumeric(lt.Kind()) {
			c.err("ELEN-TYP-0003", fmt.Sprintf("arithmetic operator %s requires numeric type, got %s", e.Op, lt.String()), e.Span)
			return TypError
		}
		return lt
	}
	return TypError
}

func (c *checker) checkMemberExpr(e *ast.MemberExpr, scope *resolver.Scope) Type {
	if sym := c.prog.Resolutions[e]; sym != nil {
		if t, ok := c.declTypes[sym]; ok {
			return t
		}
		if sym.IsStdlib && sym.Module != "" {
			if modMap, ok := StdlibFuncSchemes[sym.Module]; ok {
				if sc, ok := modMap[sym.Name]; ok {
					ret := sc.Return
					if sc.Async {
						ret = NewGenericType(KindTask, "Task", sc.Return)
					}
					return &FuncType{Async: sc.Async, Params: sc.Params, Return: ret}
				}
			}
		}
		if sym.Kind == resolver.SymEnumVariant {
			if id, ok := e.Object.(*ast.IdentExpr); ok {
				if enumSym := c.prog.Resolutions[id]; enumSym != nil {
					if en, ok := c.declTypes[enumSym].(*EnumType); ok {
						if vi, exists := en.VariantIndex[e.Member]; exists {
							if vi.VariantKind == ast.EnumVariantUnit {
								return en
							}
							if vi.VariantKind == ast.EnumVariantTuple {
								return &FuncType{Params: vi.TupleTypes, Return: en}
							}
						}
					}
				}
			}
		}
	}

	objT := c.inferExpr(e.Object, scope)
	if objT.Kind() == KindError {
		return TypError
	}
	if rt, ok := objT.(*RefType); ok {
		objT = rt.Inner
	}
	if st, ok := objT.(*StructType); ok {
		if fi, exists := st.FieldIndex[e.Member]; exists {
			if !fi.Pub && st.Module != c.curMod {
				c.err("ELEN-TYP-0001", fmt.Sprintf("cannot access private field %q of struct %s", e.Member, st.String()), e.Span)
				return TypError
			}
			return fi.Type
		}
	}
	if ft, ok := lookupBuiltinField(objT, e.Member); ok {
		return ft
	}
	if mt, ok := lookupMemberMethod(objT, e.Member); ok {
		if mt.Async {
			return &FuncType{
				Async:  true,
				Params: mt.Params,
				Return: NewGenericType(KindTask, "Task", mt.Return),
			}
		}
		return mt
	}
	if en, ok := objT.(*EnumType); ok {
		if vi, exists := en.VariantIndex[e.Member]; exists {
			if vi.VariantKind == ast.EnumVariantUnit {
				return en
			}
			if vi.VariantKind == ast.EnumVariantTuple {
				return &FuncType{Params: vi.TupleTypes, Return: en}
			}
		}
	}
	c.err("ELEN-TYP-0010", fmt.Sprintf("no field or method named %q on type %s", e.Member, objT.String()), e.Span)
	return TypError
}

func (c *checker) checkIndexExpr(e *ast.IndexExpr, scope *resolver.Scope) Type {
	targetT := c.inferExpr(e.Target, scope)
	if targetT.Kind() == KindError {
		return TypError
	}
	if rt, ok := targetT.(*RefType); ok {
		targetT = rt.Inner
	}
	switch t := targetT.(type) {
	case *PrimitiveType:
		if t.kind == KindString {
			c.err("ELEN-TYP-0011", "direct indexing on String is prohibited; use .chars() or .bytes()", e.Span)
			return TypError
		}
		if t.kind == KindBytes {
			idxT := c.inferExpr(e.Index, scope)
			if idxT.Kind() != KindError && !IsInteger(idxT.Kind()) {
				c.err("ELEN-TYP-0003", fmt.Sprintf("Bytes index must be integer, got %s", idxT.String()), e.Index.NodeSpan())
			}
			return TypU8
		}
	case *GenericType:
		switch t.kind {
		case KindArray, KindList:
			idxT := c.inferExpr(e.Index, scope)
			if idxT.Kind() != KindError && !IsInteger(idxT.Kind()) {
				c.err("ELEN-TYP-0003", fmt.Sprintf("index must be integer, got %s", idxT.String()), e.Index.NodeSpan())
			}
			return t.Args[0]
		case KindMap, KindOrderedMap:
			c.checkExpr(e.Index, t.Args[0], scope)
			return NewGenericType(KindOption, "Option", t.Args[1])
		}
	}
	c.err("ELEN-TYP-0009", fmt.Sprintf("type %s does not support indexing", targetT.String()), e.Span)
	return TypError
}

func (c *checker) checkTryExpr(e *ast.TryExpr, scope *resolver.Scope) Type {
	innerT := c.inferExpr(e.Expr, scope)
	if innerT.Kind() == KindError {
		return TypError
	}
	gt, ok := innerT.(*GenericType)
	if !ok {
		c.err("ELEN-TYP-0012", fmt.Sprintf("operator '?' requires Result<T, E> or Option<T>, got %s", innerT.String()), e.Span)
		return TypError
	}
	switch gt.kind {
	case KindResult:
		retGT, ok := c.curRetType.(*GenericType)
		if !ok || retGT.kind != KindResult || len(retGT.Args) != 2 {
			c.err("ELEN-TYP-0012", "operator '?' on Result requires enclosing function to return Result<_, E>", e.Span)
			return gt.Args[0]
		}
		if !Equal(gt.Args[1], retGT.Args[1]) {
			c.err("ELEN-TYP-0012", fmt.Sprintf("incompatible '?' error type: %s vs enclosing function error type %s", gt.Args[1].String(), retGT.Args[1].String()), e.Span)
		}
		return gt.Args[0]
	case KindOption:
		retGT, ok := c.curRetType.(*GenericType)
		if !ok || retGT.kind != KindOption {
			c.err("ELEN-TYP-0012", "operator '?' on Option requires enclosing function to return Option<_>", e.Span)
		}
		return gt.Args[0]
	default:
		c.err("ELEN-TYP-0012", fmt.Sprintf("operator '?' requires Result<T, E> or Option<T>, got %s", innerT.String()), e.Span)
		return TypError
	}
}

func (c *checker) checkStructLiteral(e *ast.StructLiteralExpr, scope *resolver.Scope) Type {
	sym := c.prog.Resolutions[e]
	if sym == nil {
		return TypError
	}
	rawType := c.declTypes[sym]
	baseSt, ok := rawType.(*StructType)
	if !ok {
		return TypError
	}

	fieldExprs := make(map[string]ast.Expr, len(e.Fields))
	for _, f := range e.Fields {
		fieldExprs[f.Name] = f.Value
	}

	st := baseSt
	if len(baseSt.TypeParams) > 0 {
		env := make(map[int]Type, len(baseSt.TypeParams))
		for _, f := range e.Fields {
			fi, exists := baseSt.FieldIndex[f.Name]
			if !exists {
				continue
			}
			valT := c.inferExpr(f.Value, scope)
			if msg := unify(fi.Type, materializeType(valT), env); msg != "" {
				c.err("ELEN-TYP-0006", fmt.Sprintf("conflicting type inference in struct literal %s: %s", baseSt.Name, msg), f.Span)
				return TypError
			}
		}
		args := make([]Type, len(baseSt.TypeParams))
		for i, tp := range baseSt.TypeParams {
			arg, ok := env[tp.ID]
			if !ok {
				c.err("ELEN-TYP-0005", fmt.Sprintf("cannot infer type parameter %q for struct %s", tp.Name, baseSt.Name), e.Span)
				return TypError
			}
			args[i] = arg
		}
		inst := c.instantiateNominalType(baseSt, args, e.Span)
		var isSt bool
		st, isSt = inst.(*StructType)
		if !isSt {
			return TypError
		}
	}

	for _, f := range e.Fields {
		fi, exists := st.FieldIndex[f.Name]
		if !exists {
			c.err("ELEN-TYP-0010", fmt.Sprintf("struct %s has no field %q", st.String(), f.Name), f.Span)
			continue
		}
		c.checkExpr(f.Value, fi.Type, scope)
	}
	for _, fi := range st.Fields {
		if _, provided := fieldExprs[fi.Name]; !provided {
			c.err("ELEN-TYP-0003", fmt.Sprintf("missing field %q in struct literal %s", fi.Name, st.String()), e.Span)
		}
	}
	return st
}
