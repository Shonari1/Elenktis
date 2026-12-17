package types

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
)

func (c *checker) resolveTypeExpr(te ast.TypeExpr, tpEnv map[string]*TypeParam, scope *resolver.Scope) Type {
	if te == nil {
		return TypUnit
	}
	switch t := te.(type) {
	case *ast.NamedType:
		if len(t.Name.Parts) == 1 && tpEnv != nil {
			if tp, ok := tpEnv[t.Name.Parts[0]]; ok {
				if len(t.TypeArgs) > 0 {
					c.err("ELEN-TYP-0008", fmt.Sprintf("type parameter %q cannot take type arguments", tp.Name), t.Span)
					return TypError
				}
				return tp
			}
		}

		if len(t.TypeArgs) > 0 {
			if c.typeNest >= c.cfg.MaxInstantiationDepth {
				c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded", c.cfg.MaxInstantiationDepth), t.Span)
				return TypError
			}
			c.typeNest++
			defer func() { c.typeNest-- }()
		}
		args := make([]Type, len(t.TypeArgs))
		for i, ta := range t.TypeArgs {
			args[i] = c.resolveTypeExpr(ta, tpEnv, scope)
		}

		if len(t.Name.Parts) == 1 {
			if bt, errMsg := universeBuiltinType(t.Name.Parts[0], args); bt != nil {
				if errMsg != "" {
					c.err("ELEN-TYP-0008", errMsg, t.Span)
					return TypError
				}
				c.validateBuiltinCollectionConstraints(bt, t.Span)
				return bt
			}
		}

		sym := c.prog.Resolutions[t]
		if sym == nil && scope != nil && len(t.Name.Parts) == 1 {
			sym, _ = scope.Lookup(t.Name.Parts[0])
		}
		if sym == nil {
			return TypError // already diagnosed by resolver
		}
		if sym.IsStdlib && sym.Module != "" {
			if modMap, ok := StdlibBuiltinTypes[sym.Module]; ok {
				if st, ok := modMap[sym.Name]; ok {
					if len(args) > 0 {
						c.err("ELEN-TYP-0008", fmt.Sprintf("type %s does not accept type arguments", sym.Name), t.Span)
						return TypError
					}
					return st
				}
			}
			if bt, errMsg := universeBuiltinType(sym.Name, args); bt != nil {
				if errMsg != "" {
					c.err("ELEN-TYP-0008", errMsg, t.Span)
					return TypError
				}
				c.validateBuiltinCollectionConstraints(bt, t.Span)
				return bt
			}
		}
		if td, ok := sym.Decl.(*ast.TypeDecl); ok {
			if td.Alias != nil {
				if c.typeState[td] == 1 {
					c.err("ELEN-TYP-0002", fmt.Sprintf("cyclic type alias %q", td.Name), t.Span)
					return TypError
				}
				if c.typeState[td] == 0 {
					c.finishTypeDecl(td)
				}
				if len(args) > 0 {
					c.err("ELEN-TYP-0008", fmt.Sprintf("type alias %q does not accept generic arguments", td.Name), t.Span)
					return TypError
				}
				return c.out.TypeDefs[td]
			}
			base := c.out.TypeDefs[td]
			if base == nil {
				return TypError
			}
			return c.instantiateNominalType(base, args, t.Span)
		}
		return TypError

	case *ast.OptionalType:
		inner := c.resolveTypeExpr(t.Inner, tpEnv, scope)
		return NewGenericType(KindOption, "Option", inner)

	case *ast.ArrayType:
		elem := c.resolveTypeExpr(t.Elem, tpEnv, scope)
		return NewGenericType(KindArray, "Array", elem)

	case *ast.TupleType:
		if len(t.Elements) == 0 {
			return TypUnit
		}
		elems := make([]Type, len(t.Elements))
		for i, el := range t.Elements {
			elems[i] = c.resolveTypeExpr(el, tpEnv, scope)
		}
		return &TupleType{Elements: elems}

	case *ast.UnionType:
		opts := make([]Type, len(t.Options))
		for i, o := range t.Options {
			opts[i] = c.resolveTypeExpr(o, tpEnv, scope)
		}
		return MakeUnion(opts)
	}
	return TypError
}

func (c *checker) validateBuiltinCollectionConstraints(t Type, span source.Span) {
	gt, ok := t.(*GenericType)
	if !ok {
		return
	}
	switch gt.kind {
	case KindMap, KindOrderedMap:
		key := gt.Args[0]
		if key.Kind() != KindError && key.Kind() != KindTypeParam {
			if !Implements(key, IfaceHash) || !Implements(key, IfaceEq) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("map key type %s must implement Hash and Eq", key.String()), span)
			}
		} else if tp, ok := key.(*TypeParam); ok {
			if !Implements(tp, IfaceHash) || !Implements(tp, IfaceEq) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("type parameter %s used as map key must declare Hash + Eq bounds", tp.Name), span)
			}
		}
	case KindSet, KindOrderedSet:
		el := gt.Args[0]
		if el.Kind() != KindError && el.Kind() != KindTypeParam {
			if !Implements(el, IfaceHash) || !Implements(el, IfaceEq) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("set element type %s must implement Hash and Eq", el.String()), span)
			}
		}
	}
}

func (c *checker) instantiateNominalType(base Type, args []Type, span source.Span) Type {
	var tps []*TypeParam
	var modName, name string
	switch b := base.(type) {
	case *StructType:
		tps, modName, name = b.TypeParams, b.Module, b.Name
	case *EnumType:
		tps, modName, name = b.TypeParams, b.Module, b.Name
	default:
		return base
	}

	if len(tps) != len(args) {
		c.err("ELEN-TYP-0008", fmt.Sprintf("generic type %q expects %d type arguments, got %d", name, len(tps), len(args)), span)
		return TypError
	}
	if len(tps) == 0 {
		return base
	}

	// Verify interface bounds unless arg is still an uninstantiated TypeParam.
	for i, tp := range tps {
		arg := args[i]
		if arg.Kind() == KindError {
			return TypError
		}
		if arg.Kind() == KindTypeParam {
			continue
		}
		for _, bound := range tp.Bounds {
			if !Implements(arg, bound) {
				c.err("ELEN-TYP-0007", fmt.Sprintf("type %s does not satisfy interface bound %s for type parameter %q of %s", arg.String(), bound, tp.Name, name), span)
				return TypError
			}
		}
	}

	// Only monomorphize/cache concrete instantiations (no uninstantiated TypeParams).
	isConcrete := true
	for _, a := range args {
		if ContainsTypeParam(a) {
			isConcrete = false
			break
		}
	}

	key := monomorphKey(modName, name, args)
	if isConcrete {
		if cached, ok := c.out.InstantiationCache[key]; ok {
			return cached
		}
		if c.typeNest >= c.cfg.MaxInstantiationDepth {
			c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded while instantiating %s", c.cfg.MaxInstantiationDepth, key), span)
			return TypError
		}
		c.typeNest++
		defer func() { c.typeNest-- }()
	}

	var inst Type
	switch b := base.(type) {
	case *StructType:
		stInst, ok := InstantiateStructBounded(b, args, c.cfg.MaxInstantiationDepth)
		if !ok {
			c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded while instantiating %s", c.cfg.MaxInstantiationDepth, key), span)
			return TypError
		}
		inst = stInst
	case *EnumType:
		enInst, ok := InstantiateEnumBounded(b, args, c.cfg.MaxInstantiationDepth)
		if !ok {
			c.err("ELEN-TYP-0016", fmt.Sprintf("generic instantiation depth limit (%d) exceeded while instantiating %s", c.cfg.MaxInstantiationDepth, key), span)
			return TypError
		}
		inst = enInst
	}

	if isConcrete && inst != nil {
		c.out.InstantiationCache[key] = inst
		if !c.monoSet[key] {
			c.monoSet[key] = true
			c.out.Monomorphs = append(c.out.Monomorphs, MonomorphInstance{
				Key:      key,
				Module:   modName,
				Name:     name,
				TypeArgs: args,
				Type:     inst,
				Span:     span,
			})
		}
	}
	return inst
}

func monomorphKey(modName, name string, args []Type) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = a.String()
	}
	prefix := name
	if modName != "" {
		prefix = modName + "." + name
	}
	return fmt.Sprintf("%s<%s>", prefix, strings.Join(parts, ", "))
}
