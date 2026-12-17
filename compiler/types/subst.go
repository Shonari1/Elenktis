package types

import (
	"fmt"
	"strings"
)

// Subst applies a TypeParam->Type mapping recursively, constructing concrete
// monomorphized types with cycle safety and depth bounds.
func Subst(t Type, env map[int]Type) Type {
	res, _ := SubstBounded(t, env, 64)
	return res
}

// SubstBounded is like Subst but reports false if instantiation depth exceeds maxDepth.
func SubstBounded(t Type, env map[int]Type, maxDepth int) (Type, bool) {
	if maxDepth <= 0 {
		maxDepth = 64
	}
	ctx := &substCtx{
		maxDepth: maxDepth,
		active:   make(map[string]Type),
	}
	res := ctx.subst(t, env, 0)
	return res, !ctx.overflowed
}

type substCtx struct {
	maxDepth   int
	overflowed bool
	active     map[string]Type
}

func (sc *substCtx) subst(t Type, env map[int]Type, depth int) Type {
	if t == nil || len(env) == 0 || sc.overflowed {
		return t
	}
	if depth > sc.maxDepth {
		sc.overflowed = true
		return TypError
	}
	switch x := t.(type) {
	case *TypeParam:
		if sub, ok := env[x.ID]; ok {
			return sub
		}
		return x
	case *GenericType:
		args := make([]Type, len(x.Args))
		for i, a := range x.Args {
			args[i] = sc.subst(a, env, depth+1)
		}
		return &GenericType{kind: x.kind, name: x.name, Args: args}
	case *TupleType:
		els := make([]Type, len(x.Elements))
		for i, el := range x.Elements {
			els[i] = sc.subst(el, env, depth+1)
		}
		return &TupleType{Elements: els}
	case *UnionType:
		opts := make([]Type, len(x.Options))
		for i, o := range x.Options {
			opts[i] = sc.subst(o, env, depth+1)
		}
		return MakeUnion(opts)
	case *FuncType:
		params := make([]Type, len(x.Params))
		for i, p := range x.Params {
			params[i] = sc.subst(p, env, depth+1)
		}
		return &FuncType{
			Async:  x.Async,
			Params: params,
			Return: sc.subst(x.Return, env, depth+1),
		}
	case *RefType:
		return &RefType{
			Mutable: x.Mutable,
			Inner:   sc.subst(x.Inner, env, depth+1),
		}
	case *StructType:
		if len(x.TypeParams) == 0 && len(x.TypeArgs) == 0 {
			return x
		}
		args := make([]Type, len(x.TypeArgs))
		for i, a := range x.TypeArgs {
			args[i] = sc.subst(a, env, depth+1)
		}
		if len(args) == 0 {
			args = make([]Type, len(x.TypeParams))
			for i, tp := range x.TypeParams {
				args[i] = sc.subst(tp, env, depth+1)
			}
		}
		return sc.instStruct(x, args, depth+1)
	case *EnumType:
		if len(x.TypeParams) == 0 && len(x.TypeArgs) == 0 {
			return x
		}
		args := make([]Type, len(x.TypeArgs))
		for i, a := range x.TypeArgs {
			args[i] = sc.subst(a, env, depth+1)
		}
		if len(args) == 0 {
			args = make([]Type, len(x.TypeParams))
			for i, tp := range x.TypeParams {
				args[i] = sc.subst(tp, env, depth+1)
			}
		}
		return sc.instEnum(x, args, depth+1)
	default:
		return t
	}
}

func (sc *substCtx) instStruct(base *StructType, args []Type, depth int) *StructType {
	if base == nil {
		return nil
	}
	src := base
	if base.Origin != nil {
		src = base.Origin
	}
	if len(src.TypeParams) == 0 {
		return src
	}
	if depth > sc.maxDepth {
		sc.overflowed = true
		return src
	}
	key := fmt.Sprintf("S:%s.%s<%s>", src.Module, src.Name, joinTypes(args))
	if existing, ok := sc.active[key]; ok {
		if st, ok := existing.(*StructType); ok {
			return st
		}
	}
	copiedArgs := make([]Type, len(args))
	copy(copiedArgs, args)
	out := &StructType{
		Module:     src.Module,
		Name:       src.Name,
		TypeParams: src.TypeParams,
		TypeArgs:   copiedArgs,
		Fields:     make([]FieldInfo, len(src.Fields)),
		FieldIndex: make(map[string]FieldInfo, len(src.Fields)),
		Decl:       src.Decl,
		Origin:     src,
	}
	sc.active[key] = out

	env := make(map[int]Type, len(src.TypeParams))
	for i, tp := range src.TypeParams {
		if i < len(args) {
			env[tp.ID] = args[i]
		}
	}
	for i, f := range src.Fields {
		nf := FieldInfo{
			Name: f.Name,
			Pub:  f.Pub,
			Type: sc.subst(f.Type, env, depth+1),
			Span: f.Span,
		}
		out.Fields[i] = nf
		out.FieldIndex[nf.Name] = nf
	}
	return out
}

func (sc *substCtx) instEnum(base *EnumType, args []Type, depth int) *EnumType {
	if base == nil {
		return nil
	}
	src := base
	if base.Origin != nil {
		src = base.Origin
	}
	if len(src.TypeParams) == 0 {
		return src
	}
	if depth > sc.maxDepth {
		sc.overflowed = true
		return src
	}
	key := fmt.Sprintf("E:%s.%s<%s>", src.Module, src.Name, joinTypes(args))
	if existing, ok := sc.active[key]; ok {
		if en, ok := existing.(*EnumType); ok {
			return en
		}
	}
	copiedArgs := make([]Type, len(args))
	copy(copiedArgs, args)
	out := &EnumType{
		Module:       src.Module,
		Name:         src.Name,
		TypeParams:   src.TypeParams,
		TypeArgs:     copiedArgs,
		Variants:     make([]EnumVariantInfo, len(src.Variants)),
		VariantIndex: make(map[string]EnumVariantInfo, len(src.Variants)),
		Decl:         src.Decl,
		Origin:       src,
	}
	sc.active[key] = out

	env := make(map[int]Type, len(src.TypeParams))
	for i, tp := range src.TypeParams {
		if i < len(args) {
			env[tp.ID] = args[i]
		}
	}
	for i, v := range src.Variants {
		nv := EnumVariantInfo{
			Name:        v.Name,
			VariantKind: v.VariantKind,
			Span:        v.Span,
		}
		if len(v.TupleTypes) > 0 {
			nv.TupleTypes = make([]Type, len(v.TupleTypes))
			for j, tt := range v.TupleTypes {
				nv.TupleTypes[j] = sc.subst(tt, env, depth+1)
			}
		}
		if len(v.Fields) > 0 {
			nv.Fields = make([]FieldInfo, len(v.Fields))
			nv.FieldIndex = make(map[string]FieldInfo, len(v.Fields))
			for j, f := range v.Fields {
				nf := FieldInfo{
					Name: f.Name,
					Pub:  f.Pub,
					Type: sc.subst(f.Type, env, depth+1),
					Span: f.Span,
				}
				nv.Fields[j] = nf
				nv.FieldIndex[nf.Name] = nf
			}
		}
		out.Variants[i] = nv
		out.VariantIndex[nv.Name] = nv
	}
	return out
}

func joinTypes(args []Type) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if a == nil {
			parts[i] = "<nil>"
		} else {
			parts[i] = a.String()
		}
	}
	return strings.Join(parts, ",")
}

// InstantiateStruct produces a concrete StructType by substituting TypeArgs for TypeParams.
func InstantiateStruct(base *StructType, args []Type) *StructType {
	ctx := &substCtx{maxDepth: 64, active: make(map[string]Type)}
	return ctx.instStruct(base, args, 0)
}

// InstantiateEnum produces a concrete EnumType by substituting TypeArgs for TypeParams.
func InstantiateEnum(base *EnumType, args []Type) *EnumType {
	ctx := &substCtx{maxDepth: 64, active: make(map[string]Type)}
	return ctx.instEnum(base, args, 0)
}

// InstantiateStructBounded instantiates a StructType enforcing maxDepth.
func InstantiateStructBounded(base *StructType, args []Type, maxDepth int) (*StructType, bool) {
	if maxDepth <= 0 {
		maxDepth = 64
	}
	ctx := &substCtx{maxDepth: maxDepth, active: make(map[string]Type)}
	res := ctx.instStruct(base, args, 0)
	return res, !ctx.overflowed
}

// InstantiateEnumBounded instantiates an EnumType enforcing maxDepth.
func InstantiateEnumBounded(base *EnumType, args []Type, maxDepth int) (*EnumType, bool) {
	if maxDepth <= 0 {
		maxDepth = 64
	}
	ctx := &substCtx{maxDepth: maxDepth, active: make(map[string]Type)}
	res := ctx.instEnum(base, args, 0)
	return res, !ctx.overflowed
}

// ContainsTypeParam reports whether t contains any unresolved generic TypeParam.
func ContainsTypeParam(t Type) bool {
	if t == nil {
		return false
	}
	switch x := t.(type) {
	case *TypeParam:
		return true
	case *GenericType:
		for _, a := range x.Args {
			if ContainsTypeParam(a) {
				return true
			}
		}
	case *TupleType:
		for _, el := range x.Elements {
			if ContainsTypeParam(el) {
				return true
			}
		}
	case *UnionType:
		for _, o := range x.Options {
			if ContainsTypeParam(o) {
				return true
			}
		}
	case *FuncType:
		for _, p := range x.Params {
			if ContainsTypeParam(p) {
				return true
			}
		}
		return ContainsTypeParam(x.Return)
	case *RefType:
		return ContainsTypeParam(x.Inner)
	case *StructType:
		for _, a := range x.TypeArgs {
			if ContainsTypeParam(a) {
				return true
			}
		}
		if len(x.TypeParams) > 0 && len(x.TypeArgs) == 0 {
			return true
		}
	case *EnumType:
		for _, a := range x.TypeArgs {
			if ContainsTypeParam(a) {
				return true
			}
		}
		if len(x.TypeParams) > 0 && len(x.TypeArgs) == 0 {
			return true
		}
	}
	return false
}
