package types

import "sort"

// IsInteger reports whether k is any signed, unsigned, or untyped integer type.
func IsInteger(k Kind) bool {
	switch k {
	case KindUntypedInt, KindI8, KindI16, KindI32, KindI64, KindInt,
		KindU8, KindU16, KindU32, KindU64, KindUInt:
		return true
	default:
		return false
	}
}

// IsSignedInteger reports whether k is a signed concrete integer type.
func IsSignedInteger(k Kind) bool {
	switch k {
	case KindI8, KindI16, KindI32, KindI64, KindInt:
		return true
	default:
		return false
	}
}

// IsUnsignedInteger reports whether k is an unsigned concrete integer type.
func IsUnsignedInteger(k Kind) bool {
	switch k {
	case KindU8, KindU16, KindU32, KindU64, KindUInt:
		return true
	default:
		return false
	}
}

// IsFloat reports whether k is a floating-point type.
func IsFloat(k Kind) bool {
	return k == KindUntypedFloat || k == KindF32 || k == KindF64
}

// IsNumeric reports whether k supports arithmetic operations.
func IsNumeric(k Kind) bool {
	return IsInteger(k) || IsFloat(k)
}

// Equal reports whether two static types are identical.
func Equal(a, b Type) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind() != b.Kind() {
		return false
	}
	switch x := a.(type) {
	case *PrimitiveType:
		return true
	case *OpaqueType:
		y := b.(*OpaqueType)
		return x.Module == y.Module && x.Name == y.Name
	case *GenericType:
		y := b.(*GenericType)
		if len(x.Args) != len(y.Args) {
			return false
		}
		for i := range x.Args {
			if !Equal(x.Args[i], y.Args[i]) {
				return false
			}
		}
		return true
	case *TupleType:
		y := b.(*TupleType)
		if len(x.Elements) != len(y.Elements) {
			return false
		}
		for i := range x.Elements {
			if !Equal(x.Elements[i], y.Elements[i]) {
				return false
			}
		}
		return true
	case *UnionType:
		y := b.(*UnionType)
		if len(x.Options) != len(y.Options) {
			return false
		}
		for i := range x.Options {
			if !Equal(x.Options[i], y.Options[i]) {
				return false
			}
		}
		return true
	case *FuncType:
		y := b.(*FuncType)
		if x.Async != y.Async || len(x.Params) != len(y.Params) {
			return false
		}
		for i := range x.Params {
			if !Equal(x.Params[i], y.Params[i]) {
				return false
			}
		}
		return Equal(x.Return, y.Return)
	case *RefType:
		y := b.(*RefType)
		return x.Mutable == y.Mutable && Equal(x.Inner, y.Inner)
	case *TypeParam:
		y := b.(*TypeParam)
		return x.ID == y.ID && x.Name == y.Name
	case *StructType:
		y := b.(*StructType)
		if x.Decl != y.Decl || x.Module != y.Module || x.Name != y.Name || len(x.TypeArgs) != len(y.TypeArgs) {
			return false
		}
		for i := range x.TypeArgs {
			if !Equal(x.TypeArgs[i], y.TypeArgs[i]) {
				return false
			}
		}
		return true
	case *EnumType:
		y := b.(*EnumType)
		if x.Decl != y.Decl || x.Module != y.Module || x.Name != y.Name || len(x.TypeArgs) != len(y.TypeArgs) {
			return false
		}
		for i := range x.TypeArgs {
			if !Equal(x.TypeArgs[i], y.TypeArgs[i]) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// MakeUnion canonicalizes options by flattening nested unions and removing duplicates.
func MakeUnion(options []Type) Type {
	var flat []Type
	var add func(t Type)
	add = func(t Type) {
		if t == nil {
			return
		}
		if u, ok := t.(*UnionType); ok {
			for _, o := range u.Options {
				add(o)
			}
			return
		}
		for _, existing := range flat {
			if Equal(existing, t) {
				return
			}
		}
		flat = append(flat, t)
	}
	for _, opt := range options {
		add(opt)
	}
	if len(flat) == 0 {
		return TypNever
	}
	if len(flat) == 1 {
		return flat[0]
	}
	sort.SliceStable(flat, func(i, j int) bool {
		return flat[i].String() < flat[j].String()
	})
	return &UnionType{Options: flat}
}
