package types

// Implements reports whether t satisfies the standard interface iface.
func Implements(t Type, iface Interface) bool {
	return implementsVisited(t, iface, make(map[Type]bool))
}

func implementsVisited(t Type, iface Interface, visited map[Type]bool) bool {
	if t == nil || t.Kind() == KindInvalid || t.Kind() == KindError {
		return false
	}
	if visited[t] {
		return true
	}
	visited[t] = true

	if tp, ok := t.(*TypeParam); ok {
		for _, b := range tp.Bounds {
			if b == iface {
				return true
			}
			// Ord implies Eq.
			if iface == IfaceEq && b == IfaceOrd {
				return true
			}
		}
		return false
	}

	switch iface {
	case IfaceCopy:
		return implementsCopy(t, visited)
	case IfaceEq:
		return implementsEq(t, visited)
	case IfaceOrd:
		return implementsOrd(t, visited)
	case IfaceHash:
		return implementsHash(t, visited)
	case IfaceClose:
		switch x := t.(type) {
		case *OpaqueType:
			return x.Closeable
		case *GenericType:
			return x.kind == KindChannel || x.kind == KindTaskGroup
		case *PrimitiveType:
			return x.kind == KindTaskGroup || x.kind == KindArena
		default:
			return false
		}
	case IfaceDisplay:
		if _, ok := t.(*PrimitiveType); ok {
			return t.Kind() != KindInvalid && t.Kind() != KindError && t.Kind() != KindNever
		}
		return false
	case IfaceSerializable:
		return implementsSerializable(t, visited)
	}
	return false
}

func implementsCopy(t Type, visited map[Type]bool) bool {
	switch x := t.(type) {
	case *PrimitiveType:
		switch x.kind {
		case KindUnit, KindNever, KindUntypedInt, KindUntypedFloat,
			KindBool, KindI8, KindI16, KindI32, KindI64, KindInt,
			KindU8, KindU16, KindU32, KindU64, KindUInt, KindF32, KindF64,
			KindChar, KindDuration, KindTimestamp, KindUUID, KindIPAddress:
			return true
		default:
			return false
		}
	case *FuncType:
		return true
	case *RefType:
		return !x.Mutable
	case *TupleType:
		for _, el := range x.Elements {
			if !implementsVisited(el, IfaceCopy, visited) {
				return false
			}
		}
		return true
	case *GenericType:
		if x.kind == KindOption {
			return len(x.Args) == 1 && implementsVisited(x.Args[0], IfaceCopy, visited)
		}
		if x.kind == KindResult {
			return len(x.Args) == 2 && implementsVisited(x.Args[0], IfaceCopy, visited) && implementsVisited(x.Args[1], IfaceCopy, visited)
		}
		return false
	case *EnumType:
		for _, v := range x.Variants {
			for _, tt := range v.TupleTypes {
				if !implementsVisited(tt, IfaceCopy, visited) {
					return false
				}
			}
			for _, f := range v.Fields {
				if !implementsVisited(f.Type, IfaceCopy, visited) {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
}

func implementsEq(t Type, visited map[Type]bool) bool {
	switch x := t.(type) {
	case *PrimitiveType:
		switch x.kind {
		case KindUnit, KindBool, KindUntypedInt, KindUntypedFloat,
			KindI8, KindI16, KindI32, KindI64, KindInt,
			KindU8, KindU16, KindU32, KindU64, KindUInt,
			KindF32, KindF64, KindString, KindChar, KindBytes,
			KindDuration, KindTimestamp, KindUUID, KindIPAddress, KindURL,
			KindErrorValue, KindHookDecision:
			return true
		default:
			return false
		}
	case *RefType:
		return implementsVisited(x.Inner, IfaceEq, visited)
	case *TupleType:
		for _, el := range x.Elements {
			if !implementsVisited(el, IfaceEq, visited) {
				return false
			}
		}
		return true
	case *UnionType:
		for _, o := range x.Options {
			if !implementsVisited(o, IfaceEq, visited) {
				return false
			}
		}
		return true
	case *GenericType:
		switch x.kind {
		case KindArray, KindList, KindSet, KindOrderedSet, KindOption:
			return len(x.Args) == 1 && implementsVisited(x.Args[0], IfaceEq, visited)
		case KindMap, KindOrderedMap, KindResult:
			return len(x.Args) == 2 &&
				implementsVisited(x.Args[0], IfaceEq, visited) &&
				implementsVisited(x.Args[1], IfaceEq, visited)
		default:
			return false
		}
	case *StructType:
		for _, f := range x.Fields {
			if !implementsVisited(f.Type, IfaceEq, visited) {
				return false
			}
		}
		return true
	case *EnumType:
		for _, v := range x.Variants {
			for _, tt := range v.TupleTypes {
				if !implementsVisited(tt, IfaceEq, visited) {
					return false
				}
			}
			for _, f := range v.Fields {
				if !implementsVisited(f.Type, IfaceEq, visited) {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
}

func implementsOrd(t Type, visited map[Type]bool) bool {
	switch x := t.(type) {
	case *PrimitiveType:
		if IsNumeric(x.kind) {
			return true
		}
		switch x.kind {
		case KindChar, KindString, KindBytes, KindDuration, KindTimestamp:
			return true
		default:
			return false
		}
	case *TupleType:
		for _, el := range x.Elements {
			if !implementsVisited(el, IfaceOrd, visited) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func implementsHash(t Type, visited map[Type]bool) bool {
	switch x := t.(type) {
	case *PrimitiveType:
		switch x.kind {
		case KindBool, KindUntypedInt,
			KindI8, KindI16, KindI32, KindI64, KindInt,
			KindU8, KindU16, KindU32, KindU64, KindUInt,
			KindString, KindChar, KindBytes,
			KindDuration, KindTimestamp, KindUUID, KindIPAddress, KindURL:
			return true
		default:
			// Floats (F32/F64) are intentionally NOT Hash in Elenktis 1.0.
			return false
		}
	case *TupleType:
		for _, el := range x.Elements {
			if !implementsVisited(el, IfaceHash, visited) {
				return false
			}
		}
		return true
	case *GenericType:
		if x.kind == KindOption && len(x.Args) == 1 {
			return implementsVisited(x.Args[0], IfaceHash, visited)
		}
		return false
	case *EnumType:
		for _, v := range x.Variants {
			for _, tt := range v.TupleTypes {
				if !implementsVisited(tt, IfaceHash, visited) {
					return false
				}
			}
			for _, f := range v.Fields {
				if !implementsVisited(f.Type, IfaceHash, visited) {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
}

func implementsSerializable(t Type, visited map[Type]bool) bool {
	switch x := t.(type) {
	case *PrimitiveType:
		switch x.kind {
		case KindBool, KindI8, KindI16, KindI32, KindI64, KindInt,
			KindU8, KindU16, KindU32, KindU64, KindUInt, KindF32, KindF64,
			KindString, KindChar, KindBytes, KindDuration, KindTimestamp,
			KindUUID, KindIPAddress, KindURL, KindValidatedBody:
			return true
		default:
			return false
		}
	case *GenericType:
		switch x.kind {
		case KindArray, KindList, KindSet, KindOrderedSet, KindOption:
			return len(x.Args) == 1 && implementsVisited(x.Args[0], IfaceSerializable, visited)
		case KindMap, KindOrderedMap:
			return len(x.Args) == 2 && implementsVisited(x.Args[0], IfaceSerializable, visited) && implementsVisited(x.Args[1], IfaceSerializable, visited)
		default:
			return false
		}
	case *StructType:
		for _, f := range x.Fields {
			if !implementsVisited(f.Type, IfaceSerializable, visited) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
