package types

import "fmt"

func unify(pattern, actual Type, env map[int]Type) string {
	if pattern == nil || actual == nil || actual.Kind() == KindError {
		return ""
	}
	switch p := pattern.(type) {
	case *TypeParam:
		if existing, ok := env[p.ID]; ok {
			if !Equal(existing, actual) {
				return fmt.Sprintf("type parameter %s bound to competing types %s and %s", p.Name, existing.String(), actual.String())
			}
			return ""
		}
		env[p.ID] = actual
		return ""
	case *GenericType:
		if ag, ok := actual.(*GenericType); ok && ag.kind == p.kind && len(ag.Args) == len(p.Args) {
			for i := range p.Args {
				if msg := unify(p.Args[i], ag.Args[i], env); msg != "" {
					return msg
				}
			}
		}
	case *TupleType:
		if at, ok := actual.(*TupleType); ok && len(at.Elements) == len(p.Elements) {
			for i := range p.Elements {
				if msg := unify(p.Elements[i], at.Elements[i], env); msg != "" {
					return msg
				}
			}
		}
	case *RefType:
		if ar, ok := actual.(*RefType); ok {
			return unify(p.Inner, ar.Inner, env)
		}
	case *FuncType:
		if af, ok := actual.(*FuncType); ok && len(af.Params) == len(p.Params) {
			for i := range p.Params {
				if msg := unify(p.Params[i], af.Params[i], env); msg != "" {
					return msg
				}
			}
			return unify(p.Return, af.Return, env)
		}
	case *StructType:
		if as, ok := actual.(*StructType); ok && as.Decl == p.Decl {
			n := len(p.TypeArgs)
			if n == 0 && len(p.TypeParams) == len(as.TypeArgs) {
				for i, tp := range p.TypeParams {
					if msg := unify(tp, as.TypeArgs[i], env); msg != "" {
						return msg
					}
				}
				return ""
			}
			if n == len(as.TypeArgs) {
				for i := 0; i < n; i++ {
					if msg := unify(p.TypeArgs[i], as.TypeArgs[i], env); msg != "" {
						return msg
					}
				}
			}
		}
	case *EnumType:
		if ae, ok := actual.(*EnumType); ok && ae.Decl == p.Decl {
			if len(p.TypeArgs) == 0 && len(p.TypeParams) == len(ae.TypeArgs) {
				for i, tp := range p.TypeParams {
					if msg := unify(tp, ae.TypeArgs[i], env); msg != "" {
						return msg
					}
				}
				return ""
			}
			if len(p.TypeArgs) == len(ae.TypeArgs) {
				for i := range p.TypeArgs {
					if msg := unify(p.TypeArgs[i], ae.TypeArgs[i], env); msg != "" {
						return msg
					}
				}
			}
		}
	}
	return ""
}
