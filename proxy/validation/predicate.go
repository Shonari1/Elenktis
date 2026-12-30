package validation

import (
	"fmt"
	"math"
	"reflect"
	"strings"

	"elenktis/proxy/blueprint"
)

// EvalPredicate purely evaluates a compiled PredicateNode against an immutable environment map.
func EvalPredicate(n *blueprint.PredicateNode, env map[string]any) (any, error) {
	if n == nil {
		return nil, fmt.Errorf("nil predicate node")
	}
	switch n.Op {
	case "lit":
		switch n.Kind {
		case "string":
			return n.Str, nil
		case "int", "duration":
			return n.Int, nil
		case "uint", "size":
			if n.UInt > math.MaxInt64 {
				return nil, fmt.Errorf("uint/size literal %d overflows int64", n.UInt)
			}
			return int64(n.UInt), nil
		case "float":
			return n.Float, nil
		case "bool":
			return n.Bool, nil
		case "null":
			return nil, nil
		default:
			return nil, fmt.Errorf("unknown literal kind %q", n.Kind)
		}
	case "ident":
		val, ok := env[n.Str]
		if !ok {
			return nil, fmt.Errorf("unknown identifier %q", n.Str)
		}
		return val, nil
	case "member":
		obj, err := EvalPredicate(n.Arg, env)
		if err != nil {
			return nil, err
		}
		m, ok := obj.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("member access %q on non-object %T", n.Str, obj)
		}
		val, exists := m[n.Str]
		if !exists {
			return nil, fmt.Errorf("missing member %q", n.Str)
		}
		return val, nil
	case "unary":
		v, err := EvalPredicate(n.Arg, env)
		if err != nil {
			return nil, err
		}
		switch n.Str {
		case "!":
			b, ok := v.(bool)
			if !ok {
				return nil, fmt.Errorf("unary ! requires bool")
			}
			return !b, nil
		case "-":
			if i, ok := v.(int64); ok {
				return -i, nil
			}
			if f, ok := v.(float64); ok {
				return -f, nil
			}
			return nil, fmt.Errorf("unary - requires numeric operand")
		case "+":
			return v, nil
		}
	case "binary":
		return evalBinary(n, env)
	case "call":
		return evalCall(n, env)
	}
	return nil, fmt.Errorf("unsupported predicate op %q", n.Op)
}

func evalBinary(n *blueprint.PredicateNode, env map[string]any) (any, error) {
	switch n.Str {
	case "&&":
		lv, err := EvalPredicate(n.Left, env)
		if err != nil {
			return nil, err
		}
		lb, ok := lv.(bool)
		if !ok {
			return nil, fmt.Errorf("&& requires bool left operand")
		}
		if !lb {
			return false, nil
		}
		rv, err := EvalPredicate(n.Right, env)
		if err != nil {
			return nil, err
		}
		rb, ok := rv.(bool)
		if !ok {
			return nil, fmt.Errorf("&& requires bool right operand")
		}
		return rb, nil
	case "||":
		lv, err := EvalPredicate(n.Left, env)
		if err != nil {
			return nil, err
		}
		lb, ok := lv.(bool)
		if !ok {
			return nil, fmt.Errorf("|| requires bool left operand")
		}
		if lb {
			return true, nil
		}
		rv, err := EvalPredicate(n.Right, env)
		if err != nil {
			return nil, err
		}
		rb, ok := rv.(bool)
		if !ok {
			return nil, fmt.Errorf("|| requires bool right operand")
		}
		return rb, nil
	}

	lv, err := EvalPredicate(n.Left, env)
	if err != nil {
		return nil, err
	}
	rv, err := EvalPredicate(n.Right, env)
	if err != nil {
		return nil, err
	}
	switch n.Str {
	case "==":
		return valsEqual(lv, rv), nil
	case "!=":
		return !valsEqual(lv, rv), nil
	case "<", "<=", ">", ">=":
		return compareNumsOrStrs(n.Str, lv, rv)
	case "+", "-", "*", "/", "%":
		return arithValues(n.Str, lv, rv)
	}
	return nil, fmt.Errorf("unsupported binary operator %q", n.Str)
}

func evalCall(n *blueprint.PredicateNode, env map[string]any) (any, error) {
	if n.Arg == nil || n.Arg.Op != "ident" {
		return nil, fmt.Errorf("only pure builtin predicate calls are supported")
	}
	args := make([]any, len(n.Args))
	for i, a := range n.Args {
		v, err := EvalPredicate(a, env)
		if err != nil {
			return nil, err
		}
		args[i] = v
	}
	switch n.Arg.Str {
	case "length":
		if len(args) != 1 {
			return nil, fmt.Errorf("length requires 1 arg")
		}
		switch s := args[0].(type) {
		case string:
			return int64(len(s)), nil
		case []any:
			return int64(len(s)), nil
		default:
			return nil, fmt.Errorf("length unsupported for %T", args[0])
		}
	case "contains":
		if len(args) == 2 {
			if s, ok := args[0].(string); ok {
				if sub, ok := args[1].(string); ok {
					return strings.Contains(s, sub), nil
				}
			}
		}
	case "starts_with":
		if len(args) == 2 {
			if s, ok := args[0].(string); ok {
				if p, ok := args[1].(string); ok {
					return strings.HasPrefix(s, p), nil
				}
			}
		}
	case "ends_with":
		if len(args) == 2 {
			if s, ok := args[0].(string); ok {
				if p, ok := args[1].(string); ok {
					return strings.HasSuffix(s, p), nil
				}
			}
		}
	}
	return nil, fmt.Errorf("unsupported predicate call %q", n.Arg.Str)
}

func valsEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch av := a.(type) {
	case int64:
		bv, ok := b.(int64)
		return ok && av == bv
	case float64:
		bv, ok := b.(float64)
		return ok && av == bv
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !valsEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			bvItem, exists := bv[k]
			if !exists || !valsEqual(v, bvItem) {
				return false
			}
		}
		return true
	default:
		if !reflect.TypeOf(a).Comparable() || !reflect.TypeOf(b).Comparable() {
			return false
		}
		return reflect.TypeOf(a) == reflect.TypeOf(b) && a == b
	}
}

func compareNumsOrStrs(op string, a, b any) (bool, error) {
	if ai, ok := a.(int64); ok {
		bi, ok2 := b.(int64)
		if !ok2 {
			return false, fmt.Errorf("type mismatch in comparison")
		}
		switch op {
		case "<":
			return ai < bi, nil
		case "<=":
			return ai <= bi, nil
		case ">":
			return ai > bi, nil
		case ">=":
			return ai >= bi, nil
		}
	}
	if as, ok := a.(string); ok {
		bs, ok2 := b.(string)
		if !ok2 {
			return false, fmt.Errorf("type mismatch in string comparison")
		}
		switch op {
		case "<":
			return as < bs, nil
		case "<=":
			return as <= bs, nil
		case ">":
			return as > bs, nil
		case ">=":
			return as >= bs, nil
		}
	}
	return false, fmt.Errorf("unsupported comparison operands %T and %T", a, b)
}

func arithValues(op string, a, b any) (any, error) {
	ai, ok1 := a.(int64)
	bi, ok2 := b.(int64)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("arithmetic requires integer operands")
	}
	switch op {
	case "+":
		if (bi > 0 && ai > math.MaxInt64-bi) || (bi < 0 && ai < math.MinInt64-bi) {
			return nil, fmt.Errorf("integer addition overflow")
		}
		return ai + bi, nil
	case "-":
		if (bi < 0 && ai > math.MaxInt64+bi) || (bi > 0 && ai < math.MinInt64+bi) {
			return nil, fmt.Errorf("integer subtraction overflow")
		}
		return ai - bi, nil
	case "*":
		if ai != 0 && bi != 0 {
			if (ai == -1 && bi == math.MinInt64) || (bi == -1 && ai == math.MinInt64) {
				return nil, fmt.Errorf("integer multiplication overflow")
			}
			prod := ai * bi
			if prod/bi != ai {
				return nil, fmt.Errorf("integer multiplication overflow")
			}
			return prod, nil
		}
		return int64(0), nil
	case "/":
		if bi == 0 {
			return nil, fmt.Errorf("division by zero")
		}
		if ai == math.MinInt64 && bi == -1 {
			return nil, fmt.Errorf("integer division overflow")
		}
		return ai / bi, nil
	case "%":
		if bi == 0 {
			return nil, fmt.Errorf("modulo by zero")
		}
		return ai % bi, nil
	}
	return nil, fmt.Errorf("unknown arithmetic operator %q", op)
}
