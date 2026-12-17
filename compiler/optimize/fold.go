package optimize

import (
	"elenktis/compiler/mir"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func foldBlock(blk *mir.BasicBlock, stats *Stats) {
	for _, st := range blk.Stmts {
		as, ok := st.(*mir.AssignStmt)
		if !ok {
			continue
		}
		switch rv := as.Value.(type) {
		case *mir.UnaryRvalue:
			if cv, ok := evalUnaryConst(rv); ok {
				as.Value = &mir.UseRvalue{Op: mir.Operand{Kind: mir.OpConst, Const: cv}}
				stats.ConstantsFolded++
			}
		case *mir.BinaryRvalue:
			if cv, ok := evalBinaryConst(rv); ok {
				as.Value = &mir.UseRvalue{Op: mir.Operand{Kind: mir.OpConst, Const: cv}}
				stats.ConstantsFolded++
			}
		}
	}
}

func evalUnaryConst(rv *mir.UnaryRvalue) (mir.ConstVal, bool) {
	if rv.Operand.Kind != mir.OpConst {
		return mir.ConstVal{}, false
	}
	c := rv.Operand.Const
	switch rv.Op {
	case token.Bang:
		if c.Kind == mir.ConstBool {
			return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: !c.BoolVal}, true
		}
	case token.Minus:
		switch c.Kind {
		case mir.ConstInt:
			return mir.ConstVal{Kind: mir.ConstInt, Type: rv.Type, IntVal: -c.IntVal}, true
		case mir.ConstFloat:
			return mir.ConstVal{Kind: mir.ConstFloat, Type: rv.Type, FloatVal: -c.FloatVal}, true
		}
	}
	return mir.ConstVal{}, false
}

func evalBinaryConst(rv *mir.BinaryRvalue) (mir.ConstVal, bool) {
	if rv.Left.Kind != mir.OpConst || rv.Right.Kind != mir.OpConst {
		return mir.ConstVal{}, false
	}
	l, r := rv.Left.Const, rv.Right.Const
	if l.Kind != r.Kind {
		return mir.ConstVal{}, false
	}
	switch l.Kind {
	case mir.ConstBool:
		return evalBoolBinary(rv.Op, l.BoolVal, r.BoolVal)
	case mir.ConstInt, mir.ConstDuration:
		return evalIntBinary(rv.Op, l.IntVal, r.IntVal, l.Kind, rv.Type)
	case mir.ConstUInt:
		return evalUIntBinary(rv.Op, l.UIntVal, r.UIntVal, rv.Type)
	case mir.ConstFloat:
		return evalFloatBinary(rv.Op, l.FloatVal, r.FloatVal, rv.Type)
	case mir.ConstString:
		switch rv.Op {
		case token.Plus:
			return mir.ConstVal{Kind: mir.ConstString, Type: types.TypString, StrVal: l.StrVal + r.StrVal}, true
		case token.EqEq:
			return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l.StrVal == r.StrVal}, true
		case token.BangEq:
			return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l.StrVal != r.StrVal}, true
		}
	}
	return mir.ConstVal{}, false
}

func evalBoolBinary(op token.Kind, l, r bool) (mir.ConstVal, bool) {
	var out bool
	switch op {
	case token.EqEq:
		out = l == r
	case token.BangEq:
		out = l != r
	case token.AndAnd:
		out = l && r
	case token.OrOr:
		out = l || r
	default:
		return mir.ConstVal{}, false
	}
	return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: out}, true
}

func evalIntBinary(op token.Kind, l, r int64, kind mir.ConstKind, outType types.Type) (mir.ConstVal, bool) {
	switch op {
	case token.Plus:
		return mir.ConstVal{Kind: kind, Type: outType, IntVal: l + r}, true
	case token.Minus:
		return mir.ConstVal{Kind: kind, Type: outType, IntVal: l - r}, true
	case token.Star:
		return mir.ConstVal{Kind: kind, Type: outType, IntVal: l * r}, true
	case token.Slash:
		if r == 0 || (l == -1<<63 && r == -1) {
			return mir.ConstVal{}, false
		}
		return mir.ConstVal{Kind: kind, Type: outType, IntVal: l / r}, true
	case token.Percent:
		if r == 0 || (l == -1<<63 && r == -1) {
			return mir.ConstVal{}, false
		}
		return mir.ConstVal{Kind: kind, Type: outType, IntVal: l % r}, true
	case token.EqEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l == r}, true
	case token.BangEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l != r}, true
	case token.Lt:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l < r}, true
	case token.LtEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l <= r}, true
	case token.Gt:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l > r}, true
	case token.GtEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l >= r}, true
	}
	return mir.ConstVal{}, false
}

func evalUIntBinary(op token.Kind, l, r uint64, outType types.Type) (mir.ConstVal, bool) {
	switch op {
	case token.Plus:
		return mir.ConstVal{Kind: mir.ConstUInt, Type: outType, UIntVal: l + r}, true
	case token.Minus:
		if l < r {
			return mir.ConstVal{}, false
		}
		return mir.ConstVal{Kind: mir.ConstUInt, Type: outType, UIntVal: l - r}, true
	case token.Star:
		return mir.ConstVal{Kind: mir.ConstUInt, Type: outType, UIntVal: l * r}, true
	case token.Slash:
		if r == 0 {
			return mir.ConstVal{}, false
		}
		return mir.ConstVal{Kind: mir.ConstUInt, Type: outType, UIntVal: l / r}, true
	case token.Percent:
		if r == 0 {
			return mir.ConstVal{}, false
		}
		return mir.ConstVal{Kind: mir.ConstUInt, Type: outType, UIntVal: l % r}, true
	case token.EqEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l == r}, true
	case token.BangEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l != r}, true
	case token.Lt:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l < r}, true
	case token.LtEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l <= r}, true
	case token.Gt:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l > r}, true
	case token.GtEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l >= r}, true
	}
	return mir.ConstVal{}, false
}

func evalFloatBinary(op token.Kind, l, r float64, outType types.Type) (mir.ConstVal, bool) {
	switch op {
	case token.Plus:
		return mir.ConstVal{Kind: mir.ConstFloat, Type: outType, FloatVal: l + r}, true
	case token.Minus:
		return mir.ConstVal{Kind: mir.ConstFloat, Type: outType, FloatVal: l - r}, true
	case token.Star:
		return mir.ConstVal{Kind: mir.ConstFloat, Type: outType, FloatVal: l * r}, true
	case token.Slash:
		if r == 0 {
			return mir.ConstVal{}, false
		}
		return mir.ConstVal{Kind: mir.ConstFloat, Type: outType, FloatVal: l / r}, true
	case token.EqEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l == r}, true
	case token.BangEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l != r}, true
	case token.Lt:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l < r}, true
	case token.LtEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l <= r}, true
	case token.Gt:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l > r}, true
	case token.GtEq:
		return mir.ConstVal{Kind: mir.ConstBool, Type: types.TypBool, BoolVal: l >= r}, true
	}
	return mir.ConstVal{}, false
}

func foldTerminators(fn *mir.Function, stats *Stats) {
	for _, blk := range fn.Blocks {
		switch t := blk.Term.(type) {
		case *mir.TermBranch:
			if t.Cond.Kind == mir.OpConst && t.Cond.Const.Kind == mir.ConstBool {
				target := t.ElseBlock
				if t.Cond.Const.BoolVal {
					target = t.ThenBlock
				}
				blk.Term = &mir.TermGoto{Target: target, Span: t.Span}
				stats.BranchesFolded++
			}
		case *mir.TermSwitch:
			if t.Discr.Kind == mir.OpConst && t.Discr.Const.Kind == mir.ConstInt {
				target := t.Default
				for _, c := range t.Cases {
					if c.Value == t.Discr.Const.IntVal {
						target = c.Target
						break
					}
				}
				blk.Term = &mir.TermGoto{Target: target, Span: t.Span}
				stats.BranchesFolded++
			}
		}
	}
}
