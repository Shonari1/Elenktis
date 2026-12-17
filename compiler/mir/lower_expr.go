package mir

import (
	"strconv"
	"strings"

	"elenktis/compiler/hir"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func constInt(v int64, t types.Type) Operand {
	return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstInt, Type: t, IntVal: v}}
}

func constBool(b bool) Operand {
	return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstBool, Type: types.TypBool, BoolVal: b}}
}

func evalConstExpr(expr hir.Expr) ConstVal {
	if lit, ok := expr.(*hir.LiteralExpr); ok {
		return parseLiteralConst(lit)
	}
	return ConstVal{Kind: ConstUnit, Type: types.TypUnit}
}

func parseLiteralConst(lit *hir.LiteralExpr) ConstVal {
	t := lit.Type
	if t == nil {
		t = types.TypInt
	}
	switch lit.TokenKind {
	case token.KwTrue:
		return ConstVal{Kind: ConstBool, Type: types.TypBool, BoolVal: true}
	case token.KwFalse:
		return ConstVal{Kind: ConstBool, Type: types.TypBool, BoolVal: false}
	case token.KwNull:
		return ConstVal{Kind: ConstNull, Type: t}
	case token.StringLit:
		return ConstVal{Kind: ConstString, Type: types.TypString, StrVal: unquoteString(lit.Raw)}
	case token.BytesLit:
		raw := lit.Raw
		if strings.HasPrefix(raw, "b\"") {
			raw = raw[1:]
		}
		return ConstVal{Kind: ConstBytes, Type: types.TypBytes, BytesVal: []byte(unquoteString(raw))}
	case token.FloatLit:
		cleaned := strings.ReplaceAll(lit.Raw, "_", "")
		fv, _ := strconv.ParseFloat(cleaned, 64)
		return ConstVal{Kind: ConstFloat, Type: t, FloatVal: fv}
	case token.SizeLit:
		sv, _ := types.ParseSizeBytes(lit.Raw)
		return ConstVal{Kind: ConstUInt, Type: t, UIntVal: sv}
	case token.DurationLit:
		return ConstVal{Kind: ConstDuration, Type: types.TypDuration, IntVal: parseDurationNS(lit.Raw)}
	case token.IntLit:
		cleaned := strings.ReplaceAll(lit.Raw, "_", "")
		if types.IsUnsignedInteger(t.Kind()) {
			uv, _ := strconv.ParseUint(cleaned, 0, 64)
			return ConstVal{Kind: ConstUInt, Type: t, UIntVal: uv}
		}
		if lit.Negated {
			cleaned = "-" + cleaned
		}
		iv, _ := strconv.ParseInt(cleaned, 0, 64)
		return ConstVal{Kind: ConstInt, Type: t, IntVal: iv}
	}
	return ConstVal{Kind: ConstUnit, Type: types.TypUnit}
}

func parseDurationNS(raw string) int64 {
	units := []struct {
		suf  string
		mult int64
	}{
		{"ns", 1},
		{"us", 1000},
		{"ms", 1000 * 1000},
		{"s", 1000 * 1000 * 1000},
		{"m", 60 * 1000 * 1000 * 1000},
		{"h", 3600 * 1000 * 1000 * 1000},
	}
	for _, u := range units {
		if strings.HasSuffix(raw, u.suf) {
			n, _ := strconv.ParseInt(strings.TrimSuffix(raw, u.suf), 10, 64)
			return n * u.mult
		}
	}
	return 0
}

func unquoteString(raw string) string {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if s, err := strconv.Unquote(raw); err == nil {
			return s
		}
		return raw[1 : len(raw)-1]
	}
	return raw
}

func (fb *fnBuilder) materializeLocal(op Operand, t types.Type, span source.Span) LocalID {
	if op.Kind != OpConst {
		return op.Local
	}
	tmp := fb.temp(t, span)
	fb.emit(&AssignStmt{Dest: tmp, Value: &UseRvalue{Op: op}, Span: span})
	return tmp
}

func (fb *fnBuilder) lowerExpr(expr hir.Expr) Operand {
	if expr == nil {
		return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstUnit, Type: types.TypUnit}}
	}
	switch e := expr.(type) {
	case *hir.LiteralExpr:
		return Operand{Kind: OpConst, Const: parseLiteralConst(e)}

	case *hir.VarExpr:
		if e.Name == "None" {
			tmp := fb.temp(e.Type, e.Span)
			fb.emit(&AssignStmt{Dest: tmp, Value: &WrapRvalue{Kind: WrapNone, Type: e.Type}, Span: e.Span})
			return Operand{Kind: OpCopy, Local: tmp}
		}
		if e.Symbol != nil {
			if c, ok := fb.mb.consts[e.Symbol]; ok && c.Init != nil {
				return fb.lowerExpr(c.Init)
			}
			if lid, ok := fb.symLocal[e.Symbol]; ok {
				kind := OpCopy
				if e.Moved {
					kind = OpMove
				}
				return Operand{Kind: kind, Local: lid}
			}
			if gid, ok := fb.mb.prog.GlobalIdx[e.Symbol]; ok {
				tmp := fb.temp(e.Type, e.Span)
				fb.emit(&AssignStmt{Dest: tmp, Value: &GetGlobalRvalue{GlobalID: gid, Type: e.Type}, Span: e.Span})
				return Operand{Kind: OpCopy, Local: tmp}
			}
			if fn, ok := fb.mb.prog.FuncIndex[e.Symbol]; ok {
				return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstFunc, Type: e.Type, FuncID: fn.ID}}
			}
		}
		return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstUnit, Type: e.Type}}

	case *hir.UnaryExpr:
		if e.Op == token.Amp || e.Op == token.AmpMut {
			targetOp := fb.lowerExpr(e.Operand)
			lid := fb.materializeLocal(targetOp, e.Operand.ExprType(), e.Span)
			tmp := fb.temp(e.Type, e.Span)
			fb.emit(&AssignStmt{Dest: tmp, Value: &BorrowRvalue{Target: lid, Mutable: e.Op == token.AmpMut}, Span: e.Span})
			return Operand{Kind: OpCopy, Local: tmp}
		}
		if e.Op == token.Star {
			refOp := fb.lowerExpr(e.Operand)
			lid := fb.materializeLocal(refOp, e.Operand.ExprType(), e.Span)
			tmp := fb.temp(e.Type, e.Span)
			fb.emit(&AssignStmt{Dest: tmp, Value: &DerefRvalue{Ref: lid}, Span: e.Span})
			return Operand{Kind: OpCopy, Local: tmp}
		}
		op := fb.lowerExpr(e.Operand)
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &UnaryRvalue{Op: e.Op, Operand: op, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.BinaryExpr:
		if e.Op == token.AndAnd || e.Op == token.OrOr {
			return fb.lowerShortCircuit(e)
		}
		lt := fb.lowerExpr(e.Left)
		rt := fb.lowerExpr(e.Right)
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &BinaryRvalue{Op: e.Op, Left: lt, Right: rt, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.CallExpr:
		return fb.lowerCall(e)

	case *hir.MemberExpr:
		if e.EnumVariant != "" && e.EnumType != nil {
			tmp := fb.temp(e.Type, e.Span)
			tag := enumVariantTag(e.EnumType, e.EnumVariant)
			fb.emit(&AssignStmt{Dest: tmp, Value: &MakeEnumRvalue{EnumName: e.EnumType.Name, Variant: e.EnumVariant, Tag: tag, Type: e.Type}, Span: e.Span})
			return Operand{Kind: OpCopy, Local: tmp}
		}
		if e.Object == nil && e.Symbol != nil {
			if fn, ok := fb.mb.prog.FuncIndex[e.Symbol]; ok {
				return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstFunc, Type: e.Type, FuncID: fn.ID}}
			}
		}
		obj := fb.lowerExpr(e.Object)
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &GetFieldRvalue{Object: obj, Field: e.Member, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.IndexExpr:
		tOp := fb.lowerExpr(e.Target)
		iOp := fb.lowerExpr(e.Index)
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &GetIndexRvalue{Target: tOp, Index: iOp, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.TryExpr:
		return fb.lowerTryExpr(e)

	case *hir.ArrayExpr:
		els := make([]Operand, len(e.Elements))
		for i, el := range e.Elements {
			els[i] = fb.lowerExpr(el)
		}
		tmp := fb.temp(e.Type, e.Span)
		isList := e.Type != nil && e.Type.Kind() == types.KindList
		fb.emit(&AssignStmt{Dest: tmp, Value: &MakeArrayRvalue{Elements: els, IsList: isList, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.MapExpr:
		entries := make([]MakeMapEntry, len(e.Entries))
		for i, en := range e.Entries {
			entries[i] = MakeMapEntry{Key: fb.lowerExpr(en.Key), Value: fb.lowerExpr(en.Value)}
		}
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &MakeMapRvalue{Entries: entries, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.StructExpr:
		fields := make([]MakeStructField, len(e.Fields))
		for i, f := range e.Fields {
			fields[i] = MakeStructField{Name: f.Name, Value: fb.lowerExpr(f.Value)}
		}
		name := ""
		if e.StructType != nil {
			name = e.StructType.Name
		}
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &MakeStructRvalue{TypeName: name, Fields: fields, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.LambdaExpr:
		return fb.lowerLambda(e)

	case *hir.AwaitExpr:
		taskOp := fb.lowerExpr(e.Expr)
		tmp := fb.temp(e.Type, e.Span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &AwaitRvalue{Task: taskOp, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}

	case *hir.MatchExpr:
		return fb.lowerMatch(e.Subject, e.Arms, e.Type, e.Span)
	}
	return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstUnit, Type: types.TypUnit}}
}
