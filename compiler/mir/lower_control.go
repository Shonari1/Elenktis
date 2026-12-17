package mir

import (
	"strconv"

	"elenktis/compiler/ast"
	"elenktis/compiler/hir"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func (fb *fnBuilder) lowerShortCircuit(e *hir.BinaryExpr) Operand {
	res := fb.temp(types.TypBool, e.Span)
	rhsBB := fb.newBlock("sc_rhs")
	shortBB := fb.newBlock("sc_short")
	joinBB := fb.newBlock("sc_join")

	lhs := fb.lowerExpr(e.Left)
	if e.Op == token.AndAnd {
		fb.terminate(&TermBranch{Cond: lhs, ThenBlock: rhsBB, ElseBlock: shortBB, Span: e.Span})
		fb.curBB = shortBB
		fb.emit(&AssignStmt{Dest: res, Value: &UseRvalue{Op: constBool(false)}, Span: e.Span})
		fb.terminate(&TermGoto{Target: joinBB, Span: e.Span})
	} else {
		fb.terminate(&TermBranch{Cond: lhs, ThenBlock: shortBB, ElseBlock: rhsBB, Span: e.Span})
		fb.curBB = shortBB
		fb.emit(&AssignStmt{Dest: res, Value: &UseRvalue{Op: constBool(true)}, Span: e.Span})
		fb.terminate(&TermGoto{Target: joinBB, Span: e.Span})
	}

	fb.curBB = rhsBB
	rhs := fb.lowerExpr(e.Right)
	fb.emit(&AssignStmt{Dest: res, Value: &UseRvalue{Op: rhs}, Span: e.Span})
	fb.terminate(&TermGoto{Target: joinBB, Span: e.Span})

	fb.curBB = joinBB
	return Operand{Kind: OpCopy, Local: res}
}

func (fb *fnBuilder) lowerCall(e *hir.CallExpr) Operand {
	args := make([]Operand, len(e.Args))
	for i, a := range e.Args {
		args[i] = fb.lowerExpr(a)
	}
	tmp := fb.temp(e.Type, e.Span)

	switch e.Builtin {
	case "Ok":
		fb.emit(&AssignStmt{Dest: tmp, Value: &WrapRvalue{Kind: WrapOk, Value: &args[0], Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	case "Err":
		fb.emit(&AssignStmt{Dest: tmp, Value: &WrapRvalue{Kind: WrapErr, Value: &args[0], Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	case "Some":
		fb.emit(&AssignStmt{Dest: tmp, Value: &WrapRvalue{Kind: WrapSome, Value: &args[0], Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	case "Error":
		fb.emit(&AssignStmt{
			Dest: tmp,
			Value: &HostCallRvalue{
				Module: "core.result",
				Member: "error",
				Args:   args,
				Type:   e.Type,
			},
			Span: e.Span,
		})
		return Operand{Kind: OpCopy, Local: tmp}
	case "length":
		fb.emit(&AssignStmt{Dest: tmp, Value: &LenRvalue{Target: args[0]}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	case "spawn":
		fb.emit(&AssignStmt{Dest: tmp, Value: &SpawnRvalue{TaskOperand: args[0], Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	case "yield":
		fb.emit(&AssignStmt{Dest: tmp, Value: &YieldRvalue{}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	}

	if e.StdlibMod != "" {
		fb.emit(&AssignStmt{
			Dest: tmp,
			Value: &HostCallRvalue{
				Module: e.StdlibMod,
				Member: e.StdlibMember,
				Args:   args,
				Type:   e.Type,
			},
			Span: e.Span,
		})
		return Operand{Kind: OpCopy, Local: tmp}
	}

	if e.EnumVariant != "" && e.EnumType != nil {
		tag := enumVariantTag(e.EnumType, e.EnumVariant)
		fb.emit(&AssignStmt{Dest: tmp, Value: &MakeEnumRvalue{EnumName: e.EnumType.Name, Variant: e.EnumVariant, Tag: tag, Args: args, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	}

	if e.TargetSym != nil {
		if fn, ok := fb.mb.prog.FuncIndex[e.TargetSym]; ok {
			fb.emit(&AssignStmt{Dest: tmp, Value: &CallRvalue{FuncID: fn.ID, Args: args, Type: e.Type}, Span: e.Span})
			return Operand{Kind: OpCopy, Local: tmp}
		}
	}

	if mem, ok := e.Callee.(*hir.MemberExpr); ok && mem.Object != nil {
		recvOp := fb.lowerExpr(mem.Object)
		recvOp = fb.recordLockScope(recvOp, mem.Object.ExprType(), mem.Member, e.Span)
		allArgs := append([]Operand{recvOp}, args...)
		fb.emit(&AssignStmt{Dest: tmp, Value: &CallRvalue{FuncID: -1, IsMethod: true, Method: mem.Member, Args: allArgs, Type: e.Type}, Span: e.Span})
		return Operand{Kind: OpCopy, Local: tmp}
	}

	calleeOp := fb.lowerExpr(e.Callee)
	fb.emit(&AssignStmt{Dest: tmp, Value: &CallRvalue{FuncID: -1, Callee: &calleeOp, Args: args, Type: e.Type}, Span: e.Span})
	return Operand{Kind: OpCopy, Local: tmp}
}

func (fb *fnBuilder) lowerTryExpr(e *hir.TryExpr) Operand {
	innerOp := fb.lowerExpr(e.Expr)
	innerTmp := fb.materializeLocal(innerOp, e.Expr.ExprType(), e.Span)

	variant := "Ok"
	isOpt := false
	if gt, ok := e.Expr.ExprType().(*types.GenericType); ok && gt.Kind() == types.KindOption {
		variant = "Some"
		isOpt = true
	}

	checkTmp := fb.temp(types.TypBool, e.Span)
	fb.emit(&AssignStmt{Dest: checkTmp, Value: &TestVariantRvalue{Target: Operand{Kind: OpCopy, Local: innerTmp}, Variant: variant}, Span: e.Span})

	okBB := fb.newBlock("try_ok")
	errBB := fb.newBlock("try_err")
	fb.terminate(&TermBranch{Cond: Operand{Kind: OpCopy, Local: checkTmp}, ThenBlock: okBB, ElseBlock: errBB, Span: e.Span})

	fb.curBB = errBB
	retWrap := fb.temp(fb.fn.ReturnType, e.Span)
	if isOpt {
		fb.emit(&AssignStmt{Dest: retWrap, Value: &WrapRvalue{Kind: WrapNone, Type: fb.fn.ReturnType}, Span: e.Span})
	} else {
		fb.emit(&AssignStmt{Dest: retWrap, Value: &UseRvalue{Op: Operand{Kind: OpCopy, Local: innerTmp}}, Span: e.Span})
	}
	fb.emitCleanupDownTo(0, e.Span)
	fb.terminate(&TermReturn{Value: &Operand{Kind: OpCopy, Local: retWrap}, Span: e.Span})

	fb.curBB = okBB
	resTmp := fb.temp(e.Type, e.Span)
	fb.emit(&AssignStmt{Dest: resTmp, Value: &UnwrapRvalue{Target: Operand{Kind: OpCopy, Local: innerTmp}, Type: e.Type}, Span: e.Span})
	return Operand{Kind: OpCopy, Local: resTmp}
}

func (fb *fnBuilder) lowerLambda(e *hir.LambdaExpr) Operand {
	id := len(fb.mb.prog.Functions)
	cf := &Function{
		ID:         id,
		Module:     fb.fn.Module,
		Name:       fmtLambdaName(fb.fn.Name, id),
		Async:      hirContainsAwaitBlock(e.Body),
		ReturnType: e.ReturnType,
		Span:       e.Span,
	}
	fb.mb.prog.Functions = append(fb.mb.prog.Functions, cf)

	capParams := make([]hir.Param, 0, len(e.Captured))
	capArgs := make([]Operand, 0, len(e.Captured))
	for _, sym := range e.Captured {
		if lid, ok := fb.symLocal[sym]; ok {
			lt := fb.fn.Locals[lid].Type
			capParams = append(capParams, hir.Param{Symbol: sym, Name: sym.Name, Type: lt, Span: e.Span})
			kind := OpMove
			if types.Implements(lt, types.IfaceCopy) {
				kind = OpCopy
			}
			capArgs = append(capArgs, Operand{Kind: kind, Local: lid})
		}
	}

	hfn := &hir.Function{
		Module:     fb.fn.Module,
		Name:       cf.Name,
		Params:     e.Params,
		ReturnType: e.ReturnType,
		Body:       e.Body,
		Span:       e.Span,
	}
	fb.mb.lowerFunction(hfn, cf, capParams)

	tmp := fb.temp(e.Type, e.Span)
	fb.emit(&AssignStmt{Dest: tmp, Value: &MakeClosureRvalue{FuncID: cf.ID, Captures: capArgs, Type: e.Type}, Span: e.Span})
	return Operand{Kind: OpCopy, Local: tmp}
}

func (fb *fnBuilder) lowerMatch(subj hir.Expr, arms []hir.MatchArm, outType types.Type, span source.Span) Operand {
	subjOp := fb.lowerExpr(subj)
	subjTmp := fb.materializeLocal(subjOp, subj.ExprType(), span)
	var resLocal LocalID = -1
	if outType != nil && outType.Kind() != types.KindUnit {
		resLocal = fb.temp(outType, span)
	}
	joinBB := fb.newBlock("match_join")

	for i, arm := range arms {
		armBB := fb.newBlock("match_arm")
		nextBB := fb.newBlock("match_next")
		cond := fb.buildPatternCond(arm.Pattern, subjTmp, arm.Span)
		if arm.Guard != nil {
			guardGate := fb.newBlock("match_guard")
			fb.terminate(&TermBranch{Cond: cond, ThenBlock: guardGate, ElseBlock: nextBB, Span: arm.Span})
			fb.curBB = guardGate
			if arm.BoundSym != nil {
				blid := fb.newLocal(arm.BoundSym.Name, arm.BoundType, false, false, arm.Span)
				fb.symLocal[arm.BoundSym] = blid
				fb.emit(&AssignStmt{Dest: blid, Value: &UseRvalue{Op: Operand{Kind: OpCopy, Local: subjTmp}}, Span: arm.Span})
			}
			gOp := fb.lowerExpr(arm.Guard)
			fb.terminate(&TermBranch{Cond: gOp, ThenBlock: armBB, ElseBlock: nextBB, Span: arm.Span})
		} else {
			fb.terminate(&TermBranch{Cond: cond, ThenBlock: armBB, ElseBlock: nextBB, Span: arm.Span})
		}

		fb.curBB = armBB
		if arm.BoundSym != nil && arm.Guard == nil {
			blid := fb.newLocal(arm.BoundSym.Name, arm.BoundType, false, false, arm.Span)
			fb.symLocal[arm.BoundSym] = blid
			fb.emit(&AssignStmt{Dest: blid, Value: &UseRvalue{Op: Operand{Kind: OpCopy, Local: subjTmp}}, Span: arm.Span})
		}
		if arm.Block != nil {
			fb.lowerBlock(arm.Block)
		} else if arm.Expr != nil {
			vOp := fb.lowerExpr(arm.Expr)
			if resLocal >= 0 {
				fb.emit(&AssignStmt{Dest: resLocal, Value: &UseRvalue{Op: vOp}, Span: arm.Span})
			}
		}
		if !fb.terminated() {
			fb.terminate(&TermGoto{Target: joinBB, Span: arm.Span})
		}

		fb.curBB = nextBB
		if i == len(arms)-1 {
			fb.terminate(&TermGoto{Target: joinBB, Span: span})
		}
	}

	if len(arms) == 0 {
		fb.terminate(&TermGoto{Target: joinBB, Span: span})
	}
	fb.curBB = joinBB
	if resLocal >= 0 {
		return Operand{Kind: OpCopy, Local: resLocal}
	}
	return Operand{Kind: OpConst, Const: ConstVal{Kind: ConstUnit, Type: types.TypUnit}}
}

func (fb *fnBuilder) buildPatternCond(pat *ast.Pattern, subj LocalID, span source.Span) Operand {
	if pat == nil || pat.PatternKind == ast.PatternWildcard {
		return constBool(true)
	}
	switch pat.PatternKind {
	case ast.PatternLiteral:
		if pat.Literal == nil {
			return constBool(true)
		}
		litOp := Operand{Kind: OpConst, Const: parseLiteralConst(&hir.LiteralExpr{
			TokenKind: pat.Literal.TokenKind,
			Raw:       pat.Literal.Raw,
			Type:      fb.fn.Locals[subj].Type,
			Span:      pat.Span,
		})}
		tmp := fb.temp(types.TypBool, span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &BinaryRvalue{Op: token.EqEq, Left: Operand{Kind: OpCopy, Local: subj}, Right: litOp, Type: types.TypBool}, Span: span})
		return Operand{Kind: OpCopy, Local: tmp}
	case ast.PatternIdent:
		if pat.Name != nil && len(pat.Name.Parts) == 1 {
			name := pat.Name.Parts[0]
			switch name {
			case "Some", "None", "Ok", "Err":
				tmp := fb.temp(types.TypBool, span)
				fb.emit(&AssignStmt{Dest: tmp, Value: &TestVariantRvalue{Target: Operand{Kind: OpCopy, Local: subj}, Variant: name}, Span: span})
				return Operand{Kind: OpCopy, Local: tmp}
			}
		}
		return constBool(true)
	case ast.PatternQualified:
		if pat.Name != nil && len(pat.Name.Parts) > 0 {
			variant := pat.Name.Parts[len(pat.Name.Parts)-1]
			tmp := fb.temp(types.TypBool, span)
			fb.emit(&AssignStmt{Dest: tmp, Value: &TestVariantRvalue{Target: Operand{Kind: OpCopy, Local: subj}, Variant: variant}, Span: span})
			return Operand{Kind: OpCopy, Local: tmp}
		}
	case ast.PatternOr:
		if len(pat.Alternatives) == 0 {
			return constBool(true)
		}
		acc := fb.buildPatternCond(pat.Alternatives[0], subj, span)
		for _, alt := range pat.Alternatives[1:] {
			rhs := fb.buildPatternCond(alt, subj, span)
			tmp := fb.temp(types.TypBool, span)
			fb.emit(&AssignStmt{Dest: tmp, Value: &BinaryRvalue{Op: token.OrOr, Left: acc, Right: rhs, Type: types.TypBool}, Span: span})
			acc = Operand{Kind: OpCopy, Local: tmp}
		}
		return acc
	}
	return constBool(true)
}

func enumVariantTag(en *types.EnumType, name string) int {
	for i, v := range en.Variants {
		if v.Name == name {
			return i
		}
	}
	return 0
}

func fmtLambdaName(parent string, id int) string {
	return parent + "$lambda" + strconv.Itoa(id)
}
