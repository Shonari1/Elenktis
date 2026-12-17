package mir

import (
	"elenktis/compiler/hir"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func (fb *fnBuilder) lowerBlock(blk *hir.Block) {
	if blk == nil {
		return
	}
	fb.pushFrame()
	for _, st := range blk.Stmts {
		if fb.terminated() {
			break
		}
		fb.lowerStmt(st)
	}
	if !fb.terminated() {
		fb.popAndEmitFrame(blk.Span)
	} else if len(fb.frames) > 0 {
		fb.frames = fb.frames[:len(fb.frames)-1]
	}
}

func (fb *fnBuilder) lowerStmt(st hir.Stmt) {
	switch s := st.(type) {
	case *hir.LetStmt:
		op := fb.lowerExpr(s.Init)
		lid := fb.newLocal(s.Name, s.Type, s.Mutable, false, s.Span)
		if s.Symbol != nil {
			fb.symLocal[s.Symbol] = lid
		}
		fb.emit(&AssignStmt{Dest: lid, Value: &UseRvalue{Op: op}, Span: s.Span})
		fb.registerCleanupSym(s.Symbol, lid, s.Type, s.Span)

	case *hir.AssignStmt:
		valOp := fb.lowerExpr(s.Value)
		fb.lowerAssign(s.Target, s.Op, valOp, s.Span)

	case *hir.ExprStmt:
		_ = fb.lowerExpr(s.Expr)

	case *hir.ReturnStmt:
		var retOp *Operand
		if s.Value != nil {
			op := fb.lowerExpr(s.Value)
			if op.Kind != OpConst {
				tmp := fb.temp(s.Value.ExprType(), s.Span)
				fb.emit(&AssignStmt{Dest: tmp, Value: &UseRvalue{Op: op}, Span: s.Span})
				moved := Operand{Kind: OpMove, Local: tmp}
				retOp = &moved
			} else {
				retOp = &op
			}
		}
		fb.emitCleanupDownTo(0, s.Span)
		fb.terminate(&TermReturn{Value: retOp, Span: s.Span})

	case *hir.IfStmt:
		cond := fb.lowerExpr(s.Cond)
		thenBB := fb.newBlock("if_then")
		elseBB := fb.newBlock("if_else")
		joinBB := fb.newBlock("if_join")
		fb.terminate(&TermBranch{Cond: cond, ThenBlock: thenBB, ElseBlock: elseBB, Span: s.Span})

		fb.curBB = thenBB
		fb.lowerBlock(s.Then)
		if !fb.terminated() {
			fb.terminate(&TermGoto{Target: joinBB, Span: s.Span})
		}

		fb.curBB = elseBB
		if s.Else != nil {
			fb.lowerBlock(s.Else)
		}
		if !fb.terminated() {
			fb.terminate(&TermGoto{Target: joinBB, Span: s.Span})
		}
		fb.curBB = joinBB

	case *hir.WhileStmt:
		condBB := fb.newBlock("while_cond")
		bodyBB := fb.newBlock("while_body")
		exitBB := fb.newBlock("while_exit")
		fb.terminate(&TermGoto{Target: condBB, Span: s.Span})

		fb.curBB = condBB
		cond := fb.lowerExpr(s.Cond)
		fb.terminate(&TermBranch{Cond: cond, ThenBlock: bodyBB, ElseBlock: exitBB, Span: s.Span})

		fb.loops = append(fb.loops, loopTarget{breakBB: exitBB, continueBB: condBB, frameDepth: len(fb.frames)})
		fb.curBB = bodyBB
		fb.lowerBlock(s.Body)
		if !fb.terminated() {
			fb.terminate(&TermGoto{Target: condBB, Span: s.Span})
		}
		fb.loops = fb.loops[:len(fb.loops)-1]
		fb.curBB = exitBB

	case *hir.ForStmt:
		fb.lowerForStmt(s)

	case *hir.MatchStmt:
		_ = fb.lowerMatch(s.Subject, s.Arms, nil, s.Span)

	case *hir.BreakStmt:
		if len(fb.loops) > 0 {
			lp := fb.loops[len(fb.loops)-1]
			fb.emitCleanupDownTo(lp.frameDepth, s.Span)
			fb.terminate(&TermGoto{Target: lp.breakBB, Span: s.Span})
		}

	case *hir.ContinueStmt:
		if len(fb.loops) > 0 {
			lp := fb.loops[len(fb.loops)-1]
			fb.emitCleanupDownTo(lp.frameDepth, s.Span)
			fb.terminate(&TermGoto{Target: lp.continueBB, Span: s.Span})
		}

	case *hir.DeferStmt:
		if len(fb.frames) > 0 {
			idx := len(fb.frames) - 1
			fb.frames[idx].defers = append(fb.frames[idx].defers, s.Expr)
		}
	}
}

func (fb *fnBuilder) lowerForStmt(s *hir.ForStmt) {
	colOp := fb.lowerExpr(s.Iterable)
	colTmp := fb.temp(s.Iterable.ExprType(), s.Span)
	fb.emit(&AssignStmt{Dest: colTmp, Value: &UseRvalue{Op: colOp}, Span: s.Span})

	if gt, ok := s.Iterable.ExprType().(*types.GenericType); ok && gt.Kind() == types.KindChannel {
		fb.lowerForChannelStmt(s, colTmp)
		return
	}

	idxTmp := fb.temp(types.TypInt, s.Span)
	fb.emit(&AssignStmt{Dest: idxTmp, Value: &UseRvalue{Op: constInt(0, types.TypInt)}, Span: s.Span})
	lenTmp := fb.temp(types.TypInt, s.Span)
	fb.emit(&AssignStmt{Dest: lenTmp, Value: &LenRvalue{Target: Operand{Kind: OpCopy, Local: colTmp}}, Span: s.Span})

	condBB := fb.newBlock("for_cond")
	bodyBB := fb.newBlock("for_body")
	stepBB := fb.newBlock("for_step")
	exitBB := fb.newBlock("for_exit")
	fb.terminate(&TermGoto{Target: condBB, Span: s.Span})

	fb.curBB = condBB
	condTmp := fb.temp(types.TypBool, s.Span)
	fb.emit(&AssignStmt{
		Dest: condTmp,
		Value: &BinaryRvalue{
			Op:    token.Lt,
			Left:  Operand{Kind: OpCopy, Local: idxTmp},
			Right: Operand{Kind: OpCopy, Local: lenTmp},
			Type:  types.TypBool,
		},
		Span: s.Span,
	})
	fb.terminate(&TermBranch{Cond: Operand{Kind: OpCopy, Local: condTmp}, ThenBlock: bodyBB, ElseBlock: exitBB, Span: s.Span})

	fb.curBB = bodyBB
	fb.pushFrame()
	itemLid := fb.newLocal(s.VarName, s.VarType, false, false, s.Span)
	if s.VarSym != nil {
		fb.symLocal[s.VarSym] = itemLid
	}
	fb.emit(&AssignStmt{
		Dest: itemLid,
		Value: &GetIndexRvalue{
			Target: Operand{Kind: OpCopy, Local: colTmp},
			Index:  Operand{Kind: OpCopy, Local: idxTmp},
			Type:   s.VarType,
		},
		Span: s.Span,
	})
	fb.loops = append(fb.loops, loopTarget{breakBB: exitBB, continueBB: stepBB, frameDepth: len(fb.frames)})
	fb.lowerBlock(s.Body)
	fb.loops = fb.loops[:len(fb.loops)-1]
	if !fb.terminated() {
		fb.popAndEmitFrame(s.Span)
		fb.terminate(&TermGoto{Target: stepBB, Span: s.Span})
	} else if len(fb.frames) > 0 {
		fb.frames = fb.frames[:len(fb.frames)-1]
	}

	fb.curBB = stepBB
	nextTmp := fb.temp(types.TypInt, s.Span)
	fb.emit(&AssignStmt{
		Dest: nextTmp,
		Value: &BinaryRvalue{
			Op:    token.Plus,
			Left:  Operand{Kind: OpCopy, Local: idxTmp},
			Right: constInt(1, types.TypInt),
			Type:  types.TypInt,
		},
		Span: s.Span,
	})
	fb.emit(&AssignStmt{Dest: idxTmp, Value: &UseRvalue{Op: Operand{Kind: OpCopy, Local: nextTmp}}, Span: s.Span})
	fb.terminate(&TermGoto{Target: condBB, Span: s.Span})

	fb.curBB = exitBB
}

func (fb *fnBuilder) lowerForChannelStmt(s *hir.ForStmt, colTmp LocalID) {
	condBB := fb.newBlock("for_chan_recv")
	bodyBB := fb.newBlock("for_chan_body")
	exitBB := fb.newBlock("for_chan_exit")
	fb.terminate(&TermGoto{Target: condBB, Span: s.Span})

	fb.curBB = condBB
	optType := types.NewGenericType(types.KindOption, "Option", s.VarType)
	recvOptTmp := fb.temp(optType, s.Span)
	fb.emit(&AssignStmt{
		Dest: recvOptTmp,
		Value: &ChanRecvRvalue{
			Channel: Operand{Kind: OpCopy, Local: colTmp},
			Type:    optType,
		},
		Span: s.Span,
	})
	condTmp := fb.temp(types.TypBool, s.Span)
	fb.emit(&AssignStmt{
		Dest: condTmp,
		Value: &TestVariantRvalue{
			Target:  Operand{Kind: OpCopy, Local: recvOptTmp},
			Variant: "Some",
		},
		Span: s.Span,
	})
	fb.terminate(&TermBranch{Cond: Operand{Kind: OpCopy, Local: condTmp}, ThenBlock: bodyBB, ElseBlock: exitBB, Span: s.Span})

	fb.curBB = bodyBB
	fb.pushFrame()
	itemLid := fb.newLocal(s.VarName, s.VarType, false, false, s.Span)
	if s.VarSym != nil {
		fb.symLocal[s.VarSym] = itemLid
	}
	fb.emit(&AssignStmt{
		Dest: itemLid,
		Value: &UnwrapRvalue{
			Target: Operand{Kind: OpCopy, Local: recvOptTmp},
			Type:   s.VarType,
		},
		Span: s.Span,
	})
	fb.loops = append(fb.loops, loopTarget{breakBB: exitBB, continueBB: condBB, frameDepth: len(fb.frames)})
	fb.lowerBlock(s.Body)
	fb.loops = fb.loops[:len(fb.loops)-1]
	if !fb.terminated() {
		fb.popAndEmitFrame(s.Span)
		fb.terminate(&TermGoto{Target: condBB, Span: s.Span})
	} else if len(fb.frames) > 0 {
		fb.frames = fb.frames[:len(fb.frames)-1]
	}

	fb.curBB = exitBB
}

func (fb *fnBuilder) lowerAssign(target hir.Expr, op token.Kind, val Operand, span source.Span) {
	baseVal := val
	applyCompound := func(cur Operand, t types.Type) Operand {
		if op == token.Assign {
			return baseVal
		}
		var binOp token.Kind
		switch op {
		case token.PlusAssign:
			binOp = token.Plus
		case token.MinusAssign:
			binOp = token.Minus
		case token.StarAssign:
			binOp = token.Star
		case token.SlashAssign:
			binOp = token.Slash
		case token.PercentAssign:
			binOp = token.Percent
		}
		tmp := fb.temp(t, span)
		fb.emit(&AssignStmt{Dest: tmp, Value: &BinaryRvalue{Op: binOp, Left: cur, Right: baseVal, Type: t}, Span: span})
		return Operand{Kind: OpCopy, Local: tmp}
	}

	switch t := target.(type) {
	case *hir.VarExpr:
		if lid, ok := fb.symLocal[t.Symbol]; ok {
			newV := applyCompound(Operand{Kind: OpCopy, Local: lid}, t.Type)
			fb.emit(&AssignStmt{Dest: lid, Value: &UseRvalue{Op: newV}, Span: span})
			return
		}
		if gid, ok := fb.mb.prog.GlobalIdx[t.Symbol]; ok {
			if op != token.Assign {
				curTmp := fb.temp(t.Type, span)
				fb.emit(&AssignStmt{Dest: curTmp, Value: &GetGlobalRvalue{GlobalID: gid, Type: t.Type}, Span: span})
				val = applyCompound(Operand{Kind: OpCopy, Local: curTmp}, t.Type)
			}
			fb.emit(&SetGlobalStmt{GlobalID: gid, Value: val, Span: span})
		}
	case *hir.UnaryExpr:
		if t.Op == token.Star {
			refOp := fb.lowerExpr(t.Operand)
			refLid := fb.materializeLocal(refOp, t.Operand.ExprType(), span)
			if op != token.Assign {
				curTmp := fb.temp(t.Type, span)
				fb.emit(&AssignStmt{Dest: curTmp, Value: &DerefRvalue{Ref: refLid}, Span: span})
				val = applyCompound(Operand{Kind: OpCopy, Local: curTmp}, t.Type)
			}
			fb.emit(&StoreDerefStmt{Ref: refLid, Value: val, Span: span})
		}
	case *hir.MemberExpr:
		objOp := fb.lowerExpr(t.Object)
		objLid := fb.materializeLocal(objOp, t.Object.ExprType(), span)
		if op != token.Assign {
			curTmp := fb.temp(t.Type, span)
			fb.emit(&AssignStmt{Dest: curTmp, Value: &GetFieldRvalue{Object: Operand{Kind: OpCopy, Local: objLid}, Field: t.Member, Type: t.Type}, Span: span})
			val = applyCompound(Operand{Kind: OpCopy, Local: curTmp}, t.Type)
		}
		fb.emit(&SetFieldStmt{Target: objLid, Field: t.Member, Value: val, Span: span})
	case *hir.IndexExpr:
		colOp := fb.lowerExpr(t.Target)
		colLid := fb.materializeLocal(colOp, t.Target.ExprType(), span)
		idxOp := fb.lowerExpr(t.Index)
		if op != token.Assign {
			curTmp := fb.temp(t.Type, span)
			fb.emit(&AssignStmt{Dest: curTmp, Value: &GetIndexRvalue{Target: Operand{Kind: OpCopy, Local: colLid}, Index: idxOp, Type: t.Type}, Span: span})
			val = applyCompound(Operand{Kind: OpCopy, Local: curTmp}, t.Type)
		}
		fb.emit(&SetIndexStmt{Target: colLid, Index: idxOp, Value: val, Span: span})
	}
}
