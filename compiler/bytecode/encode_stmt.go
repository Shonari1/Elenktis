package bytecode

import (
	"elenktis/compiler/mir"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (fg *fnCodegen) emitOperand(op mir.Operand) {
	switch op.Kind {
	case mir.OpMove:
		fg.emitInst(OpMoveLocal, uint32(op.Local))
	case mir.OpCopy:
		fg.emitInst(OpCopyLocal, uint32(op.Local))
	case mir.OpConst:
		switch op.Const.Kind {
		case mir.ConstUnit:
			fg.emitInst(OpLoadUnit)
		case mir.ConstNull:
			fg.emitInst(OpLoadNull)
		case mir.ConstBool:
			if op.Const.BoolVal {
				fg.emitInst(OpLoadTrue)
			} else {
				fg.emitInst(OpLoadFalse)
			}
		default:
			idx := fg.cg.internConstVal(op.Const)
			fg.emitInst(OpLoadConst, idx)
		}
	}
}

func (fg *fnCodegen) emitStmt(st mir.Stmt, sp source.Span) {
	switch s := st.(type) {
	case *mir.AssignStmt:
		fg.emitRvalue(s.Value, sp)
		fg.emitInst(OpStoreLocal, uint32(s.Dest))
	case *mir.SetFieldStmt:
		fg.emitInst(OpLoadLocal, uint32(s.Target))
		fg.emitOperand(s.Value)
		fIdx := fg.cg.internString(s.Field)
		fg.emitInst(OpSetField, fIdx)
	case *mir.SetIndexStmt:
		fg.emitInst(OpLoadLocal, uint32(s.Target))
		fg.emitOperand(s.Index)
		fg.emitOperand(s.Value)
		fg.emitInst(OpIndexSet)
	case *mir.StoreDerefStmt:
		fg.emitInst(OpLoadLocal, uint32(s.Ref))
		fg.emitOperand(s.Value)
		fg.emitInst(OpStoreDeref)
	case *mir.SetGlobalStmt:
		fg.emitOperand(s.Value)
		fg.emitInst(OpStoreGlobal, uint32(s.GlobalID))
	case *mir.DropStmt:
		fg.emitInst(OpDropLocal, uint32(s.Local))
	case *mir.ArenaEnterStmt:
		fg.emitInst(OpArenaEnter, uint32(s.Local))
	case *mir.ArenaExitStmt:
		fg.emitInst(OpArenaExit, uint32(s.Local))
	case *mir.LockReleaseStmt:
		fg.emitInst(OpLoadLocal, uint32(s.LockLocal))
		fg.emitInst(OpUnlock)
	case *mir.NopStmt:
		fg.emitInst(OpNop)
	}
}

func (fg *fnCodegen) emitRvalue(rv mir.Rvalue, sp source.Span) {
	switch r := rv.(type) {
	case *mir.UseRvalue:
		fg.emitOperand(r.Op)
	case *mir.UnaryRvalue:
		fg.emitOperand(r.Operand)
		switch r.Op {
		case token.Minus:
			fg.emitInst(OpNeg)
		case token.Bang:
			fg.emitInst(OpNot)
		}
	case *mir.BinaryRvalue:
		fg.emitOperand(r.Left)
		fg.emitOperand(r.Right)
		fg.emitInst(binaryOpcode(r.Op))
	case *mir.BorrowRvalue:
		if r.Mutable {
			fg.emitInst(OpBorrowMut, uint32(r.Target))
		} else {
			fg.emitInst(OpBorrowShared, uint32(r.Target))
		}
	case *mir.DerefRvalue:
		fg.emitInst(OpLoadLocal, uint32(r.Ref))
		fg.emitInst(OpDeref)
	case *mir.GetGlobalRvalue:
		fg.emitInst(OpLoadGlobal, uint32(r.GlobalID))
	case *mir.GetFieldRvalue:
		fg.emitOperand(r.Object)
		fIdx := fg.cg.internString(r.Field)
		fg.emitInst(OpGetField, fIdx)
	case *mir.GetIndexRvalue:
		fg.emitOperand(r.Target)
		fg.emitOperand(r.Index)
		fg.emitInst(OpIndexGet)
	case *mir.MakeArrayRvalue:
		for _, el := range r.Elements {
			fg.emitOperand(el)
		}
		if r.IsList {
			fg.emitInst(OpNewList, uint32(len(r.Elements)))
		} else {
			fg.emitInst(OpNewArray, uint32(len(r.Elements)))
		}
	case *mir.MakeMapRvalue:
		for _, en := range r.Entries {
			fg.emitOperand(en.Key)
			fg.emitOperand(en.Value)
		}
		fg.emitInst(OpNewMap, uint32(len(r.Entries)))
	case *mir.MakeStructRvalue:
		for _, f := range r.Fields {
			fIdx := fg.cg.internString(f.Name)
			fg.emitInst(OpLoadConst, fIdx)
			fg.emitOperand(f.Value)
		}
		tIdx := fg.cg.internString(r.TypeName)
		fg.emitInst(OpNewStruct, tIdx, uint32(len(r.Fields)))
	case *mir.MakeEnumRvalue:
		for _, a := range r.Args {
			fg.emitOperand(a)
		}
		eIdx := fg.cg.internString(r.EnumName)
		fg.emitInst(OpNewEnum, eIdx, uint32(r.Tag), uint32(len(r.Args)))
	case *mir.WrapRvalue:
		switch r.Kind {
		case mir.WrapNone:
			fg.emitInst(OpMakeNone)
		case mir.WrapSome:
			emitOptOperand(fg, r.Value)
			fg.emitInst(OpMakeSome)
		case mir.WrapOk:
			emitOptOperand(fg, r.Value)
			fg.emitInst(OpMakeOk)
		case mir.WrapErr:
			emitOptOperand(fg, r.Value)
			fg.emitInst(OpMakeErr)
		}
	case *mir.UnwrapRvalue:
		fg.emitOperand(r.Target)
		fg.emitInst(OpUnwrap)
	case *mir.TestVariantRvalue:
		fg.emitOperand(r.Target)
		vIdx := fg.cg.internString(r.Variant)
		fg.emitInst(OpTestVariant, vIdx)
	case *mir.LenRvalue:
		fg.emitOperand(r.Target)
		fg.emitInst(OpLen)
	case *mir.CallRvalue:
		fg.emitCallRvalue(r)
	case *mir.HostCallRvalue:
		for _, a := range r.Args {
			fg.emitOperand(a)
		}
		capIdx := fg.cg.internCap(r.Module, r.Member)
		fg.emitInst(OpHostCall, capIdx, uint32(len(r.Args)))
	case *mir.MakeClosureRvalue:
		for _, c := range r.Captures {
			fg.emitOperand(c)
		}
		fg.emitInst(OpMakeClosure, uint32(r.FuncID), uint32(len(r.Captures)))
	case *mir.SpawnRvalue:
		fg.emitOperand(r.TaskOperand)
		fg.emitInst(OpSpawn)
	case *mir.AwaitRvalue:
		fg.emitOperand(r.Task)
		fg.emitInst(OpAwait)
	case *mir.YieldRvalue:
		fg.emitInst(OpYield)
	case *mir.ChanRecvRvalue:
		fg.emitOperand(r.Channel)
		fg.emitInst(OpChanRecv)
	default:
		fg.emitInst(OpLoadUnit)
	}
}

func emitOptOperand(fg *fnCodegen, op *mir.Operand) {
	if op != nil {
		fg.emitOperand(*op)
	} else {
		fg.emitInst(OpLoadUnit)
	}
}

func (fg *fnCodegen) emitCallRvalue(r *mir.CallRvalue) {
	if r.IsMethod {
		for _, a := range r.Args {
			fg.emitOperand(a)
		}
		mIdx := fg.cg.internString(r.Method)
		fg.emitInst(OpMethodCall, mIdx, uint32(len(r.Args)))
		return
	}
	if r.FuncID >= 0 {
		for _, a := range r.Args {
			fg.emitOperand(a)
		}
		fg.emitInst(OpCall, uint32(r.FuncID), uint32(len(r.Args)))
		return
	}
	if r.Callee != nil {
		fg.emitOperand(*r.Callee)
		for _, a := range r.Args {
			fg.emitOperand(a)
		}
		fg.emitInst(OpCallClosure, uint32(len(r.Args)))
		return
	}
	fg.emitInst(OpLoadUnit)
}

func (fg *fnCodegen) emitTerm(term mir.Terminator) {
	switch t := term.(type) {
	case *mir.TermGoto:
		fg.emitJump(OpJump, t.Target)
	case *mir.TermBranch:
		fg.emitOperand(t.Cond)
		fg.emitJump(OpJumpIfFalse, t.ElseBlock)
		fg.emitJump(OpJump, t.ThenBlock)
	case *mir.TermSwitch:
		for _, c := range t.Cases {
			fg.emitOperand(t.Discr)
			cIdx := fg.cg.internConst(ConstEntry{Kind: ConstInt, Type: TypeInt, IntVal: c.Value})
			fg.emitInst(OpLoadConst, cIdx)
			fg.emitInst(OpEq)
			fg.emitJump(OpJumpIfTrue, c.Target)
		}
		fg.emitJump(OpJump, t.Default)
	case *mir.TermReturn:
		if t.Value != nil {
			fg.emitOperand(*t.Value)
			fg.emitInst(OpReturn)
		} else {
			fg.emitInst(OpReturnUnit)
		}
	case *mir.TermTrap:
		msgIdx := fg.cg.internString(t.Message)
		fg.emitInst(OpTrap, msgIdx)
	case *mir.TermUnreachable:
		msgIdx := fg.cg.internString("unreachable")
		fg.emitInst(OpTrap, msgIdx)
	}
}

func binaryOpcode(op token.Kind) Opcode {
	switch op {
	case token.Plus:
		return OpAdd
	case token.Minus:
		return OpSub
	case token.Star:
		return OpMul
	case token.Slash:
		return OpDiv
	case token.Percent:
		return OpMod
	case token.AndAnd:
		return OpAnd
	case token.OrOr:
		return OpOr
	case token.EqEq:
		return OpEq
	case token.BangEq:
		return OpNeq
	case token.Lt:
		return OpLt
	case token.LtEq:
		return OpLte
	case token.Gt:
		return OpGt
	case token.GtEq:
		return OpGte
	default:
		return OpNop
	}
}
