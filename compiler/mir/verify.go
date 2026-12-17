package mir

import (
	"fmt"

	"elenktis/compiler/source"
)

// Verify enforces Section 5.6 MIR verifier contracts across every CFG function.
func Verify(p *Program) []source.Diagnostic {
	var diags []source.Diagnostic
	addErr := func(code, msg string, span source.Span) {
		diags = append(diags, source.NewDiagnostic(code, source.SeverityError, msg, span))
	}
	if p == nil {
		addErr("ELEN-MIR-0001", "nil MIR program", source.Span{})
		return diags
	}
	for _, fn := range p.Functions {
		verifyFunction(fn, addErr)
	}
	return diags
}

func verifyFunction(fn *Function, addErr func(string, string, source.Span)) {
	if len(fn.Blocks) == 0 {
		addErr("ELEN-MIR-0002", fmt.Sprintf("MIR function %q has no entry basic block", fn.Name), fn.Span)
		return
	}
	numBlocks := len(fn.Blocks)
	numLocals := len(fn.Locals)

	checkLocal := func(lid LocalID, span source.Span) {
		if lid < 0 || int(lid) >= numLocals {
			addErr("ELEN-MIR-0004", fmt.Sprintf("MIR function %q references out-of-range local %d", fn.Name, lid), span)
		}
	}
	checkOperand := func(op Operand, span source.Span) {
		if op.Kind != OpConst {
			checkLocal(op.Local, span)
		}
	}
	checkBlock := func(bid BlockID, span source.Span) {
		if bid < 0 || int(bid) >= numBlocks {
			addErr("ELEN-MIR-0003", fmt.Sprintf("MIR function %q jumps to invalid block %d", fn.Name, bid), span)
		}
	}

	for _, bb := range fn.Blocks {
		if bb.Term == nil {
			addErr("ELEN-MIR-0002", fmt.Sprintf("MIR block bb%d in %q is missing a terminator", bb.ID, fn.Name), fn.Span)
		}
		for _, st := range bb.Stmts {
			switch s := st.(type) {
			case *AssignStmt:
				checkLocal(s.Dest, s.Span)
				verifyRvalue(s.Value, checkLocal, checkOperand, s.Span)
			case *SetFieldStmt:
				checkLocal(s.Target, s.Span)
				checkOperand(s.Value, s.Span)
			case *SetIndexStmt:
				checkLocal(s.Target, s.Span)
				checkOperand(s.Index, s.Span)
				checkOperand(s.Value, s.Span)
			case *StoreDerefStmt:
				checkLocal(s.Ref, s.Span)
				checkOperand(s.Value, s.Span)
			case *SetGlobalStmt:
				checkOperand(s.Value, s.Span)
			case *DropStmt:
				checkLocal(s.Local, s.Span)
			case *ArenaEnterStmt:
				checkLocal(s.Local, s.Span)
			case *ArenaExitStmt:
				checkLocal(s.Local, s.Span)
			}
		}
		switch t := bb.Term.(type) {
		case *TermGoto:
			checkBlock(t.Target, t.Span)
		case *TermBranch:
			checkOperand(t.Cond, t.Span)
			checkBlock(t.ThenBlock, t.Span)
			checkBlock(t.ElseBlock, t.Span)
		case *TermSwitch:
			checkOperand(t.Discr, t.Span)
			checkBlock(t.Default, t.Span)
			for _, sc := range t.Cases {
				checkBlock(sc.Target, t.Span)
			}
		case *TermReturn:
			if t.Value != nil {
				checkOperand(*t.Value, t.Span)
			}
		}
	}

	verifyDefiniteInit(fn, addErr)
}

func verifyRvalue(rv Rvalue, checkLocal func(LocalID, source.Span), checkOp func(Operand, source.Span), span source.Span) {
	switch r := rv.(type) {
	case *UseRvalue:
		checkOp(r.Op, span)
	case *UnaryRvalue:
		checkOp(r.Operand, span)
	case *BinaryRvalue:
		checkOp(r.Left, span)
		checkOp(r.Right, span)
	case *BorrowRvalue:
		checkLocal(r.Target, span)
	case *DerefRvalue:
		checkLocal(r.Ref, span)
	case *GetFieldRvalue:
		checkOp(r.Object, span)
	case *GetIndexRvalue:
		checkOp(r.Target, span)
		checkOp(r.Index, span)
	case *MakeArrayRvalue:
		for _, el := range r.Elements {
			checkOp(el, span)
		}
	case *MakeMapRvalue:
		for _, en := range r.Entries {
			checkOp(en.Key, span)
			checkOp(en.Value, span)
		}
	case *MakeStructRvalue:
		for _, f := range r.Fields {
			checkOp(f.Value, span)
		}
	case *MakeEnumRvalue:
		for _, a := range r.Args {
			checkOp(a, span)
		}
	case *WrapRvalue:
		if r.Value != nil {
			checkOp(*r.Value, span)
		}
	case *UnwrapRvalue:
		checkOp(r.Target, span)
	case *TestVariantRvalue:
		checkOp(r.Target, span)
	case *LenRvalue:
		checkOp(r.Target, span)
	case *CallRvalue:
		if r.Callee != nil {
			checkOp(*r.Callee, span)
		}
		for _, a := range r.Args {
			checkOp(a, span)
		}
	case *HostCallRvalue:
		for _, a := range r.Args {
			checkOp(a, span)
		}
	case *MakeClosureRvalue:
		for _, c := range r.Captures {
			checkOp(c, span)
		}
	case *SpawnRvalue:
		checkOp(r.TaskOperand, span)
	case *AwaitRvalue:
		checkOp(r.Task, span)
	case *ChanRecvRvalue:
		checkOp(r.Channel, span)
	}
}

func verifyDefiniteInit(fn *Function, addErr func(string, string, source.Span)) {
	numBlocks := len(fn.Blocks)
	numLocals := len(fn.Locals)
	if numBlocks == 0 || numLocals == 0 {
		return
	}

	initMap := make([]bool, numLocals)
	for _, pid := range fn.Params {
		if pid >= 0 && int(pid) < numLocals {
			initMap[pid] = true
		}
	}

	visited := make([]bool, numBlocks)
	queue := []BlockID{0}
	visited[0] = true

	checkRead := func(op Operand, defined []bool, span source.Span) {
		if op.Kind != OpConst && op.Local >= 0 && int(op.Local) < numLocals {
			if !defined[op.Local] {
				addErr("ELEN-MIR-0005", fmt.Sprintf("MIR local %q (%d) read before initialization in %q", fn.Locals[op.Local].Name, op.Local, fn.Name), span)
			}
		}
	}

	// Track per-block entry states via BFS reachability; in-block defs propagate linearly.
	inStates := make([][]bool, numBlocks)
	inStates[0] = append([]bool(nil), initMap...)

	for len(queue) > 0 {
		bid := queue[0]
		queue = queue[1:]
		bb := fn.Blocks[bid]
		def := make([]bool, numLocals)
		copy(def, inStates[bid])

		for _, st := range bb.Stmts {
			switch s := st.(type) {
			case *AssignStmt:
				verifyRvalue(s.Value,
					func(lid LocalID, sp source.Span) {
						checkRead(Operand{Kind: OpCopy, Local: lid}, def, sp)
					},
					func(op Operand, sp source.Span) {
						checkRead(op, def, sp)
					}, s.Span)
				if s.Dest >= 0 && int(s.Dest) < numLocals {
					def[s.Dest] = true
				}
			case *SetFieldStmt:
				checkRead(Operand{Kind: OpCopy, Local: s.Target}, def, s.Span)
				checkRead(s.Value, def, s.Span)
			case *SetIndexStmt:
				checkRead(Operand{Kind: OpCopy, Local: s.Target}, def, s.Span)
				checkRead(s.Index, def, s.Span)
				checkRead(s.Value, def, s.Span)
			case *StoreDerefStmt:
				checkRead(Operand{Kind: OpCopy, Local: s.Ref}, def, s.Span)
				checkRead(s.Value, def, s.Span)
			case *SetGlobalStmt:
				checkRead(s.Value, def, s.Span)
			}
		}

		var succs []BlockID
		switch t := bb.Term.(type) {
		case *TermGoto:
			succs = append(succs, t.Target)
		case *TermBranch:
			checkRead(t.Cond, def, t.Span)
			succs = append(succs, t.ThenBlock, t.ElseBlock)
		case *TermSwitch:
			checkRead(t.Discr, def, t.Span)
			succs = append(succs, t.Default)
			for _, sc := range t.Cases {
				succs = append(succs, sc.Target)
			}
		case *TermReturn:
			if t.Value != nil {
				checkRead(*t.Value, def, t.Span)
			}
		}

		for _, sid := range succs {
			if sid < 0 || int(sid) >= numBlocks {
				continue
			}
			if !visited[sid] {
				visited[sid] = true
				inStates[sid] = append([]bool(nil), def...)
				queue = append(queue, sid)
			} else {
				// Intersect states at merge points for sound definite-init checking.
				changed := false
				for i := 0; i < numLocals; i++ {
					if inStates[sid][i] && !def[i] {
						inStates[sid][i] = false
						changed = true
					}
				}
				if changed {
					queue = append(queue, sid)
				}
			}
		}
	}
}
