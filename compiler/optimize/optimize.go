// Package optimize implements deterministic MIR-to-MIR optimization passes
// preserving Elenktis safety invariants, traps, and cleanup order.
package optimize

import (
	"elenktis/compiler/mir"
	"elenktis/compiler/source"
)

// Config controls which MIR optimization passes are enabled.
type Config struct {
	ConstantFold  bool
	CopyProp      bool
	DeadBlockElim bool
}

// DefaultConfig returns the standard deterministic optimization configuration.
func DefaultConfig() Config {
	return Config{
		ConstantFold:  true,
		CopyProp:      true,
		DeadBlockElim: true,
	}
}

// Stats summarizes transformations applied by Optimize.
type Stats struct {
	ConstantsFolded  int
	CopiesPropagated int
	BranchesFolded   int
	BlocksRemoved    int
}

// Optimize runs enabled MIR optimization passes and re-verifies MIR contracts.
func Optimize(p *mir.Program, cfg Config, bag *source.DiagnosticBag) (*mir.Program, Stats) {
	var stats Stats
	if p == nil {
		return nil, stats
	}
	for _, fn := range p.Functions {
		optimizeFunction(fn, cfg, &stats)
	}
	for _, d := range mir.Verify(p) {
		if bag != nil {
			bag.Add(d)
		}
	}
	return p, stats
}

func optimizeFunction(fn *mir.Function, cfg Config, stats *Stats) {
	if fn == nil || len(fn.Blocks) == 0 {
		return
	}
	for _, blk := range fn.Blocks {
		if cfg.CopyProp {
			propagateBlock(blk, stats)
		}
		if cfg.ConstantFold {
			foldBlock(blk, stats)
		}
	}
	if cfg.ConstantFold {
		foldTerminators(fn, stats)
	}
	if cfg.DeadBlockElim {
		eliminateDeadBlocks(fn, stats)
	}
}

func propagateBlock(blk *mir.BasicBlock, stats *Stats) {
	consts := make(map[mir.LocalID]mir.ConstVal)
	aliases := make(map[mir.LocalID]mir.LocalID)

	invalidate := func(id mir.LocalID) {
		delete(consts, id)
		delete(aliases, id)
		for k, v := range aliases {
			if v == id {
				delete(aliases, k)
			}
		}
	}

	subst := func(op *mir.Operand) {
		if op == nil || op.Kind != mir.OpCopy {
			return
		}
		if cv, ok := consts[op.Local]; ok && isCopyableConst(cv) {
			*op = mir.Operand{Kind: mir.OpConst, Const: cv}
			stats.CopiesPropagated++
			return
		}
		if target, ok := aliases[op.Local]; ok {
			op.Local = target
			stats.CopiesPropagated++
		}
	}

	for _, st := range blk.Stmts {
		switch s := st.(type) {
		case *mir.AssignStmt:
			substRvalue(s.Value, subst)
			invalidate(s.Dest)
			if u, ok := s.Value.(*mir.UseRvalue); ok {
				if u.Op.Kind == mir.OpConst && isCopyableConst(u.Op.Const) {
					consts[s.Dest] = u.Op.Const
				} else if u.Op.Kind == mir.OpCopy && u.Op.Local != s.Dest {
					aliases[s.Dest] = u.Op.Local
				}
			}
		case *mir.SetFieldStmt:
			subst(&s.Value)
			invalidate(s.Target)
		case *mir.SetIndexStmt:
			subst(&s.Index)
			subst(&s.Value)
			invalidate(s.Target)
		case *mir.StoreDerefStmt:
			subst(&s.Value)
		case *mir.SetGlobalStmt:
			subst(&s.Value)
		case *mir.DropStmt:
			invalidate(s.Local)
		case *mir.ArenaExitStmt:
			invalidate(s.Local)
		}
	}

	switch t := blk.Term.(type) {
	case *mir.TermBranch:
		subst(&t.Cond)
	case *mir.TermSwitch:
		subst(&t.Discr)
	case *mir.TermReturn:
		if t.Value != nil {
			subst(t.Value)
		}
	}
}

func isCopyableConst(cv mir.ConstVal) bool {
	switch cv.Kind {
	case mir.ConstUnit, mir.ConstBool, mir.ConstInt, mir.ConstUInt, mir.ConstFloat, mir.ConstDuration, mir.ConstNull, mir.ConstFunc:
		return true
	}
	return false
}

func substRvalue(rv mir.Rvalue, subst func(*mir.Operand)) {
	switch r := rv.(type) {
	case *mir.UseRvalue:
		subst(&r.Op)
	case *mir.UnaryRvalue:
		subst(&r.Operand)
	case *mir.BinaryRvalue:
		subst(&r.Left)
		subst(&r.Right)
	case *mir.GetFieldRvalue:
		subst(&r.Object)
	case *mir.GetIndexRvalue:
		subst(&r.Target)
		subst(&r.Index)
	case *mir.MakeArrayRvalue:
		for i := range r.Elements {
			subst(&r.Elements[i])
		}
	case *mir.MakeMapRvalue:
		for i := range r.Entries {
			subst(&r.Entries[i].Key)
			subst(&r.Entries[i].Value)
		}
	case *mir.MakeStructRvalue:
		for i := range r.Fields {
			subst(&r.Fields[i].Value)
		}
	case *mir.MakeEnumRvalue:
		for i := range r.Args {
			subst(&r.Args[i])
		}
	case *mir.WrapRvalue:
		if r.Value != nil {
			subst(r.Value)
		}
	case *mir.UnwrapRvalue:
		subst(&r.Target)
	case *mir.TestVariantRvalue:
		subst(&r.Target)
	case *mir.LenRvalue:
		subst(&r.Target)
	case *mir.CallRvalue:
		if r.Callee != nil {
			subst(r.Callee)
		}
		for i := range r.Args {
			subst(&r.Args[i])
		}
	case *mir.HostCallRvalue:
		for i := range r.Args {
			subst(&r.Args[i])
		}
	case *mir.AwaitRvalue:
		subst(&r.Task)
	case *mir.SpawnRvalue:
		subst(&r.TaskOperand)
	case *mir.ChanRecvRvalue:
		subst(&r.Channel)
	}
}

func eliminateDeadBlocks(fn *mir.Function, stats *Stats) {
	n := len(fn.Blocks)
	if n <= 1 {
		return
	}
	reachable := make([]bool, n)
	queue := []mir.BlockID{0}
	reachable[0] = true
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range succBlocks(fn.Blocks[cur].Term) {
			if int(nxt) >= 0 && int(nxt) < n && !reachable[nxt] {
				reachable[nxt] = true
				queue = append(queue, nxt)
			}
		}
	}

	remap := make([]mir.BlockID, n)
	var kept []*mir.BasicBlock
	for i, b := range fn.Blocks {
		if reachable[i] {
			newID := mir.BlockID(len(kept))
			remap[i] = newID
			b.ID = newID
			kept = append(kept, b)
		} else {
			stats.BlocksRemoved++
		}
	}
	if len(kept) == n {
		return
	}
	for _, b := range kept {
		remapTerm(b.Term, remap)
	}
	fn.Blocks = kept
}

func succBlocks(term mir.Terminator) []mir.BlockID {
	switch t := term.(type) {
	case *mir.TermGoto:
		return []mir.BlockID{t.Target}
	case *mir.TermBranch:
		return []mir.BlockID{t.ThenBlock, t.ElseBlock}
	case *mir.TermSwitch:
		out := make([]mir.BlockID, 0, len(t.Cases)+1)
		for _, c := range t.Cases {
			out = append(out, c.Target)
		}
		return append(out, t.Default)
	}
	return nil
}

func remapTerm(term mir.Terminator, remap []mir.BlockID) {
	switch t := term.(type) {
	case *mir.TermGoto:
		t.Target = remap[t.Target]
	case *mir.TermBranch:
		t.ThenBlock = remap[t.ThenBlock]
		t.ElseBlock = remap[t.ElseBlock]
	case *mir.TermSwitch:
		for i := range t.Cases {
			t.Cases[i].Target = remap[t.Cases[i].Target]
		}
		t.Default = remap[t.Default]
	}
}
