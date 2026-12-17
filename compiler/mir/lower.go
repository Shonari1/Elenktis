package mir

import (
	"fmt"

	"elenktis/compiler/hir"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/types"
)

type cleanupFrame struct {
	defers     []hir.Expr
	lockScopes []LocalID
	drops      []LocalID
	arenas     []LocalID
}

type loopTarget struct {
	breakBB    BlockID
	continueBB BlockID
	frameDepth int
}

type mirBuilder struct {
	prog   *Program
	hir    *hir.Program
	diags  *source.DiagnosticBag
	consts map[*resolver.Symbol]*hir.Const
}

type fnBuilder struct {
	mb        *mirBuilder
	fn        *Function
	curBB     BlockID
	symLocal  map[*resolver.Symbol]LocalID
	frames    []cleanupFrame
	loops     []loopTarget
	inCleanup bool
}

// Lower converts verified HIR into explicit-CFG MIR with deterministic LIFO cleanup.
func Lower(hp *hir.Program, bag *source.DiagnosticBag) *Program {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	out := &Program{
		HIR:       hp,
		FuncIndex: make(map[*resolver.Symbol]*Function),
		GlobalIdx: make(map[*resolver.Symbol]int),
	}
	if hp == nil {
		return out
	}

	mb := &mirBuilder{
		prog:   out,
		hir:    hp,
		diags:  bag,
		consts: make(map[*resolver.Symbol]*hir.Const),
	}

	// Pass 1: Pre-register globals, constants, and named functions in deterministic order.
	for _, m := range hp.Modules {
		out.Proxies = append(out.Proxies, m.Proxies...)
		out.Backends = append(out.Backends, m.Backends...)
		for _, c := range m.Consts {
			if c.Symbol != nil {
				mb.consts[c.Symbol] = c
			}
		}
		for _, g := range m.Globals {
			gid := len(out.Globals)
			var initC *ConstVal
			if g.Init != nil {
				cv := evalConstExpr(g.Init)
				initC = &cv
			}
			mg := &Global{
				ID:      gid,
				Symbol:  g.Symbol,
				Module:  g.Module,
				Name:    g.Name,
				Pub:     g.Pub,
				Mutable: g.Mutable,
				Type:    g.Type,
				Init:    initC,
				Span:    g.Span,
			}
			out.Globals = append(out.Globals, mg)
			if g.Symbol != nil {
				out.GlobalIdx[g.Symbol] = gid
			}
		}
		for _, fn := range m.Functions {
			mf := &Function{
				ID:         len(out.Functions),
				Symbol:     fn.Symbol,
				Module:     fn.Module,
				Name:       fn.Name,
				Pub:        fn.Pub,
				Async:      fn.Async,
				ReturnType: fn.ReturnType,
				Span:       fn.Span,
			}
			out.Functions = append(out.Functions, mf)
			if fn.Symbol != nil {
				out.FuncIndex[fn.Symbol] = mf
			}
		}
	}

	// Pass 2: Lower each function body into basic blocks.
	for _, m := range hp.Modules {
		for _, fn := range m.Functions {
			if mf := out.FuncIndex[fn.Symbol]; mf != nil {
				mb.lowerFunction(fn, mf, nil)
			}
		}
	}

	for _, d := range Verify(out) {
		bag.Add(d)
	}
	return out
}

func (mb *mirBuilder) lowerFunction(hfn *hir.Function, mfn *Function, captures []hir.Param) {
	fb := &fnBuilder{
		mb:       mb,
		fn:       mfn,
		symLocal: make(map[*resolver.Symbol]LocalID),
	}
	entry := fb.newBlock("entry")
	fb.curBB = entry

	mfn.CaptureCount = len(captures)
	for _, capP := range captures {
		lid := fb.newLocal(capP.Name, capP.Type, false, false, capP.Span)
		fb.fn.Locals[lid].IsParam = true
		mfn.Params = append(mfn.Params, lid)
		if capP.Symbol != nil {
			fb.symLocal[capP.Symbol] = lid
		}
	}
	for _, p := range hfn.Params {
		lid := fb.newLocal(p.Name, p.Type, false, false, p.Span)
		fb.fn.Locals[lid].IsParam = true
		mfn.Params = append(mfn.Params, lid)
		if p.Symbol != nil {
			fb.symLocal[p.Symbol] = lid
		}
	}

	if hfn.Body != nil {
		fb.lowerBlock(hfn.Body)
	}

	cur := fb.block(fb.curBB)
	if cur.Term == nil {
		if mfn.ReturnType == nil || mfn.ReturnType.Kind() == types.KindUnit {
			fb.terminate(&TermReturn{Span: hfn.Span})
		} else {
			fb.terminate(&TermUnreachable{Span: hfn.Span})
		}
	}
}

func (fb *fnBuilder) newBlock(label string) BlockID {
	id := BlockID(len(fb.fn.Blocks))
	fb.fn.Blocks = append(fb.fn.Blocks, &BasicBlock{ID: id, Label: label})
	return id
}

func (fb *fnBuilder) block(id BlockID) *BasicBlock {
	return fb.fn.Blocks[id]
}

func (fb *fnBuilder) newLocal(name string, t types.Type, mut, isTemp bool, span source.Span) LocalID {
	if t == nil {
		t = types.TypUnit
	}
	id := LocalID(len(fb.fn.Locals))
	fb.fn.Locals = append(fb.fn.Locals, Local{
		ID:      id,
		Name:    name,
		Type:    t,
		Mutable: mut,
		IsTemp:  isTemp,
		Span:    span,
	})
	return id
}

func (fb *fnBuilder) temp(t types.Type, span source.Span) LocalID {
	return fb.newLocal(fmt.Sprintf("_t%d", len(fb.fn.Locals)), t, true, true, span)
}

func (fb *fnBuilder) terminated() bool {
	return fb.block(fb.curBB).Term != nil
}

func (fb *fnBuilder) emit(st Stmt) {
	if !fb.terminated() {
		fb.block(fb.curBB).Stmts = append(fb.block(fb.curBB).Stmts, st)
	}
}

func (fb *fnBuilder) terminate(term Terminator) {
	b := fb.block(fb.curBB)
	if b.Term == nil {
		b.Term = term
	}
}

func (fb *fnBuilder) pushFrame() {
	fb.frames = append(fb.frames, cleanupFrame{})
}

func (fb *fnBuilder) popAndEmitFrame(span source.Span) {
	if len(fb.frames) == 0 {
		return
	}
	top := fb.frames[len(fb.frames)-1]
	fb.frames = fb.frames[:len(fb.frames)-1]
	fb.emitFrameCleanup(top, span)
}

func (fb *fnBuilder) emitCleanupDownTo(depth int, span source.Span) {
	for i := len(fb.frames) - 1; i >= depth; i-- {
		fb.emitFrameCleanup(fb.frames[i], span)
	}
}

func (fb *fnBuilder) emitFrameCleanup(fr cleanupFrame, span source.Span) {
	if fb.inCleanup {
		return
	}
	fb.inCleanup = true
	for i := len(fr.defers) - 1; i >= 0; i-- {
		_ = fb.lowerExpr(fr.defers[i])
	}
	for i := len(fr.lockScopes) - 1; i >= 0; i-- {
		tmp := fb.temp(types.TypUnit, span)
		fb.emit(&AssignStmt{
			Dest: tmp,
			Value: &CallRvalue{
				FuncID:   -1,
				IsMethod: true,
				Method:   "__unlock_scope",
				Args:     []Operand{{Kind: OpCopy, Local: fr.lockScopes[i]}},
				Type:     types.TypUnit,
			},
			Span: span,
		})
	}
	for i := len(fr.arenas) - 1; i >= 0; i-- {
		fb.emit(&ArenaExitStmt{Local: fr.arenas[i], Span: span})
	}
	for i := len(fr.drops) - 1; i >= 0; i-- {
		fb.emit(&DropStmt{Local: fr.drops[i], Span: span})
	}
	fb.inCleanup = false
}

func (fb *fnBuilder) registerCleanupSym(sym *resolver.Symbol, lid LocalID, t types.Type, span source.Span) {
	if len(fb.frames) == 0 || t == nil {
		return
	}
	top := &fb.frames[len(fb.frames)-1]
	if t.Kind() == types.KindArena {
		fb.emit(&ArenaEnterStmt{Local: lid, Span: span})
		top.arenas = append(top.arenas, lid)
		return
	}
	if !types.Implements(t, types.IfaceCopy) {
		top.drops = append(top.drops, lid)
	}
}
