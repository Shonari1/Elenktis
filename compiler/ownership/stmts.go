package ownership

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func (c *checker) pushBlockFrame() {
	c.scopeDepth++
	c.blockLocals = append(c.blockLocals, nil)
	c.blockDefers = append(c.blockDefers, nil)
	c.deferPins = append(c.deferPins, make(map[*resolver.Symbol]source.Span))
}

func (c *checker) popBlockFrame() {
	if len(c.blockLocals) == 0 {
		return
	}
	c.blockLocals = c.blockLocals[:len(c.blockLocals)-1]
	c.blockDefers = c.blockDefers[:len(c.blockDefers)-1]
	c.deferPins = c.deferPins[:len(c.deferPins)-1]
	if c.scopeDepth > 0 {
		c.scopeDepth--
	}
}

func (c *checker) checkBlock(blk *ast.BlockStmt) {
	c.checkBlockWithScope(blk, resolver.NewScope(c.curScope, resolver.ScopeBlock, c.curMod))
}

func (c *checker) checkBlockWithScope(blk *ast.BlockStmt, scope *resolver.Scope) {
	if blk == nil {
		return
	}
	prevScope := c.curScope
	c.curScope = scope
	c.pushBlockFrame()

	for _, st := range blk.Stmts {
		c.checkStmt(st)
	}

	// Build deterministic LIFO cleanup plan (defers in reverse registration order,
	// then owned non-Copy local drops in reverse declaration order).
	plan := &BlockCleanupPlan{Block: blk}
	topDefers := c.blockDefers[len(c.blockDefers)-1]
	for i := len(topDefers) - 1; i >= 0; i-- {
		plan.Actions = append(plan.Actions, CleanupAction{
			Kind:  CleanupDefer,
			Defer: topDefers[i],
		})
	}
	topLocals := c.blockLocals[len(c.blockLocals)-1]
	for i := len(topLocals) - 1; i >= 0; i-- {
		sym := topLocals[i]
		st := c.vars[sym]
		if st != nil && st.status != StateMoved && st.typ != nil && !types.Implements(st.typ, types.IfaceCopy) {
			plan.Actions = append(plan.Actions, CleanupAction{
				Kind:   CleanupDrop,
				Symbol: sym,
			})
		}
	}
	c.out.BlockCleanup[blk] = plan

	c.releaseScope(c.scopeDepth)
	c.popBlockFrame()
	c.curScope = prevScope
}

func (c *checker) releaseScope(depth int) {
	keptBorrows := c.borrows[:0]
	for _, b := range c.borrows {
		if b.ScopeDepth < depth {
			keptBorrows = append(keptBorrows, b)
		}
	}
	c.borrows = keptBorrows

	keptLocks := c.locks[:0]
	for _, l := range c.locks {
		if l.ScopeDepth < depth {
			keptLocks = append(keptLocks, l)
		}
	}
	c.locks = keptLocks
}

func (c *checker) checkStmt(st ast.Stmt) {
	if st == nil {
		return
	}
	switch s := st.(type) {
	case *ast.BlockStmt:
		c.checkBlock(s)
	case *ast.LetStmt:
		c.bindLocal(s.Name, s.Value, false, s.Span, s)
	case *ast.VarStmt:
		c.bindLocal(s.Name, s.Value, true, s.Span, s)
	case *ast.AssignStmt:
		c.checkAssign(s)
	case *ast.ExprStmt:
		c.evalExpr(s.Expr, true)
	case *ast.ReturnStmt:
		if s.Value != nil {
			orig := c.evalExpr(s.Value, false)
			if orig != nil && !orig.FromParam && orig.Owner != nil && !c.globals[orig.Owner] {
				c.err("ELEN-OWN-0006", fmt.Sprintf("cannot return reference to local variable %q; borrowed value does not outlive function", orig.Owner.Name), s.Span)
			}
			if orig != nil && orig.FromArena {
				c.err("ELEN-OWN-0010", "cannot return reference tied to a scoped Arena", s.Span)
			}
			if id, ok := s.Value.(*ast.IdentExpr); ok {
				if sym := c.lookupVar(id.Name); sym != nil {
					if vs := c.vars[sym]; vs != nil && vs.arenaBound && !isArenaType(vs.typ) {
						c.err("ELEN-OWN-0010", fmt.Sprintf("arena-bound value %q cannot escape function scope", id.Name), s.Span)
					}
				}
			}
		}
	case *ast.IfStmt:
		_ = c.evalExpr(s.Cond, true)
		preSnap := c.snapshotStates()
		c.checkBlock(s.Then)
		thenSnap := c.snapshotStates()
		c.restoreStates(preSnap)
		if s.Else != nil {
			c.checkStmt(s.Else)
		}
		elseSnap := c.snapshotStates()
		c.mergeBranchStates(preSnap, thenSnap, elseSnap)
	case *ast.WhileStmt:
		_ = c.evalExpr(s.Cond, true)
		c.loopDepth++
		preSnap := c.snapshotStates()
		c.checkBlock(s.Body)
		c.mergeLoopStates(preSnap, s.Body.Span)
		c.loopDepth--
	case *ast.ForStmt:
		// Iterating borrows the collection during the loop body.
		iterRef := c.evalExpr(s.Iterable, true)
		loopScope := resolver.NewScope(c.curScope, resolver.ScopeBlock, c.curMod)
		prevScope := c.curScope
		c.curScope = loopScope
		c.pushBlockFrame()

		elemSym := &resolver.Symbol{Name: s.Var, Kind: resolver.SymVar, Module: c.curMod, Span: s.Span, Decl: s}
		_, _ = loopScope.Define(elemSym)
		var elemT types.Type = types.TypInvalid
		if it := c.typed.NodeTypes[s.Iterable]; it != nil {
			if gt, ok := it.(*types.GenericType); ok && len(gt.Args) > 0 {
				elemT = gt.Args[0]
			} else if it.Kind() == types.KindBytes {
				elemT = types.TypU8
			}
		}
		c.vars[elemSym] = &varState{
			sym:        elemSym,
			typ:        elemT,
			status:     StateOwned,
			scopeDepth: c.scopeDepth,
			arenaBound: iterRef != nil && iterRef.FromArena,
		}
		c.blockLocals[len(c.blockLocals)-1] = append(c.blockLocals[len(c.blockLocals)-1], elemSym)

		// Pin collection while iterating to prevent mutating it during iteration (Section 2.7).
		if iterRef != nil && iterRef.Owner != nil {
			c.borrows = append(c.borrows, &ActiveBorrow{
				Owner:      iterRef.Owner,
				Kind:       BorrowShared,
				ScopeDepth: c.scopeDepth,
				Span:       s.Iterable.NodeSpan(),
			})
		}

		c.loopDepth++
		preSnap := c.snapshotStates()
		if s.Body != nil {
			for _, inner := range s.Body.Stmts {
				c.checkStmt(inner)
			}
		}
		c.mergeLoopStates(preSnap, s.Span)
		c.loopDepth--
		c.releaseScope(c.scopeDepth)
		c.popBlockFrame()
		c.curScope = prevScope
	case *ast.MatchStmt:
		_ = c.evalExpr(s.Subject, true)
		for _, arm := range s.Arms {
			if arm.Guard != nil {
				_ = c.evalExpr(arm.Guard, true)
			}
			if arm.Block != nil {
				c.checkBlock(arm.Block)
			} else if arm.Expr != nil {
				c.evalExpr(arm.Expr, true)
			}
		}
	case *ast.DeferStmt:
		c.checkDefer(s)
	}
}

func (c *checker) bindLocal(name string, init ast.Expr, mutable bool, span source.Span, node ast.Node) {
	preBorrows := len(c.borrows)
	orig := c.evalExpr(init, false)
	t := c.typed.NodeTypes[node]
	if t == nil {
		t = c.typed.NodeTypes[init]
	}

	sym := &resolver.Symbol{
		Name:    name,
		Kind:    resolver.SymVar,
		Mutable: mutable,
		Module:  c.curMod,
		Span:    span,
		Decl:    node,
	}
	_, _ = c.curScope.Define(sym)

	isArena := isArenaType(t) || (orig != nil && orig.FromArena)
	vs := &varState{
		sym:        sym,
		typ:        t,
		status:     StateOwned,
		scopeDepth: c.scopeDepth,
		arenaBound: isArena,
		refOrigin:  orig,
	}
	c.vars[sym] = vs
	if isArena {
		c.arenaVars[sym] = true
	}
	c.blockLocals[len(c.blockLocals)-1] = append(c.blockLocals[len(c.blockLocals)-1], sym)

	// If binding holds a named borrow (&x or &mut x), promote the initializer's
	// anonymous borrow to this named holder so it stays active for this scope
	// without triggering a self-conflict.
	if _, isRef := t.(*types.RefType); isRef && orig != nil && orig.Owner != nil {
		promoted := false
		for i := preBorrows; i < len(c.borrows); i++ {
			if c.borrows[i].Owner == orig.Owner && c.borrows[i].Holder == nil {
				c.borrows[i].Holder = sym
				promoted = true
			}
		}
		if !promoted && len(c.borrows) == preBorrows {
			if _, isUnary := unwrapParens(init).(*ast.UnaryExpr); !isUnary {
				bk := BorrowShared
				if orig.Mutable {
					bk = BorrowMut
				}
				c.recordBorrow(sym, orig.Owner, bk, c.scopeDepth, span)
			}
		}
	}

	// If initializer is a Mutex/RwLock .lock()/.rlock()/.wlock() call, record active lock hold in this scope.
	if call, ok := unwrapParens(init).(*ast.CallExpr); ok {
		if mem, ok := call.Callee.(*ast.MemberExpr); ok && (mem.Member == "lock" || mem.Member == "rlock" || mem.Member == "wlock") {
			if target := c.resolveExprOwner(mem.Object); target != nil {
				c.locks = append(c.locks, &LockHold{
					Target:     target,
					Holder:     sym,
					ScopeDepth: c.scopeDepth,
					Span:       span,
				})
			}
		}
	}
}

func (c *checker) checkAssign(s *ast.AssignStmt) {
	orig := c.evalExpr(s.Value, false)

	// Handle direct variable assignment: re-initializes moved var OR mutates owned var.
	if id, ok := s.Target.(*ast.IdentExpr); ok {
		sym := c.lookupVar(id.Name)
		if sym == nil {
			// Check if assigning into module global from arena-scoped value.
			if rSym := c.typed.Resolved.Resolutions[id]; rSym != nil && c.globals[rSym] {
				if orig != nil && orig.FromArena {
					c.err("ELEN-OWN-0010", fmt.Sprintf("arena value cannot escape into global %q", id.Name), s.Span)
				}
				if orig != nil && !orig.FromParam && orig.Owner != nil {
					c.err("ELEN-OWN-0005", fmt.Sprintf("local reference to %q cannot escape into global %q", orig.Owner.Name, id.Name), s.Span)
				}
			}
			return
		}
		vs := c.vars[sym]
		if vs == nil {
			return
		}
		if s.Op != token.Assign && vs.status == StateMoved {
			c.err("ELEN-OWN-0001", fmt.Sprintf("use of moved variable %q", id.Name), s.Span)
			return
		}
		if c.hasActiveBorrow(sym) {
			c.err("ELEN-OWN-0004", fmt.Sprintf("cannot assign to %q while it is borrowed", id.Name), s.Span)
			return
		}
		if orig != nil && orig.Owner != nil && !orig.FromParam && orig.ScopeDepth > vs.scopeDepth {
			c.err("ELEN-OWN-0005", fmt.Sprintf("borrowed value %q does not live long enough for assignment to %q", orig.Owner.Name, id.Name), s.Span)
		}
		if orig != nil && orig.FromArena && !vs.arenaBound {
			c.err("ELEN-OWN-0010", fmt.Sprintf("arena-bound value cannot escape into outer binding %q", id.Name), s.Span)
		}
		// Full overwrite restores ownership state.
		if s.Op == token.Assign {
			vs.status = StateOwned
			if orig != nil {
				vs.refOrigin = orig
			}
		}
		return
	}

	// Dereference mutation *ptr = val.
	if un, ok := s.Target.(*ast.UnaryExpr); ok && un.Op == token.Star {
		refOrig := c.evalExpr(un.Operand, true)
		if refOrig != nil && !refOrig.Mutable {
			c.err("ELEN-OWN-0004", "cannot mutate through immutable reference '&T'", s.Span)
		}
		return
	}

	// Member mutation obj.field = val.
	if mem, ok := s.Target.(*ast.MemberExpr); ok {
		objOrig := c.evalExpr(mem.Object, true)
		if objOrig != nil && objOrig.Owner != nil {
			if vs := c.vars[objOrig.Owner]; vs != nil && isSharedUnsynchronized(vs.typ) {
				c.err("ELEN-OWN-0009", "cannot mutate unsynchronized Shared<T>; protect inner state with Mutex<T> or RwLock<T>", s.Span)
			}
		}
		return
	}

	_ = c.evalExpr(s.Target, true)
}

func (c *checker) checkDefer(s *ast.DeferStmt) {
	if s.Expr == nil {
		return
	}
	if containsAwait(s.Expr) {
		c.err("ELEN-OWN-0012", "'defer' cleanup must be synchronous and bounded; 'await' is not permitted inside 'defer'", s.Span)
		return
	}
	prevDefer := c.inDefer
	c.inDefer = true
	// Evaluate cleanup in borrowing mode so deferring `f.close()` doesn't move `f`.
	used := collectIdents(s.Expr)
	for _, name := range used {
		if sym := c.lookupVar(name); sym != nil {
			if vs := c.vars[sym]; vs != nil && vs.status == StateMoved {
				c.err("ELEN-OWN-0001", fmt.Sprintf("cannot use moved value %q in 'defer' cleanup", name), s.Span)
			} else if len(c.deferPins) > 0 {
				c.deferPins[len(c.deferPins)-1][sym] = s.Span
			}
		}
	}
	_ = c.evalExpr(s.Expr, true)
	c.inDefer = prevDefer

	if len(c.blockDefers) > 0 {
		idx := len(c.blockDefers) - 1
		c.blockDefers[idx] = append(c.blockDefers[idx], s)
	}
}
