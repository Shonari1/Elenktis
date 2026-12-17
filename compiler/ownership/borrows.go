package ownership

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func (c *checker) recordBorrow(holder, owner *resolver.Symbol, kind BorrowKind, depth int, span source.Span) {
	for _, existing := range c.borrows {
		if existing.Owner != owner {
			continue
		}
		if existing.Kind == BorrowMut && kind == BorrowMut {
			c.err("ELEN-OWN-0002", fmt.Sprintf("cannot borrow %q as mutable more than once at a time", owner.Name), span)
			return
		}
		if existing.Kind == BorrowMut || kind == BorrowMut {
			c.err("ELEN-OWN-0003", fmt.Sprintf("cannot borrow %q as %s because it is already borrowed as %s", owner.Name, borrowLabel(kind), borrowLabel(existing.Kind)), span)
			return
		}
	}
	c.borrows = append(c.borrows, &ActiveBorrow{
		Holder:     holder,
		Owner:      owner,
		Kind:       kind,
		ScopeDepth: depth,
		Span:       span,
	})
}

func borrowLabel(k BorrowKind) string {
	if k == BorrowMut {
		return "mutable"
	}
	return "immutable"
}

func (c *checker) hasActiveBorrow(owner *resolver.Symbol) bool {
	for _, b := range c.borrows {
		if b.Owner == owner {
			return true
		}
	}
	return false
}

func (c *checker) isPinnedByDefer(sym *resolver.Symbol) (source.Span, bool) {
	for i := len(c.deferPins) - 1; i >= 0; i-- {
		if sp, ok := c.deferPins[i][sym]; ok {
			return sp, true
		}
	}
	return source.Span{}, false
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok || p == nil {
			return expr
		}
		expr = p.Inner
	}
}

func (c *checker) resolveExprOwner(expr ast.Expr) *resolver.Symbol {
	switch e := expr.(type) {
	case *ast.IdentExpr:
		return c.lookupVar(e.Name)
	case *ast.ParenExpr:
		return c.resolveExprOwner(e.Inner)
	case *ast.MemberExpr:
		return c.resolveExprOwner(e.Object)
	case *ast.UnaryExpr:
		if e.Op == token.Star {
			return c.resolveExprOwner(e.Operand)
		}
	}
	return nil
}

func (c *checker) lookupVar(name string) *resolver.Symbol {
	if sym, ok := c.curScope.Lookup(name); ok {
		if _, known := c.vars[sym]; known {
			return sym
		}
	}
	for sym := range c.vars {
		if sym.Name == name && sym.Kind == resolver.SymParam {
			return sym
		}
	}
	return nil
}

func (c *checker) exprContainsBorrowOrArena(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.IdentExpr:
		if sym := c.lookupVar(e.Name); sym != nil {
			if vs := c.vars[sym]; vs != nil {
				return vs.arenaBound || (vs.typ != nil && vs.typ.Kind() == types.KindRef)
			}
		}
	case *ast.UnaryExpr:
		if e.Op == token.Amp || e.Op == token.AmpMut {
			return true
		}
		return c.exprContainsBorrowOrArena(e.Operand)
	case *ast.CallExpr:
		for _, a := range e.Args {
			if c.exprContainsBorrowOrArena(a) {
				return true
			}
		}
	case *ast.MemberExpr:
		return c.exprContainsBorrowOrArena(e.Object)
	case *ast.ParenExpr:
		return c.exprContainsBorrowOrArena(e.Inner)
	}
	return false
}

type stateSnap struct {
	status OwnerStatus
}

func (c *checker) snapshotStates() map[*resolver.Symbol]stateSnap {
	out := make(map[*resolver.Symbol]stateSnap, len(c.vars))
	for sym, vs := range c.vars {
		out[sym] = stateSnap{status: vs.status}
	}
	return out
}

func (c *checker) restoreStates(snap map[*resolver.Symbol]stateSnap) {
	for sym, st := range snap {
		if vs, ok := c.vars[sym]; ok {
			vs.status = st.status
		}
	}
}

func (c *checker) mergeBranchStates(pre, thenSnap, elseSnap map[*resolver.Symbol]stateSnap) {
	for sym := range pre {
		vs, ok := c.vars[sym]
		if !ok {
			continue
		}
		tMoved := thenSnap[sym].status == StateMoved
		eMoved := elseSnap[sym].status == StateMoved
		if tMoved || eMoved {
			vs.status = StateMoved
		} else {
			vs.status = pre[sym].status
		}
	}
}

func (c *checker) mergeLoopStates(pre map[*resolver.Symbol]stateSnap, loopSpan source.Span) {
	for sym, before := range pre {
		if vs, ok := c.vars[sym]; ok {
			if before.status == StateOwned && vs.status == StateMoved {
				c.err("ELEN-OWN-0001", fmt.Sprintf("value %q moved inside loop body may be moved across multiple iterations", sym.Name), loopSpan)
			}
		}
	}
}

func isArenaType(t types.Type) bool {
	return t != nil && t.Kind() == types.KindArena
}

func isSharedUnsynchronized(t types.Type) bool {
	gt, ok := t.(*types.GenericType)
	if !ok || gt.Kind() != types.KindShared || len(gt.Args) != 1 {
		return false
	}
	inner := gt.Args[0]
	if ig, ok := inner.(*types.GenericType); ok {
		return ig.Kind() != types.KindMutex && ig.Kind() != types.KindRwLock
	}
	return true
}

func isReadOnlyBuiltinMethod(recv types.Type, method string) bool {
	if recv == nil {
		return false
	}
	switch method {
	case "len", "length", "is_empty", "contains", "get", "chars", "bytes", "substring",
		"is_some", "is_none", "is_ok", "is_err", "clone", "to_string", "downgrade", "upgrade",
		"scheme", "host", "port", "path", "query", "addr", "remote_addr",
		"status", "text", "body", "header", "headers",
		"has_role", "has_scope", "has", "get_string", "get_int", "get_bool",
		"wrapping_add", "wrapping_sub":
		return true
	}
	return false
}

func isMutatingBuiltinMethod(recv types.Type, method string) bool {
	switch method {
	case "push", "pop", "insert", "remove", "clear", "close",
		"send", "try_send", "recv", "try_recv",
		"lock", "try_lock", "rlock", "wlock", "set", "unlock", "runlock",
		"spawn", "wait", "cancel":
		return true
	}
	return false
}

func (c *checker) releaseLockTarget(target *resolver.Symbol) {
	for i := len(c.locks) - 1; i >= 0; i-- {
		if c.locks[i].Target == target {
			c.locks = append(c.locks[:i], c.locks[i+1:]...)
			return
		}
	}
}

func (c *checker) checkLambdaLocksAcrossAwait(blk *ast.BlockStmt, held []string) {
	if blk == nil {
		return
	}
	localHeld := append([]string(nil), held...)
	popTarget := func(name string) {
		for i := len(localHeld) - 1; i >= 0; i-- {
			if localHeld[i] == name {
				localHeld = append(localHeld[:i], localHeld[i+1:]...)
				return
			}
		}
	}
	for _, st := range blk.Stmts {
		switch s := st.(type) {
		case *ast.LetStmt:
			if len(localHeld) > 0 && containsAwait(s.Value) {
				c.err("ELEN-OWN-0008", fmt.Sprintf("lock on %q cannot be held across 'await' suspension point", localHeld[len(localHeld)-1]), s.Span)
			}
			if call, ok := unwrapParens(s.Value).(*ast.CallExpr); ok {
				if mem, ok := call.Callee.(*ast.MemberExpr); ok && (mem.Member == "lock" || mem.Member == "rlock" || mem.Member == "wlock") {
					if id, ok := mem.Object.(*ast.IdentExpr); ok {
						localHeld = append(localHeld, id.Name)
					}
				}
			}
		case *ast.VarStmt:
			if len(localHeld) > 0 && containsAwait(s.Value) {
				c.err("ELEN-OWN-0008", fmt.Sprintf("lock on %q cannot be held across 'await' suspension point", localHeld[len(localHeld)-1]), s.Span)
			}
		case *ast.ExprStmt:
			if len(localHeld) > 0 && containsAwait(s.Expr) {
				c.err("ELEN-OWN-0008", fmt.Sprintf("lock on %q cannot be held across 'await' suspension point", localHeld[len(localHeld)-1]), s.Span)
			}
			if call, ok := unwrapParens(s.Expr).(*ast.CallExpr); ok {
				if mem, ok := call.Callee.(*ast.MemberExpr); ok && (mem.Member == "unlock" || mem.Member == "runlock") {
					if id, ok := mem.Object.(*ast.IdentExpr); ok {
						popTarget(id.Name)
					}
				}
			}
		case *ast.ReturnStmt:
			if len(localHeld) > 0 && containsAwait(s.Value) {
				c.err("ELEN-OWN-0008", fmt.Sprintf("lock on %q cannot be held across 'await' suspension point", localHeld[len(localHeld)-1]), s.Span)
			}
		case *ast.BlockStmt:
			c.checkLambdaLocksAcrossAwait(s, localHeld)
		case *ast.IfStmt:
			c.checkLambdaLocksAcrossAwait(s.Then, localHeld)
			if b, ok := s.Else.(*ast.BlockStmt); ok {
				c.checkLambdaLocksAcrossAwait(b, localHeld)
			}
		case *ast.WhileStmt:
			c.checkLambdaLocksAcrossAwait(s.Body, localHeld)
		case *ast.ForStmt:
			c.checkLambdaLocksAcrossAwait(s.Body, localHeld)
		}
	}
}

func containsAwait(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *ast.AwaitExpr:
		return true
	case *ast.BinaryExpr:
		return containsAwait(e.Left) || containsAwait(e.Right)
	case *ast.UnaryExpr:
		return containsAwait(e.Operand)
	case *ast.ParenExpr:
		return containsAwait(e.Inner)
	case *ast.TryExpr:
		return containsAwait(e.Expr)
	case *ast.MemberExpr:
		return containsAwait(e.Object)
	case *ast.IndexExpr:
		return containsAwait(e.Target) || containsAwait(e.Index)
	case *ast.CallExpr:
		if containsAwait(e.Callee) {
			return true
		}
		for _, a := range e.Args {
			if containsAwait(a) {
				return true
			}
		}
	}
	return false
}

func collectIdents(expr ast.Expr) []string {
	var out []string
	var walk func(ex ast.Expr)
	walk = func(ex ast.Expr) {
		if ex == nil {
			return
		}
		switch x := ex.(type) {
		case *ast.IdentExpr:
			out = append(out, x.Name)
		case *ast.BinaryExpr:
			walk(x.Left)
			walk(x.Right)
		case *ast.UnaryExpr:
			walk(x.Operand)
		case *ast.ParenExpr:
			walk(x.Inner)
		case *ast.TryExpr:
			walk(x.Expr)
		case *ast.MemberExpr:
			walk(x.Object)
		case *ast.IndexExpr:
			walk(x.Target)
			walk(x.Index)
		case *ast.CallExpr:
			walk(x.Callee)
			for _, a := range x.Args {
				walk(a)
			}
		case *ast.ArrayLiteralExpr:
			for _, el := range x.Elements {
				walk(el)
			}
		case *ast.StructLiteralExpr:
			for _, f := range x.Fields {
				walk(f.Value)
			}
		}
	}
	walk(expr)
	return out
}

func collectIdentsInBlock(blk *ast.BlockStmt) []string {
	var out []string
	var walkStmt func(st ast.Stmt)
	walkStmt = func(st ast.Stmt) {
		if st == nil {
			return
		}
		switch s := st.(type) {
		case *ast.BlockStmt:
			for _, sub := range s.Stmts {
				walkStmt(sub)
			}
		case *ast.LetStmt:
			out = append(out, collectIdents(s.Value)...)
		case *ast.VarStmt:
			out = append(out, collectIdents(s.Value)...)
		case *ast.AssignStmt:
			out = append(out, collectIdents(s.Target)...)
			out = append(out, collectIdents(s.Value)...)
		case *ast.ExprStmt:
			out = append(out, collectIdents(s.Expr)...)
		case *ast.ReturnStmt:
			out = append(out, collectIdents(s.Value)...)
		case *ast.IfStmt:
			out = append(out, collectIdents(s.Cond)...)
			walkStmt(s.Then)
			walkStmt(s.Else)
		case *ast.WhileStmt:
			out = append(out, collectIdents(s.Cond)...)
			walkStmt(s.Body)
		case *ast.ForStmt:
			out = append(out, collectIdents(s.Iterable)...)
			walkStmt(s.Body)
		case *ast.DeferStmt:
			out = append(out, collectIdents(s.Expr)...)
		}
	}
	walkStmt(blk)
	return out
}
