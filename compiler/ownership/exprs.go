package ownership

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

// evalExpr evaluates expression ownership effects.
// When borrowContext is true, non-Copy identifiers are borrowed/read rather than consumed.
// Returns non-nil RefOrigin when the expression yields a reference or borrows an owner.
func (c *checker) evalExpr(expr ast.Expr, borrowContext bool) *RefOrigin {
	if expr == nil {
		return nil
	}

	switch e := expr.(type) {
	case *ast.LiteralExpr:
		return nil

	case *ast.IdentExpr:
		sym := c.lookupVar(e.Name)
		if sym == nil {
			return nil
		}
		vs := c.vars[sym]
		if vs == nil {
			return nil
		}
		if vs.status == StateMoved {
			c.err("ELEN-OWN-0001", fmt.Sprintf("use of moved value %q", e.Name), e.Span)
			return nil
		}
		if borrowContext || c.inDefer {
			if vs.refOrigin != nil {
				return vs.refOrigin
			}
			return &RefOrigin{
				Owner:      sym,
				ScopeDepth: vs.scopeDepth,
				FromParam:  vs.isParam,
				FromArena:  vs.arenaBound,
				Mutable:    sym.Mutable,
			}
		}
		// Consuming / rvalue context: moves if non-Copy.
		if vs.typ != nil && !types.Implements(vs.typ, types.IfaceCopy) {
			if c.hasActiveBorrow(sym) {
				c.err("ELEN-OWN-0004", fmt.Sprintf("cannot move %q while it is borrowed", e.Name), e.Span)
				return nil
			}
			if pinSpan, pinned := c.isPinnedByDefer(sym); pinned {
				c.err("ELEN-OWN-0011", fmt.Sprintf("cannot move %q because it is required by 'defer' cleanup", e.Name), e.Span)
				_ = pinSpan
				return nil
			}
			vs.status = StateMoved
			vs.movedSpan = e.Span
			c.out.MovedNodes[e] = true
		}
		if vs.refOrigin != nil {
			return vs.refOrigin
		}
		if vs.arenaBound {
			return &RefOrigin{Owner: sym, ScopeDepth: vs.scopeDepth, FromArena: true}
		}
		return nil

	case *ast.UnaryExpr:
		switch e.Op {
		case token.Amp:
			orig := c.evalExpr(e.Operand, true)
			owner := c.resolveExprOwner(e.Operand)
			if owner != nil {
				vs := c.vars[owner]
				if vs != nil && vs.status == StateMoved {
					c.err("ELEN-OWN-0001", fmt.Sprintf("cannot borrow moved value %q", owner.Name), e.Span)
					return nil
				}
				c.recordBorrow(nil, owner, BorrowShared, c.scopeDepth, e.Span)
				return &RefOrigin{
					Owner:      owner,
					ScopeDepth: vs.scopeDepth,
					FromParam:  vs.isParam,
					FromArena:  vs.arenaBound,
					Mutable:    false,
				}
			}
			return orig
		case token.AmpMut:
			orig := c.evalExpr(e.Operand, true)
			owner := c.resolveExprOwner(e.Operand)
			if owner != nil {
				vs := c.vars[owner]
				if vs != nil && vs.status == StateMoved {
					c.err("ELEN-OWN-0001", fmt.Sprintf("cannot mutably borrow moved value %q", owner.Name), e.Span)
					return nil
				}
				if vs != nil && isSharedUnsynchronized(vs.typ) {
					c.err("ELEN-OWN-0009", "cannot take mutable borrow of unsynchronized Shared<T>; use Mutex<T> or RwLock<T>", e.Span)
					return nil
				}
				c.recordBorrow(nil, owner, BorrowMut, c.scopeDepth, e.Span)
				return &RefOrigin{
					Owner:      owner,
					ScopeDepth: vs.scopeDepth,
					FromParam:  vs.isParam,
					FromArena:  vs.arenaBound,
					Mutable:    true,
				}
			}
			return orig
		case token.Star:
			return c.evalExpr(e.Operand, true)
		default:
			_ = c.evalExpr(e.Operand, true)
			return nil
		}

	case *ast.BinaryExpr:
		_ = c.evalExpr(e.Left, true)
		_ = c.evalExpr(e.Right, true)
		return nil

	case *ast.ParenExpr:
		return c.evalExpr(e.Inner, borrowContext)

	case *ast.TryExpr:
		return c.evalExpr(e.Expr, borrowContext)

	case *ast.MemberExpr:
		// If accessing a Copy field on an owned struct or reading an immutable proxy/auth domain object, only borrow the base object.
		fieldTyp := c.typed.NodeTypes[e]
		objTyp := c.typed.NodeTypes[e.Object]
		proxyBorrow := false
		if objTyp != nil {
			switch objTyp.Kind() {
			case types.KindHookContext, types.KindValidatedBody, types.KindHookDecision, types.KindOpaque:
				proxyBorrow = true
			}
		}
		recvBorrow := borrowContext || proxyBorrow || (fieldTyp != nil && types.Implements(fieldTyp, types.IfaceCopy))
		return c.evalExpr(e.Object, recvBorrow)

	case *ast.IndexExpr:
		elemTyp := c.typed.NodeTypes[e]
		colBorrow := borrowContext || (elemTyp != nil && types.Implements(elemTyp, types.IfaceCopy))
		res := c.evalExpr(e.Target, colBorrow)
		_ = c.evalExpr(e.Index, true)
		return res

	case *ast.CallExpr:
		return c.evalCall(e, borrowContext)

	case *ast.ArrayLiteralExpr:
		for _, el := range e.Elements {
			_ = c.evalExpr(el, false)
		}
		return nil

	case *ast.MapLiteralExpr:
		for _, entry := range e.Entries {
			_ = c.evalExpr(entry.Key, false)
			_ = c.evalExpr(entry.Value, false)
		}
		return nil

	case *ast.StructLiteralExpr:
		for _, f := range e.Fields {
			_ = c.evalExpr(f.Value, false)
		}
		return nil

	case *ast.LambdaExpr:
		c.checkLambdaCapture(e)
		return nil

	case *ast.AwaitExpr:
		// Section 3.2 #11 & 4.2: Check that no stack borrows or locks remain active across await.
		for _, b := range c.borrows {
			if b.Holder != nil {
				if hv := c.vars[b.Holder]; hv != nil && hv.status != StateMoved && hv.scopeDepth > 0 {
					c.err("ELEN-OWN-0007", fmt.Sprintf("borrow %q of %q cannot be held across 'await' suspension point", b.Holder.Name, b.Owner.Name), e.Span)
				}
			}
		}
		for _, lk := range c.locks {
			c.err("ELEN-OWN-0008", fmt.Sprintf("lock on %q cannot be held across 'await' suspension point", lk.Target.Name), e.Span)
		}
		return c.evalExpr(e.Expr, false)

	case *ast.MatchExpr:
		_ = c.evalExpr(e.Subject, true)
		for _, arm := range e.Arms {
			if arm.Guard != nil {
				_ = c.evalExpr(arm.Guard, true)
			}
			if arm.Block != nil {
				c.checkBlock(arm.Block)
			} else if arm.Expr != nil {
				c.evalExpr(arm.Expr, borrowContext)
			}
		}
		return nil
	}
	return nil
}

func (c *checker) evalCall(e *ast.CallExpr, borrowContext bool) *RefOrigin {
	// Detect `spawn(...)`: inspect arguments for disallowed stack-borrow or arena captures.
	if id, ok := e.Callee.(*ast.IdentExpr); ok {
		switch id.Name {
		case "spawn":
			for _, arg := range e.Args {
				if c.exprContainsBorrowOrArena(arg) {
					c.err("ELEN-OWN-0007", "spawned async task cannot capture stack borrows or arena-bound values; move owned or Shared<T> data", arg.NodeSpan())
				}
				_ = c.evalExpr(arg, false)
			}
			return nil
		case "length":
			for _, arg := range e.Args {
				_ = c.evalExpr(arg, true)
			}
			return nil
		}
	}

	// Built-in method calls on collections/strings/options/results borrow (or mutably borrow) receiver.
	if mem, ok := e.Callee.(*ast.MemberExpr); ok {
		objT := c.typed.NodeTypes[mem.Object]
		if mem.Member == "spawn" && objT != nil && objT.Kind() == types.KindTaskGroup {
			_ = c.evalExpr(mem.Object, true)
			for _, arg := range e.Args {
				if c.exprContainsBorrowOrArena(arg) {
					c.err("ELEN-OWN-0007", "spawned async task cannot capture stack borrows or arena-bound values; move owned or Shared<T> data", arg.NodeSpan())
				}
				_ = c.evalExpr(arg, false)
			}
			return nil
		}
		if mem.Member == "unlock" || mem.Member == "runlock" {
			if target := c.resolveExprOwner(mem.Object); target != nil {
				c.releaseLockTarget(target)
			}
		}
		if isReadOnlyBuiltinMethod(objT, mem.Member) {
			_ = c.evalExpr(mem.Object, true)
			for _, arg := range e.Args {
				_ = c.evalExpr(arg, false)
			}
			return nil
		}
		if isMutatingBuiltinMethod(objT, mem.Member) {
			if owner := c.resolveExprOwner(mem.Object); owner != nil {
				if vs := c.vars[owner]; vs != nil {
					if vs.status == StateMoved {
						c.err("ELEN-OWN-0001", fmt.Sprintf("cannot call mutating method %q on moved value %q", mem.Member, owner.Name), e.Span)
					} else if isSharedUnsynchronized(vs.typ) {
						c.err("ELEN-OWN-0009", fmt.Sprintf("cannot mutate unsynchronized Shared<T> via %q", mem.Member), e.Span)
					} else if c.hasActiveBorrow(owner) {
						c.err("ELEN-OWN-0004", fmt.Sprintf("cannot call mutating method %q on %q while it is borrowed", mem.Member, owner.Name), e.Span)
					}
				}
			}
			_ = c.evalExpr(mem.Object, true)
			for _, arg := range e.Args {
				_ = c.evalExpr(arg, false)
			}
			return nil
		}
	}

	_ = c.evalExpr(e.Callee, true)
	for _, arg := range e.Args {
		argT := c.typed.NodeTypes[arg]
		if _, isRef := argT.(*types.RefType); isRef {
			// Passing `&x` or `&mut x` directly checks conflicts cleanly; keep temporary borrow only during this call.
			preBorrows := len(c.borrows)
			_ = c.evalExpr(arg, false)
			c.borrows = c.borrows[:preBorrows]
		} else {
			_ = c.evalExpr(arg, false)
		}
	}
	return nil
}

func (c *checker) checkLambdaCapture(lam *ast.LambdaExpr) {
	if lam.Body == nil {
		return
	}
	// Collect free identifiers referenced inside lambda that belong to outer function variables.
	paramNames := make(map[string]bool, len(lam.Params))
	for _, p := range lam.Params {
		paramNames[p.Name] = true
	}
	var captured []*resolver.Symbol
	seen := make(map[*resolver.Symbol]bool)
	for _, name := range collectIdentsInBlock(lam.Body) {
		if paramNames[name] {
			continue
		}
		if sym := c.lookupVar(name); sym != nil && !seen[sym] {
			seen[sym] = true
			captured = append(captured, sym)
			vs := c.vars[sym]
			if vs == nil {
				continue
			}
			if vs.status == StateMoved {
				c.err("ELEN-OWN-0001", fmt.Sprintf("closure captures moved variable %q", name), lam.Span)
				continue
			}
			if vs.typ != nil && vs.typ.Kind() == types.KindRef {
				c.err("ELEN-OWN-0007", fmt.Sprintf("closure cannot capture borrowed reference %q across ownership boundary", name), lam.Span)
				continue
			}
			if vs.arenaBound {
				c.err("ELEN-OWN-0010", fmt.Sprintf("closure cannot capture arena-bound variable %q", name), lam.Span)
				continue
			}
			if vs.typ != nil && !types.Implements(vs.typ, types.IfaceCopy) {
				if c.hasActiveBorrow(sym) {
					c.err("ELEN-OWN-0004", fmt.Sprintf("cannot move borrowed value %q into closure", name), lam.Span)
					continue
				}
				vs.status = StateMoved
				vs.movedSpan = lam.Span
			}
		}
	}
	c.out.CapturedVars[lam] = captured
	c.checkLambdaLocksAcrossAwait(lam.Body, nil)
}
