// Package ownership implements Elenktis 1.0 static memory ownership,
// borrowing, lifetime provenance, async capture/lock safety, arena escape
// prevention, and deterministic LIFO cleanup planning.
package ownership

import (
	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/types"
)

// OwnerStatus tracks the static ownership state of a variable or parameter.
type OwnerStatus uint8

const (
	StateOwned OwnerStatus = iota
	StateMoved
	StateArenaBound // value tied to a scoped Arena that cannot escape
)

// BorrowKind distinguishes shared (&) and mutable (&mut) borrows.
type BorrowKind uint8

const (
	BorrowShared BorrowKind = iota
	BorrowMut
)

// RefOrigin identifies the provenance of a reference value (&T / &mut T).
type RefOrigin struct {
	Owner      *resolver.Symbol
	ScopeDepth int
	FromParam  bool
	FromArena  bool
	Mutable    bool
}

// ActiveBorrow records an active borrow holding a lock on an owner binding.
type ActiveBorrow struct {
	Holder     *resolver.Symbol // non-nil when bound to a named local let/var
	Owner      *resolver.Symbol
	Kind       BorrowKind
	ScopeDepth int
	Span       source.Span
}

// LockHold records an active Mutex/RwLock lock acquisition in the current scope.
type LockHold struct {
	Target     *resolver.Symbol
	Holder     *resolver.Symbol
	ScopeDepth int
	Span       source.Span
}

// CleanupKind distinguishes LIFO defer execution from owned local drops.
type CleanupKind uint8

const (
	CleanupDefer CleanupKind = iota
	CleanupDrop
)

// CleanupAction represents one deterministic cleanup step at block exit.
type CleanupAction struct {
	Kind   CleanupKind
	Symbol *resolver.Symbol
	Defer  *ast.DeferStmt
}

// BlockCleanupPlan records exact LIFO cleanup order emitted for Stage 6 MIR lowering.
type BlockCleanupPlan struct {
	Block   *ast.BlockStmt
	Actions []CleanupAction
}

// OwnershipProgram is the Stage 5 compiler output consumed by Stage 6 IR/MIR lowering.
type OwnershipProgram struct {
	Typed        *types.TypedProgram
	MovedNodes   map[ast.Node]bool
	BlockCleanup map[*ast.BlockStmt]*BlockCleanupPlan
	CapturedVars map[ast.Node][]*resolver.Symbol
}

type varState struct {
	sym        *resolver.Symbol
	typ        types.Type
	status     OwnerStatus
	scopeDepth int
	arenaBound bool
	isParam    bool
	movedSpan  source.Span
	refOrigin  *RefOrigin // populated when typ is *types.RefType
}

type checker struct {
	typed *types.TypedProgram
	out   *OwnershipProgram
	diags *source.DiagnosticBag

	curMod   string
	curScope *resolver.Scope
	curAsync bool

	scopeDepth int
	loopDepth  int
	inDefer    bool

	vars        map[*resolver.Symbol]*varState
	blockLocals [][]*resolver.Symbol
	blockDefers [][]*ast.DeferStmt
	deferPins   []map[*resolver.Symbol]source.Span
	borrows     []*ActiveBorrow
	locks       []*LockHold
	globals     map[*resolver.Symbol]bool
	arenaVars   map[*resolver.Symbol]bool
}

// Check executes Stage 5 ownership, borrowing, lifetime, async, arena, and
// deterministic LIFO cleanup verification across the typed program.
func Check(typed *types.TypedProgram, bag *source.DiagnosticBag) *OwnershipProgram {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	out := &OwnershipProgram{
		Typed:        typed,
		MovedNodes:   make(map[ast.Node]bool),
		BlockCleanup: make(map[*ast.BlockStmt]*BlockCleanupPlan),
		CapturedVars: make(map[ast.Node][]*resolver.Symbol),
	}
	if typed == nil || typed.Resolved == nil {
		return out
	}

	c := &checker{
		typed:     typed,
		out:       out,
		diags:     bag,
		vars:      make(map[*resolver.Symbol]*varState),
		globals:   make(map[*resolver.Symbol]bool),
		arenaVars: make(map[*resolver.Symbol]bool),
	}

	// Index module globals so arena/borrow escapes into globals can be caught.
	for _, modName := range typed.Resolved.TopoOrder {
		rm := typed.Resolved.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		for _, pu := range rm.Unit.Files {
			for _, d := range pu.AST.Decls {
				if gd, ok := d.(*ast.GlobalDecl); ok && gd != nil {
					if sym := typed.Resolved.Resolutions[gd]; sym != nil {
						c.globals[sym] = true
					}
				}
			}
		}
	}

	for _, modName := range typed.Resolved.TopoOrder {
		rm := typed.Resolved.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		c.curMod = modName
		for _, pu := range rm.Unit.Files {
			c.curScope = typed.Resolved.FileScopes[pu.AST]
			for _, d := range pu.AST.Decls {
				c.checkDecl(d)
			}
		}
	}

	return out
}

func (c *checker) err(code, msg string, span source.Span) {
	c.diags.Add(source.NewDiagnostic(code, source.SeverityError, msg, span))
}

func (c *checker) checkDecl(d ast.Decl) {
	switch decl := d.(type) {
	case *ast.FuncDecl:
		if decl == nil || decl.Body == nil {
			return
		}
		c.checkFunc(decl)
	case *ast.GlobalDecl:
		if decl == nil || decl.Value == nil {
			return
		}
		// Ensure global initializers cannot capture local stack borrows or arenas.
		c.scopeDepth = 0
		_ = c.evalExpr(decl.Value, false)
		c.releaseScope(0)
	case *ast.ProxyDecl:
		if decl == nil {
			return
		}
		for _, req := range decl.Requests {
			if req != nil && req.Authorize != nil && req.Authorize.Body != nil {
				c.scopeDepth = 1
				c.checkBlock(req.Authorize.Body)
				c.scopeDepth = 0
			}
		}
	}
}

func (c *checker) checkFunc(decl *ast.FuncDecl) {
	prevVars := c.vars
	prevLocals := c.blockLocals
	prevDefers := c.blockDefers
	prevPins := c.deferPins
	prevBorrows := c.borrows
	prevLocks := c.locks
	prevAsync := c.curAsync
	prevDepth := c.scopeDepth
	prevLoop := c.loopDepth

	c.vars = make(map[*resolver.Symbol]*varState)
	c.blockLocals = nil
	c.blockDefers = nil
	c.deferPins = nil
	c.borrows = nil
	c.locks = nil
	c.curAsync = decl.Async
	c.scopeDepth = 1
	c.loopDepth = 0

	sig := c.typed.FuncSigs[decl]
	fnScope := resolver.NewScope(c.curScope, resolver.ScopeFunc, c.curMod)
	c.blockLocals = append(c.blockLocals, nil)
	c.blockDefers = append(c.blockDefers, nil)
	c.deferPins = append(c.deferPins, make(map[*resolver.Symbol]source.Span))

	for i, p := range decl.Params {
		var pt types.Type = types.TypInvalid
		if sig != nil && i < len(sig.Params) {
			pt = sig.Params[i]
		}
		sym := &resolver.Symbol{
			Name:   p.Name,
			Kind:   resolver.SymParam,
			Module: c.curMod,
			Span:   p.Span,
		}
		_, _ = fnScope.Define(sym)
		isArena := isArenaType(pt)
		var orig *RefOrigin
		if rt, ok := pt.(*types.RefType); ok {
			orig = &RefOrigin{
				Owner:      sym,
				ScopeDepth: 0, // outlives function body
				FromParam:  true,
				FromArena:  isArena,
				Mutable:    rt.Mutable,
			}
		}
		c.vars[sym] = &varState{
			sym:        sym,
			typ:        pt,
			status:     StateOwned,
			scopeDepth: 1,
			arenaBound: isArena,
			isParam:    true,
			refOrigin:  orig,
		}
		if isArena {
			c.arenaVars[sym] = true
		}
	}

	c.checkBlockWithScope(decl.Body, fnScope)
	c.releaseScope(c.scopeDepth)
	c.popBlockFrame()

	c.vars = prevVars
	c.blockLocals = prevLocals
	c.blockDefers = prevDefers
	c.deferPins = prevPins
	c.borrows = prevBorrows
	c.locks = prevLocks
	c.curAsync = prevAsync
	c.scopeDepth = prevDepth
	c.loopDepth = prevLoop
}
