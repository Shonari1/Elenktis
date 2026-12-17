package hir

import (
	"elenktis/compiler/ast"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

type lowerer struct {
	own    *ownership.OwnershipProgram
	typed  *types.TypedProgram
	res    *resolver.ResolvedProgram
	diags  *source.DiagnosticBag
	out    *Program
	curMod string
	scopes []map[string]*resolver.Symbol
	byDecl map[ast.Node]*resolver.Symbol
}

// Lower transforms a validated Stage 5 OwnershipProgram into typed HIR.
func Lower(own *ownership.OwnershipProgram, bag *source.DiagnosticBag) *Program {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	out := &Program{
		Ownership:   own,
		ModuleIndex: make(map[string]*Module),
		Functions:   make(map[*resolver.Symbol]*Function),
		Globals:     make(map[*resolver.Symbol]*Global),
		Consts:      make(map[*resolver.Symbol]*Const),
	}
	if own == nil || own.Typed == nil || own.Typed.Resolved == nil {
		return out
	}

	l := &lowerer{
		own:    own,
		typed:  own.Typed,
		res:    own.Typed.Resolved,
		diags:  bag,
		out:    out,
		byDecl: make(map[ast.Node]*resolver.Symbol),
	}

	for _, modName := range l.res.TopoOrder {
		rm := l.res.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		l.curMod = modName
		mod := &Module{Name: modName}
		for _, pu := range rm.Unit.Files {
			if pu.AST == nil {
				continue
			}
			for _, d := range pu.AST.Decls {
				l.lowerDecl(d, mod)
			}
		}
		out.Modules = append(out.Modules, mod)
		out.ModuleIndex[modName] = mod
	}

	for _, d := range out.Verify() {
		bag.Add(d)
	}
	return out
}

func (l *lowerer) pushScope() {
	l.scopes = append(l.scopes, make(map[string]*resolver.Symbol))
}

func (l *lowerer) popScope() {
	if len(l.scopes) > 0 {
		l.scopes = l.scopes[:len(l.scopes)-1]
	}
}

func (l *lowerer) bindLocal(name string, sym *resolver.Symbol) {
	if len(l.scopes) > 0 && sym != nil {
		l.scopes[len(l.scopes)-1][name] = sym
	}
}

func (l *lowerer) lookupLocal(name string) *resolver.Symbol {
	for i := len(l.scopes) - 1; i >= 0; i-- {
		if sym, ok := l.scopes[i][name]; ok {
			return sym
		}
	}
	return nil
}

func (l *lowerer) canonicalSym(sym *resolver.Symbol, name string) *resolver.Symbol {
	if sym != nil && sym.Decl != nil {
		if mapped, ok := l.byDecl[sym.Decl]; ok {
			return mapped
		}
	}
	if local := l.lookupLocal(name); local != nil {
		return local
	}
	return sym
}

func (l *lowerer) nodeType(n ast.Node) types.Type {
	if t, ok := l.typed.NodeTypes[n]; ok && t != nil {
		return t
	}
	return types.TypError
}

func (l *lowerer) lowerDecl(d ast.Decl, mod *Module) {
	switch decl := d.(type) {
	case *ast.TypeDecl:
		if decl == nil {
			return
		}
		mod.Types = append(mod.Types, &TypeDef{
			Name:   decl.Name,
			Module: l.curMod,
			Pub:    decl.Pub,
			Type:   l.typed.TypeDefs[decl],
			Span:   decl.Span,
		})
	case *ast.ConstDecl:
		if decl == nil {
			return
		}
		sym := l.res.Resolutions[decl]
		c := &Const{
			Symbol: sym,
			Module: l.curMod,
			Name:   decl.Name,
			Pub:    decl.Pub,
			Type:   l.typed.ConstTypes[decl],
			Init:   l.lowerExpr(decl.Value),
			Span:   decl.Span,
		}
		mod.Consts = append(mod.Consts, c)
		if sym != nil {
			l.out.Consts[sym] = c
		}
	case *ast.GlobalDecl:
		if decl == nil {
			return
		}
		sym := l.res.Resolutions[decl]
		g := &Global{
			Symbol:  sym,
			Module:  l.curMod,
			Name:    decl.Name,
			Pub:     decl.Pub,
			Mutable: decl.Mutable,
			Type:    l.typed.GlobalTypes[decl],
			Init:    l.lowerExpr(decl.Value),
			Span:    decl.Span,
		}
		mod.Globals = append(mod.Globals, g)
		if sym != nil {
			l.out.Globals[sym] = g
		}
	case *ast.FuncDecl:
		if decl == nil {
			return
		}
		sym := l.res.Resolutions[decl]
		sig := l.typed.FuncSigs[decl]
		l.pushScope()
		params := make([]Param, len(decl.Params))
		for i, p := range decl.Params {
			var pt types.Type = types.TypInvalid
			if sig != nil && i < len(sig.Params) {
				pt = sig.Params[i]
			}
			psym := &resolver.Symbol{
				Name:   p.Name,
				Kind:   resolver.SymParam,
				Module: l.curMod,
				Span:   p.Span,
			}
			l.bindLocal(p.Name, psym)
			params[i] = Param{Symbol: psym, Name: p.Name, Type: pt, Span: p.Span}
		}
		ret := types.Type(types.TypUnit)
		var tps []*types.TypeParam
		if sig != nil {
			ret = sig.Return
			tps = sig.TypeParams
		}
		fn := &Function{
			Symbol:     sym,
			Module:     l.curMod,
			Name:       decl.Name,
			Pub:        decl.Pub,
			Async:      decl.Async,
			TypeParams: tps,
			Params:     params,
			ReturnType: ret,
			Body:       l.lowerBlock(decl.Body),
			Span:       decl.Span,
		}
		l.popScope()
		mod.Functions = append(mod.Functions, fn)
		if sym != nil {
			l.out.Functions[sym] = fn
		}
	case *ast.BackendDecl:
		if decl != nil {
			mod.Backends = append(mod.Backends, decl)
		}
	case *ast.ProxyDecl:
		if decl != nil {
			mod.Proxies = append(mod.Proxies, decl)
		}
	}
}

func (l *lowerer) lowerBlock(blk *ast.BlockStmt) *Block {
	if blk == nil {
		return nil
	}
	l.pushScope()
	out := &Block{
		SourceAST: blk,
		Span:      blk.Span,
	}
	for _, st := range blk.Stmts {
		if hs := l.lowerStmt(st); hs != nil {
			out.Stmts = append(out.Stmts, hs)
		}
	}
	if plan := l.own.BlockCleanup[blk]; plan != nil {
		for _, act := range plan.Actions {
			switch act.Kind {
			case ownership.CleanupDefer:
				if act.Defer != nil && act.Defer.Expr != nil {
					out.Defers = append(out.Defers, l.lowerExpr(act.Defer.Expr))
				}
			case ownership.CleanupDrop:
				if act.Symbol != nil {
					sym := l.canonicalSym(act.Symbol, act.Symbol.Name)
					out.CleanupSyms = append(out.CleanupSyms, sym)
				}
			}
		}
	}
	l.popScope()
	return out
}

func (l *lowerer) lowerStmt(st ast.Stmt) Stmt {
	if st == nil {
		return nil
	}
	switch s := st.(type) {
	case *ast.BlockStmt:
		b := l.lowerBlock(s)
		if b == nil {
			return nil
		}
		return &IfStmt{
			Cond: &LiteralExpr{TokenKind: token.KwTrue, Raw: "true", Type: types.TypBool, Span: s.Span},
			Then: b,
			Span: s.Span,
		}
	case *ast.LetStmt:
		init := l.lowerExpr(s.Value)
		sym := l.res.Resolutions[s]
		if sym == nil {
			sym = &resolver.Symbol{Name: s.Name, Kind: resolver.SymVar, Module: l.curMod, Span: s.Span, Decl: s}
		}
		l.byDecl[s] = sym
		l.bindLocal(s.Name, sym)
		return &LetStmt{Symbol: sym, Name: s.Name, Mutable: false, Type: l.nodeType(s), Init: init, Span: s.Span}
	case *ast.VarStmt:
		init := l.lowerExpr(s.Value)
		sym := l.res.Resolutions[s]
		if sym == nil {
			sym = &resolver.Symbol{Name: s.Name, Kind: resolver.SymVar, Mutable: true, Module: l.curMod, Span: s.Span, Decl: s}
		}
		l.byDecl[s] = sym
		l.bindLocal(s.Name, sym)
		return &LetStmt{Symbol: sym, Name: s.Name, Mutable: true, Type: l.nodeType(s), Init: init, Span: s.Span}
	case *ast.AssignStmt:
		return &AssignStmt{Target: l.lowerExpr(s.Target), Op: s.Op, Value: l.lowerExpr(s.Value), Span: s.Span}
	case *ast.ExprStmt:
		return &ExprStmt{Expr: l.lowerExpr(s.Expr), Span: s.Span}
	case *ast.ReturnStmt:
		var val Expr
		if s.Value != nil {
			val = l.lowerExpr(s.Value)
		}
		return &ReturnStmt{Value: val, Span: s.Span}
	case *ast.IfStmt:
		var elseBlk *Block
		if b, ok := s.Else.(*ast.BlockStmt); ok {
			elseBlk = l.lowerBlock(b)
		} else if s.Else != nil {
			nested := l.lowerStmt(s.Else)
			elseBlk = &Block{Stmts: []Stmt{nested}, Span: s.Else.NodeSpan()}
		}
		return &IfStmt{Cond: l.lowerExpr(s.Cond), Then: l.lowerBlock(s.Then), Else: elseBlk, Span: s.Span}
	case *ast.WhileStmt:
		return &WhileStmt{Cond: l.lowerExpr(s.Cond), Body: l.lowerBlock(s.Body), Span: s.Span}
	case *ast.ForStmt:
		iter := l.lowerExpr(s.Iterable)
		l.pushScope()
		sym := &resolver.Symbol{Name: s.Var, Kind: resolver.SymVar, Module: l.curMod, Span: s.Span, Decl: s}
		l.byDecl[s] = sym
		l.bindLocal(s.Var, sym)
		var elemT types.Type = types.TypInvalid
		if gt, ok := iter.ExprType().(*types.GenericType); ok && len(gt.Args) > 0 {
			elemT = gt.Args[0]
		} else if iter.ExprType().Kind() == types.KindBytes {
			elemT = types.TypU8
		}
		body := l.lowerBlock(s.Body)
		l.popScope()
		return &ForStmt{VarSym: sym, VarName: s.Var, VarType: elemT, Iterable: iter, Body: body, Span: s.Span}
	case *ast.MatchStmt:
		subj := l.lowerExpr(s.Subject)
		arms := make([]MatchArm, len(s.Arms))
		for i, a := range s.Arms {
			arms[i] = l.lowerMatchArm(a, subj.ExprType())
		}
		return &MatchStmt{Subject: subj, Arms: arms, Span: s.Span}
	case *ast.BreakStmt:
		return &BreakStmt{Span: s.Span}
	case *ast.ContinueStmt:
		return &ContinueStmt{Span: s.Span}
	case *ast.DeferStmt:
		return &DeferStmt{Expr: l.lowerExpr(s.Expr), Span: s.Span}
	}
	return nil
}

func (l *lowerer) lowerMatchArm(a ast.MatchArm, subjT types.Type) MatchArm {
	l.pushScope()
	var bound *resolver.Symbol
	var variant string
	if a.Pattern != nil {
		switch a.Pattern.PatternKind {
		case ast.PatternIdent:
			if a.Pattern.Name != nil && len(a.Pattern.Name.Parts) == 1 {
				name := a.Pattern.Name.Parts[0]
				if resSym := l.res.Resolutions[a.Pattern]; resSym == nil {
					bound = &resolver.Symbol{Name: name, Kind: resolver.SymVar, Module: l.curMod, Span: a.Pattern.Span}
					l.bindLocal(name, bound)
				} else {
					variant = name
				}
			}
		case ast.PatternQualified:
			if a.Pattern.Name != nil && len(a.Pattern.Name.Parts) > 0 {
				variant = a.Pattern.Name.Parts[len(a.Pattern.Name.Parts)-1]
			}
		}
	}
	var guard Expr
	if a.Guard != nil {
		guard = l.lowerExpr(a.Guard)
	}
	var blk *Block
	var expr Expr
	if a.Block != nil {
		blk = l.lowerBlock(a.Block)
	} else if a.Expr != nil {
		expr = l.lowerExpr(a.Expr)
	}
	l.popScope()
	return MatchArm{
		Pattern:     a.Pattern,
		BoundSym:    bound,
		BoundType:   subjT,
		VariantName: variant,
		Guard:       guard,
		Block:       blk,
		Expr:        expr,
		Span:        a.Span,
	}
}
