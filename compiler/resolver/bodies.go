package resolver

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

func (c *resolverCtx) resolveBlock(blk *ast.BlockStmt, parent *Scope) {
	if blk == nil {
		return
	}
	bScope := NewScope(parent, ScopeBlock, c.curMod.Name)
	for _, st := range blk.Stmts {
		c.resolveStmt(st, bScope)
	}
}

func (c *resolverCtx) resolveStmt(st ast.Stmt, scope *Scope) {
	if st == nil {
		return
	}
	switch s := st.(type) {
	case *ast.BlockStmt:
		c.resolveBlock(s, scope)
	case *ast.LetStmt:
		if s.Type != nil {
			c.resolveTypeExpr(s.Type, scope)
		}
		c.resolveExpr(s.Value, scope)
		sym := &Symbol{
			Name:     s.Name,
			Kind:     SymVar,
			Mutable:  false,
			Module:   c.curMod.Name,
			Span:     s.Span,
			Decl:     s,
			TypeExpr: s.Type,
		}
		c.bindLocal(scope, sym)
	case *ast.VarStmt:
		if s.Type != nil {
			c.resolveTypeExpr(s.Type, scope)
		}
		c.resolveExpr(s.Value, scope)
		sym := &Symbol{
			Name:     s.Name,
			Kind:     SymVar,
			Mutable:  true,
			Module:   c.curMod.Name,
			Span:     s.Span,
			Decl:     s,
			TypeExpr: s.Type,
		}
		c.bindLocal(scope, sym)
	case *ast.AssignStmt:
		c.resolveExpr(s.Target, scope)
		c.resolveExpr(s.Value, scope)
	case *ast.ExprStmt:
		c.resolveExpr(s.Expr, scope)
	case *ast.ReturnStmt:
		if s.Value != nil {
			c.resolveExpr(s.Value, scope)
		}
	case *ast.IfStmt:
		c.resolveExpr(s.Cond, scope)
		c.resolveBlock(s.Then, scope)
		if s.Else != nil {
			c.resolveStmt(s.Else, scope)
		}
	case *ast.WhileStmt:
		c.resolveExpr(s.Cond, scope)
		c.resolveBlock(s.Body, scope)
	case *ast.ForStmt:
		c.resolveExpr(s.Iterable, scope)
		loopScope := NewScope(scope, ScopeBlock, c.curMod.Name)
		_, _ = loopScope.Define(&Symbol{
			Name:   s.Var,
			Kind:   SymVar,
			Module: c.curMod.Name,
			Span:   s.Span,
			Decl:   s,
		})
		if s.Body != nil {
			for _, inner := range s.Body.Stmts {
				c.resolveStmt(inner, loopScope)
			}
		}
	case *ast.MatchStmt:
		c.resolveExpr(s.Subject, scope)
		for _, arm := range s.Arms {
			c.resolveMatchArm(arm, scope)
		}
	case *ast.DeferStmt:
		c.resolveExpr(s.Expr, scope)
	}
}

func (c *resolverCtx) bindLocal(scope *Scope, sym *Symbol) {
	if prev, ok := scope.Define(sym); !ok {
		c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
			fmt.Sprintf("duplicate local binding %q in the same block", sym.Name), sym.Span).
			WithNote(source.DiagnosticNote{
				Message:     "previous binding declared here",
				File:        prev.Span.File,
				StartLine:   prev.Span.Start.Line,
				StartColumn: prev.Span.Start.Column,
			}))
		return
	}
	c.prog.Resolutions[sym.Decl] = sym
}

func (c *resolverCtx) resolveMatchArm(arm ast.MatchArm, parent *Scope) {
	armScope := NewScope(parent, ScopeBlock, c.curMod.Name)
	c.resolvePattern(arm.Pattern, armScope)
	if arm.Guard != nil {
		c.resolveExpr(arm.Guard, armScope)
	}
	if arm.Block != nil {
		c.resolveBlock(arm.Block, armScope)
	}
	if arm.Expr != nil {
		c.resolveExpr(arm.Expr, armScope)
	}
}

func (c *resolverCtx) resolvePattern(pat *ast.Pattern, scope *Scope) {
	if pat == nil {
		return
	}
	switch pat.PatternKind {
	case ast.PatternWildcard, ast.PatternLiteral:
		return
	case ast.PatternIdent:
		if pat.Name != nil && len(pat.Name.Parts) == 1 {
			name := pat.Name.Parts[0]
			if existing, ok := scope.Lookup(name); ok && (existing.Kind == SymConst || existing.Kind == SymEnumVariant || existing.Kind == SymBuiltinValue) {
				c.prog.Resolutions[pat] = existing
				return
			}
			_, _ = scope.Define(&Symbol{
				Name:   name,
				Kind:   SymVar,
				Module: c.curMod.Name,
				Span:   pat.Span,
			})
		}
	case ast.PatternQualified:
		if pat.Name != nil {
			if sym := c.resolveQualifiedSymbol(*pat.Name, scope, true); sym != nil {
				c.prog.Resolutions[pat] = sym
			}
		}
	case ast.PatternOr:
		for _, alt := range pat.Alternatives {
			c.resolvePattern(alt, scope)
		}
	}
}

func (c *resolverCtx) resolveExpr(expr ast.Expr, scope *Scope) *Symbol {
	if expr == nil {
		return nil
	}
	switch e := expr.(type) {
	case *ast.LiteralExpr:
		return nil
	case *ast.IdentExpr:
		sym, ok := scope.Lookup(e.Name)
		if !ok {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
				fmt.Sprintf("undefined identifier %q", e.Name), e.Span))
			return nil
		}
		if sym.Kind == SymModule && len(e.Name) > 0 {
			c.prog.Resolutions[e] = sym
			return sym
		}
		c.prog.Resolutions[e] = sym
		return sym
	case *ast.BinaryExpr:
		c.resolveExpr(e.Left, scope)
		c.resolveExpr(e.Right, scope)
		return nil
	case *ast.UnaryExpr:
		c.resolveExpr(e.Operand, scope)
		return nil
	case *ast.CallExpr:
		c.resolveExpr(e.Callee, scope)
		for _, arg := range e.Args {
			c.resolveExpr(arg, scope)
		}
		return nil
	case *ast.MemberExpr:
		objSym := c.resolveExpr(e.Object, scope)
		if objSym != nil && objSym.Kind == SymModule {
			sym, found := objSym.AllMember[e.Member]
			if !found {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
					fmt.Sprintf("undefined symbol %q in module %q", e.Member, objSym.Module), e.Span))
				return nil
			}
			if !sym.Pub && sym.Module != c.curMod.Name {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0006", source.SeverityError,
					fmt.Sprintf("cannot access private %s %q in module %q", sym.Kind, e.Member, objSym.Module), e.Span))
				return nil
			}
			c.prog.Resolutions[e] = sym
			return sym
		}
		if objSym != nil && objSym.Kind == SymEnum {
			v, found := objSym.Variants[e.Member]
			if !found {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0007", source.SeverityError,
					fmt.Sprintf("undefined variant %q on enum %q", e.Member, objSym.Name), e.Span))
				return nil
			}
			c.prog.Resolutions[e] = v
			return v
		}
		// Instance field/method member access is type-resolved in Stage 4.
		return nil
	case *ast.IndexExpr:
		c.resolveExpr(e.Target, scope)
		c.resolveExpr(e.Index, scope)
		return nil
	case *ast.TryExpr:
		c.resolveExpr(e.Expr, scope)
		return nil
	case *ast.ParenExpr:
		return c.resolveExpr(e.Inner, scope)
	case *ast.ArrayLiteralExpr:
		for _, el := range e.Elements {
			c.resolveExpr(el, scope)
		}
		return nil
	case *ast.MapLiteralExpr:
		for _, entry := range e.Entries {
			c.resolveExpr(entry.Key, scope)
			c.resolveExpr(entry.Value, scope)
		}
		return nil
	case *ast.StructLiteralExpr:
		sym := c.resolveQualifiedSymbol(e.TypeName, scope, true)
		if sym != nil {
			if sym.Kind != SymStruct {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0008", source.SeverityError,
					fmt.Sprintf("%q is a %s, not a struct", sym.Name, sym.Kind), e.TypeName.Span))
			} else {
				c.prog.Resolutions[e] = sym
			}
		}
		for _, f := range e.Fields {
			if sym != nil && sym.Kind == SymStruct {
				if fieldSym, ok := sym.Fields[f.Name]; ok && !fieldSym.Pub && sym.Module != c.curMod.Name {
					c.diags.Add(source.NewDiagnostic("ELEN-RES-0006", source.SeverityError,
						fmt.Sprintf("cannot initialize private field %q of struct %q in module %q", f.Name, sym.Name, sym.Module), f.Span))
				}
			}
			c.resolveExpr(f.Value, scope)
		}
		return sym
	case *ast.LambdaExpr:
		lamScope := NewScope(scope, ScopeFunc, c.curMod.Name)
		for _, param := range e.Params {
			c.resolveTypeExpr(param.Type, scope)
			sym := &Symbol{
				Name:     param.Name,
				Kind:     SymParam,
				Module:   c.curMod.Name,
				Span:     param.Span,
				TypeExpr: param.Type,
			}
			if prev, ok := lamScope.Define(sym); !ok {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
					fmt.Sprintf("duplicate lambda parameter %q", param.Name), param.Span).
					WithNote(source.DiagnosticNote{
						Message:     "previous parameter declared here",
						File:        prev.Span.File,
						StartLine:   prev.Span.Start.Line,
						StartColumn: prev.Span.Start.Column,
					}))
			}
		}
		if e.ReturnType != nil {
			c.resolveTypeExpr(e.ReturnType, scope)
		}
		c.resolveBlock(e.Body, lamScope)
		return nil
	case *ast.AwaitExpr:
		c.resolveExpr(e.Expr, scope)
		return nil
	case *ast.MatchExpr:
		c.resolveExpr(e.Subject, scope)
		for _, arm := range e.Arms {
			c.resolveMatchArm(arm, scope)
		}
		return nil
	}
	return nil
}
