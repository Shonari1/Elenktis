package semantic

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (v *validator) validateBlock(blk *ast.BlockStmt) {
	if blk == nil {
		return
	}
	for _, st := range blk.Stmts {
		v.validateStmt(st)
	}
}

func (v *validator) validateStmt(st ast.Stmt) {
	if st == nil {
		return
	}
	switch s := st.(type) {
	case *ast.BlockStmt:
		v.validateBlock(s)
	case *ast.LetStmt:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"authorize policy blocks must be pure expressions without local bindings", s.Span))
		}
		v.validateExpr(s.Value)
	case *ast.VarStmt:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"authorize policy blocks cannot declare mutable variables", s.Span))
		}
		v.validateExpr(s.Value)
	case *ast.AssignStmt:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"authorize policy blocks cannot perform assignments", s.Span))
		}
		v.validateAssignable(s.Target)
		v.validateExpr(s.Value)
	case *ast.ExprStmt:
		v.validateExpr(s.Expr)
	case *ast.ReturnStmt:
		if !v.inFunc {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0010", source.SeverityError,
				"'return' is only valid inside a function or lambda", s.Span))
		}
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"'return' is not permitted inside authorize policy blocks", s.Span))
		}
		v.validateExpr(s.Value)
	case *ast.IfStmt:
		v.validateExpr(s.Cond)
		v.validateBlock(s.Then)
		if s.Else != nil {
			v.validateStmt(s.Else)
		}
	case *ast.WhileStmt:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"loops are not permitted inside authorize policy blocks", s.Span))
		}
		v.validateExpr(s.Cond)
		v.loopDepth++
		v.validateBlock(s.Body)
		v.loopDepth--
	case *ast.ForStmt:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"loops are not permitted inside authorize policy blocks", s.Span))
		}
		v.validateExpr(s.Iterable)
		v.loopDepth++
		v.validateBlock(s.Body)
		v.loopDepth--
	case *ast.MatchStmt:
		v.validateExpr(s.Subject)
		for _, arm := range s.Arms {
			v.validateExpr(arm.Guard)
			v.validateBlock(arm.Block)
			v.validateExpr(arm.Expr)
		}
	case *ast.BreakStmt:
		if v.loopDepth == 0 {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0001", source.SeverityError,
				"'break' statement outside of a loop", s.Span))
		}
	case *ast.ContinueStmt:
		if v.loopDepth == 0 {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0001", source.SeverityError,
				"'continue' statement outside of a loop", s.Span))
		}
	case *ast.DeferStmt:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"'defer' is not permitted inside authorize policy blocks", s.Span))
		}
		v.validateExpr(s.Expr)
	}
}

func (v *validator) validateAssignable(target ast.Expr) {
	if target == nil {
		return
	}
	switch t := target.(type) {
	case *ast.IdentExpr:
		sym, ok := v.prog.Resolutions[t]
		if !ok || sym == nil {
			return // undefined symbol already diagnosed by resolver
		}
		if sym.Kind == resolver.SymConst {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0003", source.SeverityError,
				fmt.Sprintf("cannot assign to constant %q", t.Name), t.Span))
			return
		}
		if (sym.Kind == resolver.SymVar || sym.Kind == resolver.SymGlobal) && !sym.Mutable {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0003", source.SeverityError,
				fmt.Sprintf("cannot assign to immutable binding %q (declare with 'var' to mutate)", t.Name), t.Span))
			return
		}
		if sym.Kind == resolver.SymParam {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0003", source.SeverityError,
				fmt.Sprintf("cannot reassign parameter %q", t.Name), t.Span))
			return
		}
		if sym.Kind != resolver.SymVar && sym.Kind != resolver.SymGlobal {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0004", source.SeverityError,
				fmt.Sprintf("cannot assign to %s %q", sym.Kind, t.Name), t.Span))
			return
		}
	case *ast.UnaryExpr:
		if t.Op != token.Star {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0004", source.SeverityError,
				"invalid assignment target", t.Span))
		}
	case *ast.MemberExpr:
		// Field mutability/ownership checked in Stage 4/5 once receiver type is known.
	case *ast.IndexExpr:
		// Element mutability/bounds checked in Stage 4/5.
	default:
		v.diags.Add(source.NewDiagnostic("ELEN-SEM-0004", source.SeverityError,
			"invalid assignment target; expected variable, field, index, or dereference", target.NodeSpan()))
	}
}

func (v *validator) validateExpr(expr ast.Expr) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		v.validateExpr(e.Left)
		v.validateExpr(e.Right)
	case *ast.UnaryExpr:
		v.validateExpr(e.Operand)
	case *ast.CallExpr:
		if v.inAuth && !isPureAuthorizeCall(e.Callee) {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"authorize policy blocks only permit pure deterministic predicates and safe membership checks", e.Span))
		}
		v.validateExpr(e.Callee)
		spawnArg := isSpawnCallee(e.Callee)
		for i, arg := range e.Args {
			if spawnArg && i == 0 {
				if lam, ok := arg.(*ast.LambdaExpr); ok {
					v.validateLambda(lam, true)
					continue
				}
			}
			v.validateExpr(arg)
		}
	case *ast.MemberExpr:
		v.validateExpr(e.Object)
	case *ast.IndexExpr:
		v.validateExpr(e.Target)
		v.validateExpr(e.Index)
	case *ast.TryExpr:
		v.validateExpr(e.Expr)
	case *ast.ParenExpr:
		v.validateExpr(e.Inner)
	case *ast.ArrayLiteralExpr:
		for _, el := range e.Elements {
			v.validateExpr(el)
		}
	case *ast.MapLiteralExpr:
		for _, entry := range e.Entries {
			v.validateExpr(entry.Key)
			v.validateExpr(entry.Value)
		}
	case *ast.StructLiteralExpr:
		v.validateStructLiteral(e)
	case *ast.LambdaExpr:
		v.validateLambda(e, false)
	case *ast.AwaitExpr:
		if v.inAuth {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0012", source.SeverityError,
				"'await' is not permitted inside authorize policy blocks", e.Span))
		} else if !v.inAsync {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0002", source.SeverityError,
				"'await' can only be used inside an 'async fn'", e.Span))
		}
		v.validateExpr(e.Expr)
	case *ast.MatchExpr:
		v.validateExpr(e.Subject)
		for _, arm := range e.Arms {
			v.validateExpr(arm.Guard)
			v.validateBlock(arm.Block)
			v.validateExpr(arm.Expr)
		}
	}
}

func isPureAuthorizeCall(callee ast.Expr) bool {
	if id, ok := callee.(*ast.IdentExpr); ok {
		return id.Name == "length"
	}
	if mem, ok := callee.(*ast.MemberExpr); ok {
		switch mem.Member {
		case "has_role", "has_scope", "contains", "starts_with", "ends_with", "len", "length", "is_empty", "to_string", "trim":
			return true
		}
	}
	return false
}

func (v *validator) validateStructLiteral(e *ast.StructLiteralExpr) {
	sym, ok := v.prog.Resolutions[e]
	seen := make(map[string]source.Span, len(e.Fields))
	for _, f := range e.Fields {
		if prev, dup := seen[f.Name]; dup {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0006", source.SeverityError,
				fmt.Sprintf("duplicate field %q in struct literal", f.Name), f.Span).
				WithNote(source.DiagnosticNote{
					Message:     "previous initializer here",
					File:        prev.File,
					StartLine:   prev.Start.Line,
					StartColumn: prev.Start.Column,
				}))
		} else {
			seen[f.Name] = f.Span
		}
		if ok && sym != nil && sym.Kind == resolver.SymStruct {
			if _, exists := sym.Fields[f.Name]; !exists {
				v.diags.Add(source.NewDiagnostic("ELEN-SEM-0007", source.SeverityError,
					fmt.Sprintf("unknown field %q on struct %q", f.Name, sym.Name), f.Span))
			}
		}
		v.validateExpr(f.Value)
	}
	if ok && sym != nil && sym.Kind == resolver.SymStruct {
		for fieldName := range sym.Fields {
			if _, provided := seen[fieldName]; !provided {
				v.diags.Add(source.NewDiagnostic("ELEN-SEM-0008", source.SeverityError,
					fmt.Sprintf("missing required field %q in literal for struct %q", fieldName, sym.Name), e.Span))
			}
		}
	}
	return
}

func (v *validator) validateLambda(e *ast.LambdaExpr, allowAsync bool) {
	prevAsync := v.inAsync
	prevFunc := v.inFunc
	prevLoop := v.loopDepth
	prevAuth := v.inAuth
	v.inAsync = allowAsync
	v.inFunc = true
	v.loopDepth = 0
	v.inAuth = false
	v.validateBlock(e.Body)
	if !isVoidReturn(e.ReturnType) && !alwaysReturnsBlock(e.Body) {
		v.diags.Add(source.NewDiagnostic("ELEN-SEM-0009", source.SeverityError,
			"lambda with return type may exit without returning a value", e.Span))
	}
	v.inAsync = prevAsync
	v.inFunc = prevFunc
	v.loopDepth = prevLoop
	v.inAuth = prevAuth
}

func isSpawnCallee(callee ast.Expr) bool {
	if id, ok := callee.(*ast.IdentExpr); ok && id.Name == "spawn" {
		return true
	}
	if mem, ok := callee.(*ast.MemberExpr); ok && mem.Member == "spawn" {
		return true
	}
	return false
}

func isVoidReturn(ret ast.TypeExpr) bool {
	if ret == nil {
		return true
	}
	if tup, ok := ret.(*ast.TupleType); ok && len(tup.Elements) == 0 {
		return true
	}
	return false
}

func alwaysReturnsBlock(blk *ast.BlockStmt) bool {
	if blk == nil {
		return false
	}
	for _, st := range blk.Stmts {
		if alwaysReturnsStmt(st) {
			return true
		}
	}
	return false
}

func alwaysReturnsStmt(st ast.Stmt) bool {
	if st == nil {
		return false
	}
	switch s := st.(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BlockStmt:
		return alwaysReturnsBlock(s)
	case *ast.IfStmt:
		return s.Else != nil && alwaysReturnsBlock(s.Then) && alwaysReturnsStmt(s.Else)
	case *ast.MatchStmt:
		if len(s.Arms) == 0 {
			return false
		}
		for _, arm := range s.Arms {
			if arm.Block == nil || !alwaysReturnsBlock(arm.Block) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
