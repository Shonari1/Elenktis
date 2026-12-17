package hir

import (
	"fmt"

	"elenktis/compiler/source"
	"elenktis/compiler/types"
)

// Verify checks HIR invariants (non-nil types, valid signatures, block integrity).
func (p *Program) Verify() []source.Diagnostic {
	var diags []source.Diagnostic
	addErr := func(code, msg string, span source.Span) {
		diags = append(diags, source.NewDiagnostic(code, source.SeverityError, msg, span))
	}
	if p == nil {
		addErr("ELEN-HIR-0001", "nil HIR program", source.Span{})
		return diags
	}
	for _, m := range p.Modules {
		if m.Name == "" {
			addErr("ELEN-HIR-0002", "HIR module has empty name", source.Span{})
		}
		for _, fn := range m.Functions {
			if fn.ReturnType == nil || fn.ReturnType.Kind() == types.KindInvalid {
				addErr("ELEN-HIR-0003", fmt.Sprintf("function %q has missing or invalid return type", fn.Name), fn.Span)
			}
			for _, prm := range fn.Params {
				if prm.Type == nil || prm.Type.Kind() == types.KindInvalid {
					addErr("ELEN-HIR-0003", fmt.Sprintf("parameter %q of %q has invalid type", prm.Name, fn.Name), prm.Span)
				}
			}
			if fn.Body != nil {
				verifyBlock(fn.Body, addErr)
			}
		}
	}
	return diags
}

func verifyBlock(blk *Block, addErr func(string, string, source.Span)) {
	for _, st := range blk.Stmts {
		switch s := st.(type) {
		case *LetStmt:
			if s.Type == nil || s.Type.Kind() == types.KindInvalid {
				addErr("ELEN-HIR-0004", fmt.Sprintf("local %q has invalid type", s.Name), s.Span)
			}
			verifyExpr(s.Init, addErr)
		case *AssignStmt:
			verifyExpr(s.Target, addErr)
			verifyExpr(s.Value, addErr)
		case *ExprStmt:
			verifyExpr(s.Expr, addErr)
		case *ReturnStmt:
			if s.Value != nil {
				verifyExpr(s.Value, addErr)
			}
		case *IfStmt:
			verifyExpr(s.Cond, addErr)
			if s.Then != nil {
				verifyBlock(s.Then, addErr)
			}
			if s.Else != nil {
				verifyBlock(s.Else, addErr)
			}
		case *WhileStmt:
			verifyExpr(s.Cond, addErr)
			if s.Body != nil {
				verifyBlock(s.Body, addErr)
			}
		case *ForStmt:
			verifyExpr(s.Iterable, addErr)
			if s.Body != nil {
				verifyBlock(s.Body, addErr)
			}
		case *MatchStmt:
			verifyExpr(s.Subject, addErr)
			for _, arm := range s.Arms {
				if arm.Guard != nil {
					verifyExpr(arm.Guard, addErr)
				}
				if arm.Block != nil {
					verifyBlock(arm.Block, addErr)
				}
				if arm.Expr != nil {
					verifyExpr(arm.Expr, addErr)
				}
			}
		case *DeferStmt:
			verifyExpr(s.Expr, addErr)
		}
	}
}

func verifyExpr(expr Expr, addErr func(string, string, source.Span)) {
	if expr == nil {
		return
	}
	if expr.ExprType() == nil || expr.ExprType().Kind() == types.KindInvalid {
		addErr("ELEN-HIR-0004", "HIR expression missing static type", expr.ExprSpan())
	}
	switch e := expr.(type) {
	case *UnaryExpr:
		verifyExpr(e.Operand, addErr)
	case *BinaryExpr:
		verifyExpr(e.Left, addErr)
		verifyExpr(e.Right, addErr)
	case *CallExpr:
		if e.Callee != nil {
			verifyExpr(e.Callee, addErr)
		}
		for _, a := range e.Args {
			verifyExpr(a, addErr)
		}
	case *MemberExpr:
		if e.Object != nil {
			verifyExpr(e.Object, addErr)
		}
	case *IndexExpr:
		verifyExpr(e.Target, addErr)
		verifyExpr(e.Index, addErr)
	case *TryExpr:
		verifyExpr(e.Expr, addErr)
	case *ArrayExpr:
		for _, el := range e.Elements {
			verifyExpr(el, addErr)
		}
	case *MapExpr:
		for _, en := range e.Entries {
			verifyExpr(en.Key, addErr)
			verifyExpr(en.Value, addErr)
		}
	case *StructExpr:
		for _, f := range e.Fields {
			verifyExpr(f.Value, addErr)
		}
	case *LambdaExpr:
		if e.Body != nil {
			verifyBlock(e.Body, addErr)
		}
	case *AwaitExpr:
		verifyExpr(e.Expr, addErr)
	case *MatchExpr:
		verifyExpr(e.Subject, addErr)
		for _, arm := range e.Arms {
			if arm.Guard != nil {
				verifyExpr(arm.Guard, addErr)
			}
			if arm.Block != nil {
				verifyBlock(arm.Block, addErr)
			}
			if arm.Expr != nil {
				verifyExpr(arm.Expr, addErr)
			}
		}
	}
}
