package mir

import (
	"elenktis/compiler/hir"
	"elenktis/compiler/source"
	"elenktis/compiler/types"
)

func (fb *fnBuilder) recordLockScope(recv Operand, objT types.Type, method string, span source.Span) Operand {
	if objT == nil || (objT.Kind() != types.KindMutex && objT.Kind() != types.KindRwLock) {
		return recv
	}
	if method != "lock" && method != "rlock" && method != "wlock" && method != "try_lock" {
		return recv
	}
	if len(fb.frames) == 0 {
		return recv
	}
	lockTmp := fb.temp(objT, span)
	fb.emit(&AssignStmt{Dest: lockTmp, Value: &UseRvalue{Op: recv}, Span: span})
	top := &fb.frames[len(fb.frames)-1]
	top.lockScopes = append(top.lockScopes, lockTmp)
	return Operand{Kind: OpCopy, Local: lockTmp}
}

func hirContainsAwaitBlock(blk *hir.Block) bool {
	if blk == nil {
		return false
	}
	for _, st := range blk.Stmts {
		switch s := st.(type) {
		case *hir.LetStmt:
			if hirContainsAwaitExpr(s.Init) {
				return true
			}
		case *hir.AssignStmt:
			if hirContainsAwaitExpr(s.Value) {
				return true
			}
		case *hir.ExprStmt:
			if hirContainsAwaitExpr(s.Expr) {
				return true
			}
		case *hir.ReturnStmt:
			if hirContainsAwaitExpr(s.Value) {
				return true
			}
		case *hir.IfStmt:
			if hirContainsAwaitExpr(s.Cond) || hirContainsAwaitBlock(s.Then) || hirContainsAwaitBlock(s.Else) {
				return true
			}
		case *hir.WhileStmt:
			if hirContainsAwaitExpr(s.Cond) || hirContainsAwaitBlock(s.Body) {
				return true
			}
		case *hir.ForStmt:
			if hirContainsAwaitExpr(s.Iterable) || hirContainsAwaitBlock(s.Body) {
				return true
			}
		case *hir.MatchStmt:
			if hirContainsAwaitExpr(s.Subject) {
				return true
			}
			for _, a := range s.Arms {
				if hirContainsAwaitExpr(a.Guard) || hirContainsAwaitBlock(a.Block) || hirContainsAwaitExpr(a.Expr) {
					return true
				}
			}
		}
	}
	return false
}

func hirContainsAwaitExpr(expr hir.Expr) bool {
	if expr == nil {
		return false
	}
	switch e := expr.(type) {
	case *hir.AwaitExpr:
		return true
	case *hir.UnaryExpr:
		return hirContainsAwaitExpr(e.Operand)
	case *hir.BinaryExpr:
		return hirContainsAwaitExpr(e.Left) || hirContainsAwaitExpr(e.Right)
	case *hir.TryExpr:
		return hirContainsAwaitExpr(e.Expr)
	case *hir.MemberExpr:
		return hirContainsAwaitExpr(e.Object)
	case *hir.IndexExpr:
		return hirContainsAwaitExpr(e.Target) || hirContainsAwaitExpr(e.Index)
	case *hir.CallExpr:
		if hirContainsAwaitExpr(e.Callee) {
			return true
		}
		for _, a := range e.Args {
			if hirContainsAwaitExpr(a) {
				return true
			}
		}
	case *hir.MatchExpr:
		if hirContainsAwaitExpr(e.Subject) {
			return true
		}
		for _, a := range e.Arms {
			if hirContainsAwaitExpr(a.Guard) || hirContainsAwaitBlock(a.Block) || hirContainsAwaitExpr(a.Expr) {
				return true
			}
		}
	}
	return false
}
