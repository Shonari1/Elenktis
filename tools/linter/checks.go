package linter

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

func (l *lintCtx) checkFuncDecl(fn *ast.FuncDecl) {
	if fn == nil {
		return
	}
	if !fn.Pub && fn.Name != "main" && !strings.HasPrefix(fn.Name, "test_") && !l.hookFns[fn] {
		sym := l.res.Resolutions[fn]
		if sym == nil || (!l.usedSyms[sym] && !l.usedIds[fn.Name]) {
			l.warn(
				"ELEN-LINT-0001",
				fmt.Sprintf("unused private function %q", fn.Name),
				"remove the unused function or mark it 'pub' if exported",
				fn.Span,
			)
		}
	}
	if fn.Body == nil {
		return
	}
	isHook := l.hookFns[fn]
	state := &fnState{
		l:        l,
		isHook:   isHook,
		declared: make(map[string]*localVar),
	}
	state.checkBlock(fn.Body, 0, false)
	if state.branches > 12 {
		l.warn(
			"ELEN-LINT-0003",
			fmt.Sprintf("function %q has excessive control-flow branches (%d > 12)", fn.Name, state.branches),
			"split complex branching logic into smaller helper functions",
			fn.Span,
		)
	}
	for name, lv := range state.declared {
		if strings.HasPrefix(name, "_") || lv.used {
			continue
		}
		l.warn(
			"ELEN-LINT-0001",
			fmt.Sprintf("unused local variable %q", name),
			fmt.Sprintf("prefix unused binding with '_' or use %q", name),
			lv.span,
		)
	}
}

type localVar struct {
	span source.Span
	used bool
}

type fnState struct {
	l        *lintCtx
	isHook   bool
	branches int
	declared map[string]*localVar
}

func (s *fnState) recordDecl(name string, node ast.Node) {
	if name == "" || strings.HasPrefix(name, "_") {
		return
	}
	if sym := s.l.res.Resolutions[node]; sym != nil && s.l.usedSyms[sym] {
		return
	}
	s.declared[name] = &localVar{span: node.NodeSpan()}
}

func (s *fnState) markIdentUsed(name string) {
	if lv, ok := s.declared[name]; ok {
		lv.used = true
	}
}

func (s *fnState) checkBlock(blk *ast.BlockStmt, depth int, inLoop bool) {
	if blk == nil {
		return
	}
	if depth > 4 {
		s.l.warn(
			"ELEN-LINT-0003",
			fmt.Sprintf("control-flow nesting depth %d exceeds recommended limit of 4", depth),
			"extract nested blocks or use early returns",
			blk.Span,
		)
	}
	terminated := false
	for _, st := range blk.Stmts {
		if st == nil {
			continue
		}
		if terminated {
			s.l.warn(
				"ELEN-LINT-0002",
				"unreachable statement after terminating control flow",
				"remove unreachable code following return, break, or continue",
				st.NodeSpan(),
			)
			break
		}
		s.checkStmt(st, depth, inLoop)
		switch st.(type) {
		case *ast.ReturnStmt, *ast.BreakStmt, *ast.ContinueStmt:
			terminated = true
		}
	}
}

func (s *fnState) checkStmt(st ast.Stmt, depth int, inLoop bool) {
	switch n := st.(type) {
	case *ast.BlockStmt:
		s.checkBlock(n, depth+1, inLoop)
	case *ast.LetStmt:
		s.scanExpr(n.Value, depth)
		s.recordDecl(n.Name, n)
	case *ast.VarStmt:
		s.scanExpr(n.Value, depth)
		s.recordDecl(n.Name, n)
	case *ast.AssignStmt:
		s.scanExpr(n.Target, depth)
		s.scanExpr(n.Value, depth)
	case *ast.ExprStmt:
		s.scanExpr(n.Expr, depth)
		if ty := s.l.typed.NodeTypes[n.Expr]; ty != nil {
			if ty.Kind() == types.KindResult || ty.Kind() == types.KindOption {
				s.l.warn(
					"ELEN-LINT-0004",
					fmt.Sprintf("ignored %s value in expression statement", ty.String()),
					"bind, match, or propagate with '?' instead of discarding the value",
					n.Span,
				)
			}
		}
	case *ast.ReturnStmt:
		s.scanExpr(n.Value, depth)
	case *ast.IfStmt:
		s.branches++
		s.scanExpr(n.Cond, depth)
		s.checkBlock(n.Then, depth+1, inLoop)
		if n.Else != nil {
			s.branches++
			if blk, ok := n.Else.(*ast.BlockStmt); ok {
				s.checkBlock(blk, depth+1, inLoop)
			} else {
				s.checkStmt(n.Else, depth+1, inLoop)
			}
		}
	case *ast.WhileStmt:
		s.branches++
		s.scanExpr(n.Cond, depth)
		if lit, ok := n.Cond.(*ast.LiteralExpr); ok && lit.TokenKind == token.KwTrue {
			if !blockHasBreakOrReturn(n.Body) {
				s.l.warn(
					"ELEN-LINT-0006",
					"unbounded 'while true' loop without visible break or return",
					"add a bounded loop condition or explicit exit path",
					n.Span,
				)
			}
		}
		s.checkBlock(n.Body, depth+1, true)
	case *ast.ForStmt:
		s.branches++
		s.scanExpr(n.Iterable, depth)
		s.recordDecl(n.Var, n)
		s.checkBlock(n.Body, depth+1, true)
	case *ast.MatchStmt:
		s.scanExpr(n.Subject, depth)
		for _, arm := range n.Arms {
			s.branches++
			s.scanExpr(arm.Guard, depth)
			if arm.Block != nil {
				s.checkBlock(arm.Block, depth+1, inLoop)
			} else {
				s.scanExpr(arm.Expr, depth)
			}
		}
	case *ast.DeferStmt:
		s.scanExpr(n.Expr, depth)
	}
}

func (s *fnState) scanExpr(e ast.Expr, depth int) {
	if e == nil {
		return
	}
	switch n := e.(type) {
	case *ast.IdentExpr:
		s.markIdentUsed(n.Name)
	case *ast.QualifiedExpr:
		if len(n.Name.Parts) > 0 {
			s.markIdentUsed(n.Name.Parts[0])
		}
	case *ast.BinaryExpr:
		s.scanExpr(n.Left, depth)
		s.scanExpr(n.Right, depth)
	case *ast.UnaryExpr:
		s.scanExpr(n.Operand, depth)
	case *ast.CallExpr:
		s.scanExpr(n.Callee, depth)
		for _, a := range n.Args {
			s.scanExpr(a, depth)
		}
		if s.isHook {
			if mem, ok := n.Callee.(*ast.MemberExpr); ok && (mem.Member == "unwrap" || mem.Member == "unwrap_err") {
				s.l.secErr(
					"ELEN-LINT-0005",
					fmt.Sprintf("panic-prone '.%s()' is disallowed inside proxy hooks", mem.Member),
					"handle Result/Option explicitly using '?' or 'match' inside proxy hooks",
					n.Span,
				)
			}
		}
	case *ast.MemberExpr:
		s.scanExpr(n.Object, depth)
	case *ast.IndexExpr:
		s.scanExpr(n.Target, depth)
		s.scanExpr(n.Index, depth)
	case *ast.TryExpr:
		s.scanExpr(n.Expr, depth)
	case *ast.ParenExpr:
		s.scanExpr(n.Inner, depth)
	case *ast.ArrayLiteralExpr:
		for _, el := range n.Elements {
			s.scanExpr(el, depth)
		}
	case *ast.MapLiteralExpr:
		for _, en := range n.Entries {
			s.scanExpr(en.Key, depth)
			s.scanExpr(en.Value, depth)
		}
	case *ast.StructLiteralExpr:
		for _, fl := range n.Fields {
			s.scanExpr(fl.Value, depth)
		}
	case *ast.LambdaExpr:
		if n.Body != nil {
			s.checkBlock(n.Body, depth+1, false)
		}
	case *ast.AwaitExpr:
		s.scanExpr(n.Expr, depth)
	case *ast.MatchExpr:
		s.scanExpr(n.Subject, depth)
		for _, arm := range n.Arms {
			s.branches++
			s.scanExpr(arm.Guard, depth)
			if arm.Block != nil {
				s.checkBlock(arm.Block, depth+1, false)
			} else {
				s.scanExpr(arm.Expr, depth)
			}
		}
	}
}

func (l *lintCtx) checkBackendDecl(b *ast.BackendDecl) {
	if b == nil {
		return
	}
	hasTimeout := false
	for _, prop := range b.Properties {
		switch prop.Name {
		case "request_timeout", "connect_timeout":
			hasTimeout = true
		case "tls":
			if id, ok := prop.Value.(*ast.IdentExpr); ok && id.Name == "none" {
				l.secErr("ELEN-LINT-0007", fmt.Sprintf("backend %q disables TLS ('tls = none')", b.Name),
					"set 'tls = required' for outbound backends", prop.Span)
			} else if lit, ok := prop.Value.(*ast.LiteralExpr); ok && (lit.Raw == `"none"` || lit.TokenKind == token.KwFalse) {
				l.secErr("ELEN-LINT-0007", fmt.Sprintf("backend %q disables TLS (%s)", b.Name, lit.Raw),
					"set 'tls = required' for outbound backends", prop.Span)
			}
		case "allow_redirects":
			if lit, ok := prop.Value.(*ast.LiteralExpr); ok && lit.TokenKind == token.KwTrue {
				l.secErr("ELEN-LINT-0007", fmt.Sprintf("backend %q allows automatic redirects", b.Name),
					"set 'allow_redirects = false' to prevent SSRF redirect bypass", prop.Span)
			}
		case "origin":
			if lit, ok := prop.Value.(*ast.LiteralExpr); !ok || lit.TokenKind != token.StringLit {
				l.secErr("ELEN-LINT-0008", fmt.Sprintf("backend %q uses dynamic non-literal origin", b.Name),
					"backend origins must be fixed string literals", prop.Span)
			}
		}
	}
	if !hasTimeout {
		l.secErr("ELEN-LINT-0007", fmt.Sprintf("backend %q is missing explicit timeout bounds", b.Name),
			"specify 'connect_timeout' and 'request_timeout' on every backend", b.Span)
	}
}

func (l *lintCtx) checkProxyDecl(px *ast.ProxyDecl) {
	if px == nil {
		return
	}
	if px.Limits == nil {
		l.secErr("ELEN-LINT-0007", fmt.Sprintf("proxy %q is missing mandatory 'limits' block", px.Name),
			"define 'limits { ... }' with bounded header, body, and concurrency quotas", px.Span)
	}
}

func blockHasBreakOrReturn(b *ast.BlockStmt) bool {
	if b == nil {
		return false
	}
	for _, st := range b.Stmts {
		switch n := st.(type) {
		case *ast.BreakStmt, *ast.ReturnStmt:
			return true
		case *ast.IfStmt:
			if blockHasBreakOrReturn(n.Then) {
				return true
			}
			if eb, ok := n.Else.(*ast.BlockStmt); ok && blockHasBreakOrReturn(eb) {
				return true
			}
		}
	}
	return false
}
