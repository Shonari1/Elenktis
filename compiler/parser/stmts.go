package parser

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (p *Parser) parseBlock(missingOpenCode, missingOpenMsg string) *ast.BlockStmt {
	openTok, ok := p.expect(token.LBrace, missingOpenCode, missingOpenMsg)
	if !ok {
		return nil
	}
	if !p.enterNesting(openTok.Span) {
		return &ast.BlockStmt{Span: openTok.Span}
	}
	defer p.leaveNesting()

	var stmts []ast.Stmt
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		st := p.parseStatement()
		if st != nil {
			stmts = append(stmts, st)
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0009", "expected '}' to close block")
	return &ast.BlockStmt{
		Stmts: stmts,
		Span:  p.spanRange(openTok.Span, closeTok.Span),
	}
}

func (p *Parser) parseStatement() ast.Stmt {
	switch p.cur().Kind {
	case token.KwLet:
		if s := p.parseLetStmt(); s != nil {
			return s
		}
		return nil
	case token.KwVar:
		if s := p.parseVarStmt(); s != nil {
			return s
		}
		return nil
	case token.KwReturn:
		if s := p.parseReturnStmt(); s != nil {
			return s
		}
		return nil
	case token.KwIf:
		if s := p.parseIfStmt(); s != nil {
			return s
		}
		return nil
	case token.KwWhile:
		if s := p.parseWhileStmt(); s != nil {
			return s
		}
		return nil
	case token.KwFor:
		if s := p.parseForStmt(); s != nil {
			return s
		}
		return nil
	case token.KwMatch:
		if s := p.parseMatchStmt(); s != nil {
			return s
		}
		return nil
	case token.KwBreak:
		tok := p.advance()
		p.expectStmtEnd()
		return &ast.BreakStmt{Span: tok.Span}
	case token.KwContinue:
		tok := p.advance()
		p.expectStmtEnd()
		return &ast.ContinueStmt{Span: tok.Span}
	case token.KwDefer:
		start := p.advance()
		expr := p.parseExpr(false)
		endSpan := start.Span
		if expr != nil {
			endSpan = expr.NodeSpan()
		}
		p.expectStmtEnd()
		return &ast.DeferStmt{Expr: expr, Span: p.spanRange(start.Span, endSpan)}
	default:
		lhs := p.parseExpr(false)
		if lhs == nil {
			p.synchronizeStmt()
			return nil
		}
		if token.IsAssignmentOp(p.cur().Kind) {
			op := p.advance()
			rhs := p.parseExpr(false)
			endSpan := op.Span
			if rhs != nil {
				endSpan = rhs.NodeSpan()
			}
			p.expectStmtEnd()
			return &ast.AssignStmt{
				Target: lhs,
				Op:     op.Kind,
				Value:  rhs,
				Span:   p.spanRange(lhs.NodeSpan(), endSpan),
			}
		}
		p.expectStmtEnd()
		return &ast.ExprStmt{
			Expr: lhs,
			Span: lhs.NodeSpan(),
		}
	}
}

func (p *Parser) parseLetStmt() *ast.LetStmt {
	start := p.advance() // 'let'
	nameTok, ok := p.expectIdentOrContextual("expected variable name after 'let'")
	if !ok {
		p.synchronizeStmt()
		return nil
	}
	var ty ast.TypeExpr
	if p.cur().Kind == token.Colon {
		p.advance()
		ty = p.parseTypeExpr()
	}
	if _, ok := p.expect(token.Assign, "ELEN-PAR-0009", "expected '=' in let statement"); !ok {
		p.synchronizeStmt()
		return nil
	}
	val := p.parseExpr(false)
	endSpan := nameTok.Span
	if val != nil {
		endSpan = val.NodeSpan()
	}
	p.expectStmtEnd()
	return &ast.LetStmt{
		Name:  nameTok.Lexeme,
		Type:  ty,
		Value: val,
		Span:  p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseVarStmt() *ast.VarStmt {
	start := p.advance() // 'var'
	nameTok, ok := p.expectIdentOrContextual("expected variable name after 'var'")
	if !ok {
		p.synchronizeStmt()
		return nil
	}
	var ty ast.TypeExpr
	if p.cur().Kind == token.Colon {
		p.advance()
		ty = p.parseTypeExpr()
	}
	if _, ok := p.expect(token.Assign, "ELEN-PAR-0009", "expected '=' in var statement"); !ok {
		p.synchronizeStmt()
		return nil
	}
	val := p.parseExpr(false)
	endSpan := nameTok.Span
	if val != nil {
		endSpan = val.NodeSpan()
	}
	p.expectStmtEnd()
	return &ast.VarStmt{
		Name:  nameTok.Lexeme,
		Type:  ty,
		Value: val,
		Span:  p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseReturnStmt() *ast.ReturnStmt {
	start := p.advance() // 'return'
	var val ast.Expr
	endSpan := start.Span
	if p.cur().Kind != token.Newline && p.cur().Kind != token.Semicolon && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		val = p.parseExpr(false)
		if val != nil {
			endSpan = val.NodeSpan()
		}
	}
	p.expectStmtEnd()
	return &ast.ReturnStmt{
		Value: val,
		Span:  p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseIfStmt() *ast.IfStmt {
	start := p.advance() // 'if'
	cond := p.parseExpr(true)
	thenBlock := p.parseBlock("ELEN-PAR-0005", "expected '{' after if condition")
	endSpan := start.Span
	if thenBlock != nil {
		endSpan = thenBlock.Span
	}
	var elseStmt ast.Stmt
	if p.cur().Kind == token.KwElse {
		p.advance()
		if p.cur().Kind == token.KwIf {
			elseIf := p.parseIfStmt()
			if elseIf != nil {
				elseStmt = elseIf
				endSpan = elseIf.Span
			}
		} else {
			elseBlock := p.parseBlock("ELEN-PAR-0005", "expected '{' or 'if' after 'else'")
			if elseBlock != nil {
				elseStmt = elseBlock
				endSpan = elseBlock.Span
			}
		}
	}
	return &ast.IfStmt{
		Cond: cond,
		Then: thenBlock,
		Else: elseStmt,
		Span: p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseWhileStmt() *ast.WhileStmt {
	start := p.advance() // 'while'
	cond := p.parseExpr(true)
	body := p.parseBlock("ELEN-PAR-0005", "expected '{' after while condition")
	endSpan := start.Span
	if body != nil {
		endSpan = body.Span
	}
	return &ast.WhileStmt{
		Cond: cond,
		Body: body,
		Span: p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseForStmt() *ast.ForStmt {
	start := p.advance() // 'for'
	varTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected loop variable after 'for'")
	if !ok {
		p.synchronizeStmt()
		return nil
	}
	if _, ok := p.expect(token.KwIn, "ELEN-PAR-0009", "expected 'in' after loop variable"); !ok {
		p.synchronizeStmt()
		return nil
	}
	iter := p.parseExpr(true)
	body := p.parseBlock("ELEN-PAR-0005", "expected '{' after for-in iterable")
	endSpan := varTok.Span
	if body != nil {
		endSpan = body.Span
	}
	return &ast.ForStmt{
		Var:      varTok.Lexeme,
		Iterable: iter,
		Body:     body,
		Span:     p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseMatchStmt() *ast.MatchStmt {
	start := p.advance() // 'match'
	subj := p.parseExpr(true)
	arms, endSpan := p.parseMatchArmsBlock()
	return &ast.MatchStmt{
		Subject: subj,
		Arms:    arms,
		Span:    p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseMatchArmsBlock() ([]ast.MatchArm, source.Span) {
	openTok, ok := p.expect(token.LBrace, "ELEN-PAR-0005", "expected '{' to open match arms")
	if !ok {
		return nil, openTok.Span
	}
	if !p.enterNesting(openTok.Span) {
		return nil, openTok.Span
	}
	defer p.leaveNesting()

	var arms []ast.MatchArm
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		pat := p.parsePattern()
		if pat == nil {
			p.synchronizeStmt()
			if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
				p.advance()
			}
			p.skipSeparators()
			continue
		}
		var guard ast.Expr
		if p.cur().Kind == token.KwIf {
			p.advance()
			guard = p.parseExpr(true)
		}
		if _, ok := p.expect(token.FatArrow, "ELEN-PAR-0009", "expected '=>' in match arm"); !ok {
			p.synchronizeStmt()
			if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
				p.advance()
			}
			p.skipSeparators()
			continue
		}
		arm := ast.MatchArm{
			Pattern: pat,
			Guard:   guard,
		}
		if p.cur().Kind == token.LBrace {
			blk := p.parseBlock("ELEN-PAR-0005", "expected '{' in match arm block")
			arm.Block = blk
			if blk != nil {
				arm.Span = p.spanRange(pat.Span, blk.Span)
			}
		} else {
			ex := p.parseExpr(false)
			arm.Expr = ex
			if ex != nil {
				arm.Span = p.spanRange(pat.Span, ex.NodeSpan())
			}
		}
		arms = append(arms, arm)
		if p.cur().Kind == token.Comma {
			p.advance()
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0009", "expected '}' to close match arms")
	return arms, closeTok.Span
}

func (p *Parser) parsePattern() *ast.Pattern {
	first := p.parsePatternAtom()
	if first == nil {
		return nil
	}
	if p.cur().Kind != token.Pipe {
		return first
	}
	alts := []*ast.Pattern{first}
	endSpan := first.Span
	for p.cur().Kind == token.Pipe {
		p.advance()
		next := p.parsePatternAtom()
		if next == nil {
			break
		}
		alts = append(alts, next)
		endSpan = next.Span
	}
	return &ast.Pattern{
		PatternKind:  ast.PatternOr,
		Alternatives: alts,
		Span:         p.spanRange(first.Span, endSpan),
	}
}

func (p *Parser) parsePatternAtom() *ast.Pattern {
	tok := p.cur()
	if tok.Kind == token.Ident && tok.Lexeme == "_" {
		p.advance()
		return &ast.Pattern{PatternKind: ast.PatternWildcard, Span: tok.Span}
	}
	if tok.Kind.IsLiteral() {
		p.advance()
		return &ast.Pattern{
			PatternKind: ast.PatternLiteral,
			Literal:     &ast.LiteralExpr{TokenKind: tok.Kind, Raw: tok.Lexeme, Span: tok.Span},
			Span:        tok.Span,
		}
	}
	if tok.Kind == token.Ident {
		qn, ok := p.parseQualifiedName()
		if !ok {
			return nil
		}
		pk := ast.PatternIdent
		if len(qn.Parts) > 1 {
			pk = ast.PatternQualified
		}
		return &ast.Pattern{
			PatternKind: pk,
			Name:        &qn,
			Span:        qn.Span,
		}
	}
	p.errorAt(tok.Span, "ELEN-PAR-0009", fmt.Sprintf("expected pattern in match arm, got %s", tok.Kind))
	return nil
}
