package parser

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (p *Parser) parseExpr(noStructLiteral bool) ast.Expr {
	return p.parseExprPrec(token.PrecNone, noStructLiteral)
}

func (p *Parser) parseExprPrec(minPrec token.Precedence, noStructLiteral bool) ast.Expr {
	if !p.enterNesting(p.cur().Span) {
		return nil
	}
	defer p.leaveNesting()

	left := p.parsePrefixExpr(noStructLiteral)
	if left == nil {
		return nil
	}

	left = p.parsePostfixChain(left, noStructLiteral)

	for {
		opSpec, ok := token.BinaryOperator(p.cur().Kind)
		if !ok || opSpec.Precedence <= minPrec {
			break
		}
		opTok := p.advance()
		right := p.parseExprPrec(opSpec.Precedence, noStructLiteral)
		if right == nil {
			break
		}

		// Section 1.5: Comparisons and equality operators do not chain.
		if opSpec.NonChaining {
			if nextSpec, nextIsBin := token.BinaryOperator(p.cur().Kind); nextIsBin && nextSpec.NonChaining {
				p.errorAt(p.cur().Span, "ELEN-PAR-0003", "comparison operators cannot be chained; use parentheses or '&&'")
			}
		}

		left = &ast.BinaryExpr{
			Left:  left,
			Op:    opTok.Kind,
			Right: right,
			Span:  p.spanRange(left.NodeSpan(), right.NodeSpan()),
		}
	}

	// Assignment is a statement, not an expression (Section 1.5).
	if minPrec > token.PrecNone && token.IsAssignmentOp(p.cur().Kind) {
		p.errorAt(p.cur().Span, "ELEN-PAR-0004", "assignment is a statement, not an expression")
	}

	return left
}

func (p *Parser) parsePrefixExpr(noStructLiteral bool) ast.Expr {
	if unSpec, ok := token.UnaryOperator(p.cur().Kind); ok {
		opTok := p.advance()
		// Support `& mut expr` in addition to `&mut expr`.
		opKind := opTok.Kind
		if opKind == token.Amp && p.cur().Kind == token.KwMut {
			p.advance()
			opKind = token.AmpMut
		}
		operand := p.parseExprPrec(unSpec.Precedence-1, noStructLiteral)
		if operand == nil {
			return nil
		}
		if opKind == token.KwAwait {
			return &ast.AwaitExpr{
				Expr: operand,
				Span: p.spanRange(opTok.Span, operand.NodeSpan()),
			}
		}
		return &ast.UnaryExpr{
			Op:      opKind,
			Operand: operand,
			Span:    p.spanRange(opTok.Span, operand.NodeSpan()),
		}
	}
	return p.parsePrimaryExpr(noStructLiteral)
}

func (p *Parser) parsePostfixChain(expr ast.Expr, noStructLiteral bool) ast.Expr {
	for expr != nil {
		switch p.cur().Kind {
		case token.LParen:
			p.advance()
			args := p.parseArgList(token.RParen)
			closeTok, _ := p.expect(token.RParen, "ELEN-PAR-0009", "expected ')' after call arguments")
			expr = &ast.CallExpr{
				Callee: expr,
				Args:   args,
				Span:   p.spanRange(expr.NodeSpan(), closeTok.Span),
			}
		case token.Dot:
			p.advance()
			memTok, ok := p.expectIdentOrContextual("expected member name after '.'")
			if !ok {
				return expr
			}
			expr = &ast.MemberExpr{
				Object: expr,
				Member: memTok.Lexeme,
				Span:   p.spanRange(expr.NodeSpan(), memTok.Span),
			}
		case token.LBracket:
			p.advance()
			p.skipNewlines()
			idxExpr := p.parseExpr(false)
			p.skipNewlines()
			closeTok, _ := p.expect(token.RBracket, "ELEN-PAR-0009", "expected ']' after index expression")
			expr = &ast.IndexExpr{
				Target: expr,
				Index:  idxExpr,
				Span:   p.spanRange(expr.NodeSpan(), closeTok.Span),
			}
		case token.Question:
			qTok := p.advance()
			expr = &ast.TryExpr{
				Expr: expr,
				Span: p.spanRange(expr.NodeSpan(), qTok.Span),
			}
		case token.LBrace:
			if noStructLiteral {
				return expr
			}
			if qn, ok := extractQualifiedName(expr); ok {
				expr = p.parseStructLiteral(qn)
				continue
			}
			return expr
		default:
			return expr
		}
	}
	return expr
}

func extractQualifiedName(expr ast.Expr) (ast.QualifiedName, bool) {
	switch e := expr.(type) {
	case *ast.IdentExpr:
		return ast.QualifiedName{Parts: []string{e.Name}, Span: e.Span}, true
	case *ast.MemberExpr:
		prefix, ok := extractQualifiedName(e.Object)
		if !ok {
			return ast.QualifiedName{}, false
		}
		parts := append(prefix.Parts, e.Member)
		return ast.QualifiedName{
			Parts: parts,
			Span:  source.Span{File: prefix.Span.File, Start: prefix.Span.Start, End: e.Span.End},
		}, true
	default:
		return ast.QualifiedName{}, false
	}
}

func (p *Parser) parsePrimaryExpr(noStructLiteral bool) ast.Expr {
	tok := p.cur()
	if tok.Kind.IsLiteral() {
		p.advance()
		return &ast.LiteralExpr{
			TokenKind: tok.Kind,
			Raw:       tok.Lexeme,
			Span:      tok.Span,
		}
	}

	switch tok.Kind {
	case token.Ident:
		p.advance()
		return &ast.IdentExpr{Name: tok.Lexeme, Span: tok.Span}
	case token.LParen:
		openTok := p.advance()
		p.skipNewlines()
		inner := p.parseExpr(false)
		if token.IsAssignmentOp(p.cur().Kind) {
			p.errorAt(p.cur().Span, "ELEN-PAR-0004", "assignment is a statement, not an expression")
			p.advance()
			_ = p.parseExpr(false)
		}
		p.skipNewlines()
		closeTok, _ := p.expect(token.RParen, "ELEN-PAR-0009", "expected ')' closing parenthesized expression")
		return &ast.ParenExpr{
			Inner: inner,
			Span:  p.spanRange(openTok.Span, closeTok.Span),
		}
	case token.LBracket:
		openTok := p.advance()
		elems := p.parseArgList(token.RBracket)
		closeTok, _ := p.expect(token.RBracket, "ELEN-PAR-0009", "expected ']' closing array literal")
		return &ast.ArrayLiteralExpr{
			Elements: elems,
			Span:     p.spanRange(openTok.Span, closeTok.Span),
		}
	case token.LBrace:
		return p.parseMapLiteral()
	case token.Pipe, token.OrOr:
		return p.parseLambdaExpr()
	case token.KwMatch:
		start := p.advance()
		subj := p.parseExpr(true)
		arms, endSpan := p.parseMatchArmsBlock()
		return &ast.MatchExpr{
			Subject: subj,
			Arms:    arms,
			Span:    p.spanRange(start.Span, endSpan),
		}
	default:
		// Allow contextual proxy keywords to act as identifiers inside expressions if needed.
		if tok.Kind.IsProxyKeyword() && !noStructLiteral {
			p.advance()
			return &ast.IdentExpr{Name: tok.Lexeme, Span: tok.Span}
		}
		p.errorAt(tok.Span, "ELEN-PAR-0009", fmt.Sprintf("expected expression, got %s", tok.Kind))
		return nil
	}
}

func (p *Parser) parseArgList(closing token.Kind) []ast.Expr {
	var args []ast.Expr
	p.skipNewlines()
	for p.cur().Kind != closing && p.cur().Kind != token.EOF {
		ex := p.parseExpr(false)
		if ex == nil {
			break
		}
		args = append(args, ex)
		p.skipNewlines()
		if p.cur().Kind == token.Comma {
			p.advance()
			p.skipNewlines()
			continue
		}
		break
	}
	return args
}

func (p *Parser) parseMapLiteral() *ast.MapLiteralExpr {
	openTok := p.advance() // '{'
	var entries []ast.MapEntry
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		key := p.parseExpr(false)
		if key == nil {
			break
		}
		if _, ok := p.expect(token.Colon, "ELEN-PAR-0009", "expected ':' in map literal entry"); !ok {
			break
		}
		val := p.parseExpr(false)
		endSpan := key.NodeSpan()
		if val != nil {
			endSpan = val.NodeSpan()
		}
		entries = append(entries, ast.MapEntry{
			Key:   key,
			Value: val,
			Span:  p.spanRange(key.NodeSpan(), endSpan),
		})
		if p.cur().Kind == token.Comma {
			p.advance()
		}
		p.skipSeparators()
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0009", "expected '}' closing map literal")
	return &ast.MapLiteralExpr{
		Entries: entries,
		Span:    p.spanRange(openTok.Span, closeTok.Span),
	}
}

func (p *Parser) parseStructLiteral(qn ast.QualifiedName) *ast.StructLiteralExpr {
	p.advance() // '{'
	var fields []ast.FieldInit
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		nameTok, ok := p.expectIdentOrContextual("expected field name in struct literal")
		if !ok {
			break
		}
		if _, ok := p.expect(token.Colon, "ELEN-PAR-0009", "expected ':' after field name in struct literal"); !ok {
			break
		}
		val := p.parseExpr(false)
		endSpan := nameTok.Span
		if val != nil {
			endSpan = val.NodeSpan()
		}
		fields = append(fields, ast.FieldInit{
			Name:  nameTok.Lexeme,
			Value: val,
			Span:  p.spanRange(nameTok.Span, endSpan),
		})
		if p.cur().Kind == token.Comma {
			p.advance()
		}
		p.skipSeparators()
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0009", "expected '}' closing struct literal")
	return &ast.StructLiteralExpr{
		TypeName: qn,
		Fields:   fields,
		Span:     p.spanRange(qn.Span, closeTok.Span),
	}
}

func (p *Parser) parseLambdaExpr() *ast.LambdaExpr {
	start := p.cur()
	var params []ast.Param
	if start.Kind == token.OrOr {
		p.advance()
	} else {
		p.advance() // '|'
		params = p.parseParamList(token.Pipe)
		p.expect(token.Pipe, "ELEN-PAR-0009", "expected '|' closing lambda parameters")
	}
	var retType ast.TypeExpr
	if p.cur().Kind == token.Arrow {
		p.advance()
		retType = p.parseTypeExpr()
	}
	body := p.parseBlock("ELEN-PAR-0005", "expected '{' for lambda body")
	endSpan := start.Span
	if body != nil {
		endSpan = body.Span
	}
	return &ast.LambdaExpr{
		Params:     params,
		ReturnType: retType,
		Body:       body,
		Span:       p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) expectIdentOrContextual(msg string) (token.Token, bool) {
	cur := p.cur()
	if cur.Kind == token.Ident || cur.Kind.IsProxyKeyword() {
		return p.advance(), true
	}
	p.errorAt(cur.Span, "ELEN-PAR-0009", fmt.Sprintf("%s (got %s)", msg, cur.Kind))
	return cur, false
}
