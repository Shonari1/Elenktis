package parser

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (p *Parser) parseDeclaration() ast.Decl {
	startSpan := p.cur().Span
	pub := false
	if p.cur().Kind == token.KwPub {
		pub = true
		p.advance()
	}

	switch p.cur().Kind {
	case token.KwAsync, token.KwFn:
		if d := p.parseFuncDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case token.KwType:
		if d := p.parseTypeDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case token.KwConst:
		if d := p.parseConstDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case token.KwLet, token.KwVar:
		if d := p.parseGlobalDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case token.KwBackend:
		if d := p.parseBackendDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	case token.KwProxy:
		if d := p.parseProxyDecl(pub, startSpan); d != nil {
			return d
		}
		return nil
	default:
		p.errorAt(p.cur().Span, "ELEN-PAR-0009", fmt.Sprintf("expected declaration, got %s", p.cur().Kind))
		p.advance()
		p.synchronizeDecl()
		return nil
	}
}

func (p *Parser) parseFuncDecl(pub bool, startSpan source.Span) *ast.FuncDecl {
	isAsync := false
	if p.cur().Kind == token.KwAsync {
		isAsync = true
		p.advance()
	}
	if _, ok := p.expect(token.KwFn, "ELEN-PAR-0009", "expected 'fn'"); !ok {
		p.synchronizeDecl()
		return nil
	}
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected function name")
	if !ok {
		p.synchronizeDecl()
		return nil
	}

	var genParams []ast.GenericParam
	if p.cur().Kind == token.Lt {
		genParams = p.parseGenericParams()
	}

	if _, ok := p.expect(token.LParen, "ELEN-PAR-0009", "expected '(' after function name"); !ok {
		p.synchronizeDecl()
		return nil
	}
	params := p.parseParamList(token.RParen)
	if _, ok := p.expect(token.RParen, "ELEN-PAR-0009", "expected ')' after parameters"); !ok {
		p.synchronizeDecl()
		return nil
	}

	var retType ast.TypeExpr
	if p.cur().Kind == token.Arrow {
		p.advance()
		retType = p.parseTypeExpr()
	}

	body := p.parseBlock("ELEN-PAR-0005", "expected '{' to start function body")
	if body == nil {
		p.synchronizeDecl()
		return nil
	}

	return &ast.FuncDecl{
		Pub:           pub,
		Async:         isAsync,
		Name:          nameTok.Lexeme,
		GenericParams: genParams,
		Params:        params,
		ReturnType:    retType,
		Body:          body,
		Span:          p.spanRange(startSpan, body.Span),
	}
}

func (p *Parser) parseGenericParams() []ast.GenericParam {
	openTok := p.advance() // '<'
	p.skipNewlines()
	if p.cur().Kind == token.Gt {
		p.errorAt(p.spanRange(openTok.Span, p.cur().Span), "ELEN-PAR-0006", "generic parameter list cannot be empty")
		p.advance()
		return nil
	}
	var params []ast.GenericParam
	for p.cur().Kind != token.Gt && p.cur().Kind != token.EOF {
		p.skipNewlines()
		nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected type parameter name")
		if !ok {
			break
		}
		endSpan := nameTok.Span
		var bounds []ast.QualifiedName
		if p.cur().Kind == token.Colon {
			p.advance()
			b, ok := p.parseQualifiedName()
			if ok {
				bounds = append(bounds, b)
				endSpan = b.Span
			}
			for p.cur().Kind == token.Plus {
				p.advance()
				b2, ok := p.parseQualifiedName()
				if !ok {
					break
				}
				bounds = append(bounds, b2)
				endSpan = b2.Span
			}
		}
		params = append(params, ast.GenericParam{
			Name:   nameTok.Lexeme,
			Bounds: bounds,
			Span:   p.spanRange(nameTok.Span, endSpan),
		})
		p.skipNewlines()
		if p.cur().Kind == token.Comma {
			p.advance()
			p.skipNewlines()
			continue
		}
		break
	}
	p.expect(token.Gt, "ELEN-PAR-0009", "expected '>' closing generic parameters")
	return params
}

func (p *Parser) parseParamList(closing token.Kind) []ast.Param {
	var params []ast.Param
	p.skipNewlines()
	for p.cur().Kind != closing && p.cur().Kind != token.EOF {
		nameTok, ok := p.expectIdentOrContextual("expected parameter name")
		if !ok {
			break
		}
		if _, ok := p.expect(token.Colon, "ELEN-PAR-0009", "expected ':' after parameter name"); !ok {
			break
		}
		var ty ast.TypeExpr
		if closing == token.Pipe {
			ty = p.parseTypeExprNoTrailingPipe()
		} else {
			ty = p.parseTypeExpr()
		}
		endSpan := nameTok.Span
		if ty != nil {
			endSpan = ty.NodeSpan()
		}
		params = append(params, ast.Param{
			Name: nameTok.Lexeme,
			Type: ty,
			Span: p.spanRange(nameTok.Span, endSpan),
		})
		p.skipNewlines()
		if p.cur().Kind == token.Comma {
			p.advance()
			p.skipNewlines()
			continue
		}
		break
	}
	return params
}

func (p *Parser) parseConstDecl(pub bool, startSpan source.Span) *ast.ConstDecl {
	p.advance() // 'const'
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected constant name")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	if _, ok := p.expect(token.Colon, "ELEN-PAR-0009", "expected ':' and explicit type in const declaration"); !ok {
		p.synchronizeDecl()
		return nil
	}
	ty := p.parseTypeExpr()
	if _, ok := p.expect(token.Assign, "ELEN-PAR-0009", "expected '=' in const declaration"); !ok {
		p.synchronizeDecl()
		return nil
	}
	val := p.parseExpr(false)
	endSpan := nameTok.Span
	if val != nil {
		endSpan = val.NodeSpan()
	}
	p.expectStmtEnd()
	return &ast.ConstDecl{
		Pub:   pub,
		Name:  nameTok.Lexeme,
		Type:  ty,
		Value: val,
		Span:  p.spanRange(startSpan, endSpan),
	}
}

func (p *Parser) parseGlobalDecl(pub bool, startSpan source.Span) *ast.GlobalDecl {
	kw := p.advance() // 'let' or 'var'
	mutable := kw.Kind == token.KwVar
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected global binding name")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	if _, ok := p.expect(token.Colon, "ELEN-PAR-0009", "expected ':' and explicit type on global declaration"); !ok {
		p.synchronizeDecl()
		return nil
	}
	ty := p.parseTypeExpr()
	if _, ok := p.expect(token.Assign, "ELEN-PAR-0009", "expected '=' in global declaration"); !ok {
		p.synchronizeDecl()
		return nil
	}
	val := p.parseExpr(false)
	endSpan := nameTok.Span
	if val != nil {
		endSpan = val.NodeSpan()
	}
	p.expectStmtEnd()
	return &ast.GlobalDecl{
		Pub:     pub,
		Mutable: mutable,
		Name:    nameTok.Lexeme,
		Type:    ty,
		Value:   val,
		Span:    p.spanRange(startSpan, endSpan),
	}
}
