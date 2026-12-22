package parser

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (p *Parser) parseBackendDecl(pub bool, startSpan source.Span) *ast.BackendDecl {
	p.advance() // 'backend'
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0007", "expected backend name")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	openTok, ok := p.expect(token.LBrace, "ELEN-PAR-0007", "expected '{' to open backend declaration")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	if !p.enterNesting(openTok.Span) {
		return nil
	}
	defer p.leaveNesting()
	decl := &ast.BackendDecl{
		Pub:  pub,
		Name: nameTok.Lexeme,
	}
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		if p.peek(1).Kind == token.LBrace {
			if blk, ok := p.parsePolicyBlock(); ok {
				decl.Policies = append(decl.Policies, blk)
			} else {
				p.synchronizeStmt()
			}
		} else if prop, ok := p.parsePropertyAssign(); ok {
			decl.Properties = append(decl.Properties, prop)
		} else {
			p.synchronizeStmt()
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0007", "expected '}' to close backend declaration")
	decl.Span = p.spanRange(startSpan, closeTok.Span)
	return decl
}

func (p *Parser) parseProxyDecl(pub bool, startSpan source.Span) *ast.ProxyDecl {
	p.advance() // 'proxy'
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0007", "expected proxy name")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	openTok, ok := p.expect(token.LBrace, "ELEN-PAR-0007", "expected '{' to open proxy declaration")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	if !p.enterNesting(openTok.Span) {
		return nil
	}
	defer p.leaveNesting()

	decl := &ast.ProxyDecl{
		Pub:  pub,
		Name: nameTok.Lexeme,
	}

	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		switch p.cur().Kind {
		case token.KwLimits:
			decl.Limits = p.parseLimitsDecl()
		case token.KwRequest:
			if req := p.parseRequestDecl(); req != nil {
				decl.Requests = append(decl.Requests, req)
			}
		case token.KwHook:
			if hk, ok := p.parseHookDecl(); ok {
				decl.Hooks = append(decl.Hooks, hk)
			}
		default:
			if p.peek(1).Kind == token.LBrace {
				if blk, ok := p.parsePolicyBlock(); ok {
					decl.Policies = append(decl.Policies, blk)
				} else {
					p.synchronizeStmt()
				}
			} else if prop, ok := p.parsePropertyAssign(); ok {
				decl.Properties = append(decl.Properties, prop)
			} else {
				p.synchronizeStmt()
			}
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0007", "expected '}' to close proxy declaration")
	decl.Span = p.spanRange(startSpan, closeTok.Span)
	return decl
}

func (p *Parser) parseLimitsDecl() *ast.LimitsDecl {
	start := p.advance() // 'limits'
	if _, ok := p.expect(token.LBrace, "ELEN-PAR-0007", "expected '{' to open limits block"); !ok {
		return nil
	}
	props, closeTok := p.parsePropertyBlock()
	return &ast.LimitsDecl{
		Properties: props,
		Span:       p.spanRange(start.Span, closeTok.Span),
	}
}

func (p *Parser) parseHookDecl() (ast.HookDecl, bool) {
	start := p.advance() // 'hook'
	stageTok, ok := p.expectIdentOrContextual("expected hook stage name")
	if !ok {
		p.synchronizeStmt()
		return ast.HookDecl{}, false
	}
	if _, ok := p.expect(token.Assign, "ELEN-PAR-0007", "expected '=' in hook declaration"); !ok {
		p.synchronizeStmt()
		return ast.HookDecl{}, false
	}
	target := p.parseExpr(false)
	endSpan := stageTok.Span
	if target != nil {
		endSpan = target.NodeSpan()
	}
	p.expectStmtEnd()
	return ast.HookDecl{
		Stage:  stageTok.Lexeme,
		Target: target,
		Span:   p.spanRange(start.Span, endSpan),
	}, true
}

func (p *Parser) parseRequestDecl() *ast.RequestDecl {
	start := p.advance() // 'request'
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0007", "expected request blueprint name")
	if !ok {
		p.synchronizeStmt()
		return nil
	}
	openTok, ok := p.expect(token.LBrace, "ELEN-PAR-0007", "expected '{' to open request declaration")
	if !ok {
		p.synchronizeStmt()
		return nil
	}
	if !p.enterNesting(openTok.Span) {
		return nil
	}
	defer p.leaveNesting()

	req := &ast.RequestDecl{Name: nameTok.Lexeme}
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		switch p.cur().Kind {
		case token.KwBody:
			if p.peek(1).Kind == token.Assign {
				if prop, ok := p.parsePropertyAssign(); ok {
					req.Properties = append(req.Properties, prop)
				}
			} else {
				req.Body = p.parseSchemaBlock(ast.SchemaBody)
			}
		case token.KwQuery:
			if p.peek(1).Kind == token.Assign {
				if prop, ok := p.parsePropertyAssign(); ok {
					req.Properties = append(req.Properties, prop)
				}
			} else {
				req.Query = p.parseSchemaBlock(ast.SchemaQuery)
			}
		case token.KwHeaders:
			if p.peek(1).Kind == token.Assign {
				if prop, ok := p.parsePropertyAssign(); ok {
					req.Properties = append(req.Properties, prop)
				}
			} else {
				req.Headers = p.parseSchemaBlock(ast.SchemaHeaders)
			}
		case token.KwReplayProtection:
			req.Replay = p.parseReplayDecl()
		case token.KwAuthorize:
			authStart := p.advance()
			blk := p.parseBlock("ELEN-PAR-0007", "expected '{' to open authorize block")
			endSpan := authStart.Span
			if blk != nil {
				endSpan = blk.Span
			}
			req.Authorize = &ast.AuthorizeDecl{
				Body: blk,
				Span: p.spanRange(authStart.Span, endSpan),
			}
		default:
			if p.peek(1).Kind == token.LBrace {
				if blk, ok := p.parsePolicyBlock(); ok {
					req.Policies = append(req.Policies, blk)
				} else {
					p.synchronizeStmt()
				}
			} else if prop, ok := p.parsePropertyAssign(); ok {
				req.Properties = append(req.Properties, prop)
			} else {
				p.synchronizeStmt()
			}
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0007", "expected '}' to close request declaration")
	req.Span = p.spanRange(start.Span, closeTok.Span)
	return req
}

func (p *Parser) parseSchemaBlock(sec ast.SchemaSectionKind) *ast.SchemaBlock {
	start := p.advance()
	if _, ok := p.expect(token.LBrace, "ELEN-PAR-0007", "expected '{' to open schema block"); !ok {
		return nil
	}
	var fields []ast.SchemaField
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		nameTok, ok := p.expectIdentOrContextual("expected schema field name")
		if !ok {
			p.synchronizeStmt()
			if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
				p.advance()
			}
			p.skipSeparators()
			continue
		}
		if _, ok := p.expect(token.Colon, "ELEN-PAR-0007", "expected ':' after schema field name"); !ok {
			p.synchronizeStmt()
			if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
				p.advance()
			}
			p.skipSeparators()
			continue
		}
		ty := p.parseTypeExpr()
		endSpan := nameTok.Span
		if ty != nil {
			endSpan = ty.NodeSpan()
		}
		var constraint ast.Expr
		if p.cur().Kind == token.KwWhere {
			p.advance()
			constraint = p.parseExpr(false)
			if constraint != nil {
				endSpan = constraint.NodeSpan()
			}
		}
		fields = append(fields, ast.SchemaField{
			Name:       nameTok.Lexeme,
			Type:       ty,
			Constraint: constraint,
			Span:       p.spanRange(nameTok.Span, endSpan),
		})
		if p.cur().Kind == token.Comma {
			p.advance()
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0007", "expected '}' to close schema block")
	return &ast.SchemaBlock{
		Section: sec,
		Fields:  fields,
		Span:    p.spanRange(start.Span, closeTok.Span),
	}
}

func (p *Parser) parseReplayDecl() *ast.ReplayDecl {
	start := p.advance() // 'replay_protection'
	if _, ok := p.expect(token.LBrace, "ELEN-PAR-0007", "expected '{' to open replay_protection block"); !ok {
		return nil
	}
	props, closeTok := p.parsePropertyBlock()
	return &ast.ReplayDecl{
		Properties: props,
		Span:       p.spanRange(start.Span, closeTok.Span),
	}
}

func (p *Parser) parsePropertyBlock() ([]ast.PropertyAssign, token.Token) {
	var props []ast.PropertyAssign
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		if prop, ok := p.parsePropertyAssign(); ok {
			props = append(props, prop)
		} else {
			p.synchronizeStmt()
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0007", "expected '}' to close property block")
	return props, closeTok
}

func (p *Parser) parsePolicyBlock() (ast.PolicyBlock, bool) {
	nameTok, ok := p.expectIdentOrContextual("expected policy block name")
	if !ok {
		return ast.PolicyBlock{}, false
	}
	openTok, ok := p.expect(token.LBrace, "ELEN-PAR-0007", fmt.Sprintf("expected '{' to open %q policy block", nameTok.Lexeme))
	if !ok {
		return ast.PolicyBlock{}, false
	}
	if !p.enterNesting(openTok.Span) {
		return ast.PolicyBlock{}, false
	}
	defer p.leaveNesting()
	props, closeTok := p.parsePropertyBlock()
	return ast.PolicyBlock{
		Name:       nameTok.Lexeme,
		Properties: props,
		Span:       p.spanRange(nameTok.Span, closeTok.Span),
	}, true
}

func (p *Parser) parsePropertyAssign() (ast.PropertyAssign, bool) {
	keyTok, ok := p.expectIdentOrContextual("expected property name")
	if !ok {
		return ast.PropertyAssign{}, false
	}
	if _, ok := p.expect(token.Assign, "ELEN-PAR-0007", fmt.Sprintf("expected '=' after property %q", keyTok.Lexeme)); !ok {
		return ast.PropertyAssign{}, false
	}
	val := p.parseExpr(false)
	endSpan := keyTok.Span
	if val != nil {
		endSpan = val.NodeSpan()
	}
	p.expectStmtEnd()
	return ast.PropertyAssign{
		Name:  keyTok.Lexeme,
		Value: val,
		Span:  p.spanRange(keyTok.Span, endSpan),
	}, true
}
