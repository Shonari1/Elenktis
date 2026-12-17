package parser

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (p *Parser) parseTypeDecl(pub bool, startSpan source.Span) *ast.TypeDecl {
	p.advance() // 'type'
	nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected type name")
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	var genParams []ast.GenericParam
	if p.cur().Kind == token.Lt {
		genParams = p.parseGenericParams()
	}

	decl := &ast.TypeDecl{
		Pub:           pub,
		Name:          nameTok.Lexeme,
		GenericParams: genParams,
	}

	switch p.cur().Kind {
	case token.KwStruct:
		body := p.parseStructDecl()
		if body == nil {
			p.synchronizeDecl()
			return nil
		}
		decl.Body = body
		decl.Span = p.spanRange(startSpan, body.Span)
	case token.KwEnum:
		body := p.parseEnumDecl()
		if body == nil {
			p.synchronizeDecl()
			return nil
		}
		decl.Body = body
		decl.Span = p.spanRange(startSpan, body.Span)
	case token.Assign:
		p.advance()
		ty := p.parseTypeExpr()
		endSpan := p.cur().Span
		if ty != nil {
			endSpan = ty.NodeSpan()
		}
		decl.Alias = ty
		decl.Span = p.spanRange(startSpan, endSpan)
		p.expectStmtEnd()
	default:
		p.errorAt(p.cur().Span, "ELEN-PAR-0009", fmt.Sprintf("expected 'struct', 'enum', or '=' in type declaration, got %s", p.cur().Kind))
		p.synchronizeDecl()
		return nil
	}
	return decl
}

func (p *Parser) parseStructDecl() *ast.StructDecl {
	start := p.advance() // 'struct'
	fields, endSpan, ok := p.parseStructFieldsBlock()
	if !ok {
		return nil
	}
	return &ast.StructDecl{
		Fields: fields,
		Span:   p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseStructFieldsBlock() ([]ast.StructField, source.Span, bool) {
	if _, ok := p.expect(token.LBrace, "ELEN-PAR-0005", "expected '{' to open struct fields"); !ok {
		return nil, source.Span{}, false
	}
	var fields []ast.StructField
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		fStart := p.cur().Span
		pub := false
		if p.cur().Kind == token.KwPub {
			pub = true
			p.advance()
		}
		nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected struct field name")
		if !ok {
			p.synchronizeStmt()
			if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
				p.advance()
			}
			p.skipSeparators()
			continue
		}
		if _, ok := p.expect(token.Colon, "ELEN-PAR-0009", "expected ':' after field name"); !ok {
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
		fields = append(fields, ast.StructField{
			Pub:  pub,
			Name: nameTok.Lexeme,
			Type: ty,
			Span: p.spanRange(fStart, endSpan),
		})
		if p.cur().Kind == token.Comma {
			p.advance()
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, ok := p.expect(token.RBrace, "ELEN-PAR-0009", "expected '}' to close struct fields")
	return fields, closeTok.Span, ok
}

func (p *Parser) parseEnumDecl() *ast.EnumDecl {
	start := p.advance() // 'enum'
	if _, ok := p.expect(token.LBrace, "ELEN-PAR-0005", "expected '{' to open enum variants"); !ok {
		return nil
	}
	var variants []ast.EnumVariant
	p.skipSeparators()
	for p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
		prevPos := p.pos
		nameTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected enum variant name")
		if !ok {
			p.synchronizeStmt()
			if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
				p.advance()
			}
			p.skipSeparators()
			continue
		}
		v := ast.EnumVariant{
			Name:        nameTok.Lexeme,
			VariantKind: ast.EnumVariantUnit,
			Span:        nameTok.Span,
		}
		if p.cur().Kind == token.LParen {
			p.advance()
			v.VariantKind = ast.EnumVariantTuple
			p.skipNewlines()
			if p.cur().Kind != token.RParen {
				v.TupleTypes = p.parseTypeList(token.RParen)
			}
			closeParen, _ := p.expect(token.RParen, "ELEN-PAR-0009", "expected ')' after enum tuple payload")
			v.Span = p.spanRange(nameTok.Span, closeParen.Span)
		} else if p.cur().Kind == token.LBrace {
			v.VariantKind = ast.EnumVariantStruct
			fields, endSpan, _ := p.parseStructFieldsBlock()
			v.Fields = fields
			v.Span = p.spanRange(nameTok.Span, endSpan)
		}
		variants = append(variants, v)
		if p.cur().Kind == token.Comma {
			p.advance()
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.RBrace && p.cur().Kind != token.EOF {
			p.advance()
		}
	}
	closeTok, _ := p.expect(token.RBrace, "ELEN-PAR-0009", "expected '}' to close enum declaration")
	return &ast.EnumDecl{
		Variants: variants,
		Span:     p.spanRange(start.Span, closeTok.Span),
	}
}

func (p *Parser) parseTypeExpr() ast.TypeExpr {
	return p.parseTypeExprWithMode(false)
}

func (p *Parser) parseTypeExprNoTrailingPipe() ast.TypeExpr {
	return p.parseTypeExprWithMode(true)
}

func (p *Parser) parseTypeExprWithMode(stopAtLambdaPipe bool) ast.TypeExpr {
	first := p.parsePostfixType()
	if first == nil || p.cur().Kind != token.Pipe {
		return first
	}
	if stopAtLambdaPipe && !canStartType(p.peek(1).Kind) {
		return first
	}
	opts := []ast.TypeExpr{first}
	endSpan := first.NodeSpan()
	for p.cur().Kind == token.Pipe {
		if stopAtLambdaPipe && !canStartType(p.peek(1).Kind) {
			break
		}
		p.advance()
		next := p.parsePostfixType()
		if next == nil {
			break
		}
		opts = append(opts, next)
		endSpan = next.NodeSpan()
	}
	return &ast.UnionType{
		Options: opts,
		Span:    p.spanRange(first.NodeSpan(), endSpan),
	}
}

func canStartType(k token.Kind) bool {
	return k == token.Ident || k.IsProxyKeyword() || k == token.LBracket || k == token.LParen
}

func (p *Parser) parsePostfixType() ast.TypeExpr {
	base := p.parsePrimaryType()
	if base == nil {
		return nil
	}
	if p.cur().Kind == token.Question {
		q := p.advance()
		return &ast.OptionalType{
			Inner: base,
			Span:  p.spanRange(base.NodeSpan(), q.Span),
		}
	}
	return base
}

func (p *Parser) parsePrimaryType() ast.TypeExpr {
	if !p.enterNesting(p.cur().Span) {
		return nil
	}
	defer p.leaveNesting()

	if p.cur().Kind == token.Ident || p.cur().Kind.IsProxyKeyword() {
		qn, ok := p.parseQualifiedName()
		if !ok {
			return nil
		}
		endSpan := qn.Span
		var typeArgs []ast.TypeExpr
		if p.cur().Kind == token.Lt {
			p.advance()
			p.skipNewlines()
			if p.cur().Kind == token.Gt {
				p.errorAt(p.cur().Span, "ELEN-PAR-0006", "type argument list cannot be empty")
				p.advance()
			} else {
				typeArgs = p.parseTypeList(token.Gt)
				gtTok, _ := p.expect(token.Gt, "ELEN-PAR-0009", "expected '>' closing type arguments")
				endSpan = gtTok.Span
			}
		}
		return &ast.NamedType{
			Name:     qn,
			TypeArgs: typeArgs,
			Span:     p.spanRange(qn.Span, endSpan),
		}
	}

	switch p.cur().Kind {
	case token.LBracket:
		openTok := p.advance()
		p.skipNewlines()
		elem := p.parseTypeExpr()
		p.skipNewlines()
		closeTok, _ := p.expect(token.RBracket, "ELEN-PAR-0009", "expected ']' closing array type")
		return &ast.ArrayType{
			Elem: elem,
			Span: p.spanRange(openTok.Span, closeTok.Span),
		}
	case token.LParen:
		openTok := p.advance()
		p.skipNewlines()
		var elems []ast.TypeExpr
		if p.cur().Kind != token.RParen {
			elems = p.parseTypeList(token.RParen)
		}
		closeTok, _ := p.expect(token.RParen, "ELEN-PAR-0009", "expected ')' closing tuple type")
		return &ast.TupleType{
			Elements: elems,
			Span:     p.spanRange(openTok.Span, closeTok.Span),
		}
	default:
		p.errorAt(p.cur().Span, "ELEN-PAR-0009", fmt.Sprintf("expected type expression, got %s", p.cur().Kind))
		return nil
	}
}

func (p *Parser) parseTypeList(closing token.Kind) []ast.TypeExpr {
	var list []ast.TypeExpr
	p.skipNewlines()
	for p.cur().Kind != closing && p.cur().Kind != token.EOF {
		ty := p.parseTypeExpr()
		if ty == nil {
			break
		}
		list = append(list, ty)
		p.skipNewlines()
		if p.cur().Kind == token.Comma {
			p.advance()
			p.skipNewlines()
			continue
		}
		break
	}
	return list
}
