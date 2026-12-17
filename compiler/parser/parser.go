// Package parser implements the recursive-descent declaration/statement parser
// and Pratt expression parser for Elenktis 1.0 with diagnostic recovery.
package parser

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/lexer"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// Parser parses a token stream into a typed *ast.File.
type Parser struct {
	tokens   []token.Token
	comments []token.Token
	pos      int
	limits   token.SourceLimits
	diags    *source.DiagnosticBag
	depth    int
	filePath string
}

// Parse lexes and parses sf into an *ast.File, recording diagnostics in bag.
func Parse(sf *source.SourceFile, limits token.SourceLimits, bag *source.DiagnosticBag) *ast.File {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	if limits.MaxNestingDepth <= 0 {
		limits = token.DefaultSourceLimits()
	}
	lexRes := lexer.Tokenize(sf, limits, bag)
	p := &Parser{
		tokens:   lexRes.Tokens,
		comments: lexRes.Comments,
		limits:   limits,
		diags:    bag,
		filePath: sf.Path,
	}
	return p.parseFile()
}

func (p *Parser) cur() token.Token {
	if p.pos >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[p.pos]
}

func (p *Parser) peek(offset int) token.Token {
	idx := p.pos + offset
	if idx < 0 {
		idx = 0
	}
	if idx >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[idx]
}

func (p *Parser) advance() token.Token {
	tok := p.cur()
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return tok
}

func (p *Parser) skipSeparators() {
	for p.cur().Kind == token.Newline || p.cur().Kind == token.Semicolon {
		p.advance()
	}
}

func (p *Parser) skipNewlines() {
	for p.cur().Kind == token.Newline {
		p.advance()
	}
}

func (p *Parser) expect(kind token.Kind, code, msg string) (token.Token, bool) {
	if p.cur().Kind == kind {
		return p.advance(), true
	}
	p.errorAt(p.cur().Span, code, fmt.Sprintf("%s (got %s)", msg, p.cur().Kind))
	return p.cur(), false
}

func (p *Parser) errorAt(span source.Span, code, msg string) {
	p.diags.Add(source.NewDiagnostic(code, source.SeverityError, msg, span))
}

func (p *Parser) enterNesting(span source.Span) bool {
	p.depth++
	if p.depth > p.limits.MaxNestingDepth {
		p.errorAt(span, "ELEN-PAR-0008", fmt.Sprintf("syntax nesting depth exceeds maximum (%d)", p.limits.MaxNestingDepth))
		return false
	}
	return true
}

func (p *Parser) leaveNesting() {
	if p.depth > 0 {
		p.depth--
	}
}

func (p *Parser) spanRange(start, end source.Span) source.Span {
	return source.Span{
		File:  p.filePath,
		Start: start.Start,
		End:   end.End,
	}
}

func (p *Parser) synchronizeDecl() {
	for p.cur().Kind != token.EOF {
		switch p.cur().Kind {
		case token.Newline, token.Semicolon:
			p.advance()
			p.skipSeparators()
			return
		case token.KwPub, token.KwAsync, token.KwFn, token.KwType,
			token.KwConst, token.KwLet, token.KwVar, token.KwBackend, token.KwProxy:
			return
		default:
			p.advance()
		}
	}
}

func (p *Parser) synchronizeStmt() {
	for p.cur().Kind != token.EOF {
		switch p.cur().Kind {
		case token.Newline, token.Semicolon:
			p.advance()
			return
		case token.RBrace:
			return
		case token.KwLet, token.KwVar, token.KwReturn, token.KwIf,
			token.KwWhile, token.KwFor, token.KwMatch, token.KwBreak,
			token.KwContinue, token.KwDefer:
			return
		default:
			p.advance()
		}
	}
}

func (p *Parser) expectStmtEnd() {
	switch p.cur().Kind {
	case token.Newline, token.Semicolon:
		p.skipSeparators()
	case token.RBrace, token.EOF:
		return
	default:
		p.errorAt(p.cur().Span, "ELEN-PAR-0009", fmt.Sprintf("expected newline or ';' after statement, got %s", p.cur().Kind))
		p.synchronizeStmt()
	}
}

func (p *Parser) parseFile() *ast.File {
	startSpan := p.cur().Span
	file := &ast.File{
		Comments: p.comments,
		Span:     startSpan,
	}

	p.skipSeparators()

	if p.cur().Kind != token.KwModule {
		p.errorAt(p.cur().Span, "ELEN-PAR-0001", "source file must begin with a 'module' declaration")
	} else {
		file.Module = p.parseModuleDecl()
		p.expectStmtEnd()
	}

	p.skipSeparators()
	for p.cur().Kind == token.KwImport {
		imp := p.parseImportDecl()
		if imp != nil {
			file.Imports = append(file.Imports, imp)
		}
		p.expectStmtEnd()
		p.skipSeparators()
	}

	for p.cur().Kind != token.EOF {
		prevPos := p.pos
		p.skipSeparators()
		if p.cur().Kind == token.EOF {
			break
		}
		if p.cur().Kind == token.KwModule {
			p.errorAt(p.cur().Span, "ELEN-PAR-0002", "multiple 'module' declarations are not allowed in a single file")
			p.advance()
			p.synchronizeDecl()
			continue
		}
		if p.cur().Kind == token.KwImport {
			p.errorAt(p.cur().Span, "ELEN-PAR-0009", "'import' declarations must appear before other declarations")
			_ = p.parseImportDecl()
			p.synchronizeDecl()
			continue
		}
		decl := p.parseDeclaration()
		if decl != nil {
			file.Decls = append(file.Decls, decl)
		}
		p.skipSeparators()
		if p.pos == prevPos && p.cur().Kind != token.EOF {
			p.advance()
		}
	}

	file.Span = p.spanRange(startSpan, p.cur().Span)
	return file
}

func (p *Parser) parseModuleDecl() *ast.ModuleDecl {
	start := p.advance() // 'module'
	qn, ok := p.parseQualifiedName()
	if !ok {
		return &ast.ModuleDecl{Span: start.Span}
	}
	return &ast.ModuleDecl{
		Name: qn,
		Span: p.spanRange(start.Span, qn.Span),
	}
}

func (p *Parser) parseImportDecl() *ast.ImportDecl {
	start := p.advance() // 'import'
	qn, ok := p.parseQualifiedName()
	if !ok {
		p.synchronizeDecl()
		return nil
	}
	endSpan := qn.Span
	alias := ""
	if p.cur().Kind == token.KwAs {
		p.advance()
		idTok, ok := p.expect(token.Ident, "ELEN-PAR-0009", "expected alias identifier after 'as'")
		if !ok {
			p.synchronizeDecl()
			return nil
		}
		alias = idTok.Lexeme
		endSpan = idTok.Span
	}
	return &ast.ImportDecl{
		Path:  qn,
		Alias: alias,
		Span:  p.spanRange(start.Span, endSpan),
	}
}

func (p *Parser) parseQualifiedName() (ast.QualifiedName, bool) {
	first, ok := p.expectIdentOrContextual("expected identifier in qualified name")
	if !ok {
		return ast.QualifiedName{}, false
	}
	parts := []string{first.Lexeme}
	endSpan := first.Span
	for p.cur().Kind == token.Dot {
		p.advance()
		next, ok := p.expectIdentOrContextual("expected identifier after '.'")
		if !ok {
			return ast.QualifiedName{Parts: parts, Span: p.spanRange(first.Span, endSpan)}, false
		}
		parts = append(parts, next.Lexeme)
		endSpan = next.Span
	}
	return ast.QualifiedName{
		Parts: parts,
		Span:  p.spanRange(first.Span, endSpan),
	}, true
}
