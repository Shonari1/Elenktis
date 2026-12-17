// Package lexer implements UTF-8 lexical scanning for Elenktis 1.0 with
// byte-offset/line/column source spans and configurable resource bounds.
package lexer

import (
	"fmt"
	"unicode/utf8"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// Result holds the scanned non-trivia token stream and retained comment trivia.
type Result struct {
	Tokens   []token.Token
	Comments []token.Token
}

// Lexer scans a validated UTF-8 SourceFile into tokens.
type Lexer struct {
	sf         *source.SourceFile
	src        string
	pos        int
	limits     token.SourceLimits
	diags      *source.DiagnosticBag
	delimStack []byte // tracks open '(', '[', '{' nesting for newline suppression & MaxNestingDepth
	lastKind   token.Kind
}

// Tokenize lexes sf using the supplied limits and records diagnostics in bag.
func Tokenize(sf *source.SourceFile, limits token.SourceLimits, bag *source.DiagnosticBag) Result {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	if limits.MaxFileBytes <= 0 || limits.MaxTokens <= 0 || limits.MaxNestingDepth <= 0 || limits.MaxStringBytes <= 0 {
		defaults := token.DefaultSourceLimits()
		if limits.MaxFileBytes <= 0 {
			limits.MaxFileBytes = defaults.MaxFileBytes
		}
		if limits.MaxTokens <= 0 {
			limits.MaxTokens = defaults.MaxTokens
		}
		if limits.MaxNestingDepth <= 0 {
			limits.MaxNestingDepth = defaults.MaxNestingDepth
		}
		if limits.MaxStringBytes <= 0 {
			limits.MaxStringBytes = defaults.MaxStringBytes
		}
	}

	if len(sf.Content) > limits.MaxFileBytes {
		span := sf.SpanFromOffsets(0, 0)
		bag.Add(source.NewDiagnostic("ELEN-LEX-0007", source.SeverityError,
			fmt.Sprintf("source file size (%d bytes) exceeds limit (%d bytes)", len(sf.Content), limits.MaxFileBytes), span))
		return Result{Tokens: []token.Token{{Kind: token.EOF, Span: span}}}
	}
	if !utf8.Valid(sf.Content) {
		span := sf.SpanFromOffsets(0, 0)
		bag.Add(source.NewDiagnostic("ELEN-LEX-0001", source.SeverityError, "source content is not valid UTF-8", span))
		return Result{Tokens: []token.Token{{Kind: token.EOF, Span: span}}}
	}

	l := &Lexer{
		sf:       sf,
		src:      string(sf.Content),
		limits:   limits,
		diags:    bag,
		lastKind: token.EOF,
	}
	return l.scanAll()
}

func (l *Lexer) scanAll() Result {
	tokens := make([]token.Token, 0, 128)
	comments := make([]token.Token, 0, 16)

	emit := func(tok token.Token) bool {
		if len(tokens) >= l.limits.MaxTokens {
			l.diags.Add(source.NewDiagnostic("ELEN-LEX-0007", source.SeverityError,
				fmt.Sprintf("token count exceeds maximum limit (%d)", l.limits.MaxTokens), tok.Span))
			return false
		}
		tokens = append(tokens, tok)
		l.lastKind = tok.Kind
		return true
	}

	for l.pos < len(l.src) {
		b := l.src[l.pos]

		// Horizontal whitespace & CR.
		if b == ' ' || b == '\t' || b == '\r' {
			l.pos++
			continue
		}

		// Significant newlines (suppressed inside innermost () / [] or after continuation operators).
		if b == '\n' {
			start := l.pos
			l.pos++
			inParens := len(l.delimStack) > 0 && l.delimStack[len(l.delimStack)-1] != '{'
			if !inParens && l.lastKind != token.EOF && l.lastKind != token.Newline && l.lastKind != token.Semicolon && !l.lastKind.IsLineContinuationSuffix() {
				if !emit(token.Token{Kind: token.Newline, Lexeme: "\n", Span: l.sf.SpanFromOffsets(start, l.pos)}) {
					break
				}
			}
			continue
		}

		// Comments.
		if b == '/' && l.pos+1 < len(l.src) {
			next := l.src[l.pos+1]
			if next == '/' {
				tok := l.scanLineComment()
				comments = append(comments, tok)
				continue
			}
			if next == '*' {
				tok, ok := l.scanBlockComment()
				if ok {
					comments = append(comments, tok)
				}
				continue
			}
		}

		// Bytes literal: b"..."
		if b == 'b' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '"' {
			tok := l.scanStringOrBytes(true)
			if !emit(tok) {
				break
			}
			continue
		}

		// String literal: "..."
		if b == '"' {
			tok := l.scanStringOrBytes(false)
			if !emit(tok) {
				break
			}
			continue
		}

		// Numeric, duration, and size literals.
		if isASCIIDigit(b) {
			tok := l.scanNumberOrUnit()
			if !emit(tok) {
				break
			}
			continue
		}

		// Identifiers and keywords.
		if isASCIIIdentStart(b) {
			tok := l.scanIdentifier()
			if !emit(tok) {
				break
			}
			continue
		}

		// Non-ASCII bytes outside comments/strings: reject cleanly as invalid identifier/char.
		if b >= 0x80 {
			start := l.pos
			for l.pos < len(l.src) {
				r, w := utf8.DecodeRuneInString(l.src[l.pos:])
				if r < 0x80 {
					break
				}
				l.pos += w
			}
			span := l.sf.SpanFromOffsets(start, l.pos)
			l.diags.Add(source.NewDiagnostic("ELEN-LEX-0001", source.SeverityError,
				fmt.Sprintf("invalid non-ASCII identifier or character %q", l.src[start:l.pos]), span))
			if !emit(token.Token{Kind: token.Illegal, Lexeme: l.src[start:l.pos], Span: span}) {
				break
			}
			continue
		}

		// Operators and delimiters.
		tok := l.scanPunctuation()
		switch tok.Kind {
		case token.LParen:
			l.delimStack = append(l.delimStack, '(')
			l.checkNesting(tok.Span)
		case token.LBracket:
			l.delimStack = append(l.delimStack, '[')
			l.checkNesting(tok.Span)
		case token.LBrace:
			l.delimStack = append(l.delimStack, '{')
			l.checkNesting(tok.Span)
		case token.RParen:
			l.popDelim('(')
		case token.RBracket:
			l.popDelim('[')
		case token.RBrace:
			l.popDelim('{')
		}
		if !emit(tok) {
			break
		}
	}

	eofSpan := l.sf.SpanFromOffsets(l.pos, l.pos)
	tokens = append(tokens, token.Token{Kind: token.EOF, Lexeme: "", Span: eofSpan})
	return Result{Tokens: tokens, Comments: comments}
}

func (l *Lexer) popDelim(open byte) {
	for i := len(l.delimStack) - 1; i >= 0; i-- {
		if l.delimStack[i] == open {
			l.delimStack = append(l.delimStack[:i], l.delimStack[i+1:]...)
			return
		}
	}
	if len(l.delimStack) > 0 {
		l.delimStack = l.delimStack[:len(l.delimStack)-1]
	}
}

func (l *Lexer) checkNesting(span source.Span) {
	if len(l.delimStack) > l.limits.MaxNestingDepth {
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0009", source.SeverityError,
			fmt.Sprintf("delimiter nesting depth exceeds limit (%d)", l.limits.MaxNestingDepth), span))
	}
}
