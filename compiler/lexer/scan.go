package lexer

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (l *Lexer) scanLineComment() token.Token {
	start := l.pos
	kind := token.LineComment
	if strings.HasPrefix(l.src[l.pos:], "///") {
		kind = token.DocComment
	}
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		l.pos++
	}
	return token.Token{
		Kind:   kind,
		Lexeme: l.src[start:l.pos],
		Span:   l.sf.SpanFromOffsets(start, l.pos),
	}
}

func (l *Lexer) scanBlockComment() (token.Token, bool) {
	start := l.pos
	l.pos += 2 // skip /*
	for l.pos+1 < len(l.src) {
		if l.src[l.pos] == '*' && l.src[l.pos+1] == '/' {
			l.pos += 2
			return token.Token{
				Kind:   token.BlockComment,
				Lexeme: l.src[start:l.pos],
				Span:   l.sf.SpanFromOffsets(start, l.pos),
			}, true
		}
		l.pos++
	}
	l.pos = len(l.src)
	span := l.sf.SpanFromOffsets(start, l.pos)
	l.diags.Add(source.NewDiagnostic("ELEN-LEX-0005", source.SeverityError,
		"unterminated block comment", span))
	return token.Token{Kind: token.Illegal, Lexeme: l.src[start:l.pos], Span: span}, false
}

func (l *Lexer) scanStringOrBytes(isBytes bool) token.Token {
	start := l.pos
	if isBytes {
		l.pos++ // skip 'b'
	}
	l.pos++ // skip opening '"'
	contentStart := l.pos
	closed := false

	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '"' {
			closed = true
			l.pos++
			break
		}
		if c == '\n' {
			// Unterminated on this line; stop before '\n' for clean line recovery.
			break
		}
		if c == '\\' {
			if l.pos+1 < len(l.src) && l.src[l.pos+1] != '\n' {
				l.pos += 2
				continue
			}
			l.pos++
			break
		}
		_, w := utf8.DecodeRuneInString(l.src[l.pos:])
		l.pos += w
	}

	span := l.sf.SpanFromOffsets(start, l.pos)
	if !closed {
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0004", source.SeverityError,
			"unterminated string literal", span))
		return token.Token{Kind: token.Illegal, Lexeme: l.src[start:l.pos], Span: span}
	}

	interior := l.src[contentStart : l.pos-1]
	if len(interior) > l.limits.MaxStringBytes {
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0008", source.SeverityError,
			fmt.Sprintf("string literal exceeds maximum size (%d bytes)", l.limits.MaxStringBytes), span))
		return token.Token{Kind: token.Illegal, Lexeme: l.src[start:l.pos], Span: span}
	}

	if _, err := token.UnescapeString(interior); err != nil {
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0003", source.SeverityError,
			err.Error(), span))
		return token.Token{Kind: token.Illegal, Lexeme: l.src[start:l.pos], Span: span}
	}

	kind := token.StringLit
	if isBytes {
		kind = token.BytesLit
	}
	return token.Token{Kind: kind, Lexeme: l.src[start:l.pos], Span: span}
}

func (l *Lexer) scanNumberOrUnit() token.Token {
	start := l.pos

	// Hex or binary integer literal: 0x... / 0b...
	if l.src[l.pos] == '0' && l.pos+1 < len(l.src) && (l.src[l.pos+1] == 'x' || l.src[l.pos+1] == 'X' || l.src[l.pos+1] == 'b' || l.src[l.pos+1] == 'B') {
		l.pos += 2
		for l.pos < len(l.src) && (isASCIIAlphaNum(l.src[l.pos]) || l.src[l.pos] == '_') {
			l.pos++
		}
		lex := l.src[start:l.pos]
		span := l.sf.SpanFromOffsets(start, l.pos)
		if !token.IsValidIntLiteral(lex) {
			l.diags.Add(source.NewDiagnostic("ELEN-LEX-0002", source.SeverityError,
				fmt.Sprintf("malformed integer literal %q", lex), span))
			return token.Token{Kind: token.Illegal, Lexeme: lex, Span: span}
		}
		return token.Token{Kind: token.IntLit, Lexeme: lex, Span: span}
	}

	// Decimal integer, float, duration, or size literal.
	for l.pos < len(l.src) && (isASCIIDigit(l.src[l.pos]) || l.src[l.pos] == '_') {
		l.pos++
	}

	hasDot := false
	hasExp := false

	// Fractional part: consume '.' if followed by digit or '_' (or trailing '.' not followed by ident).
	if l.pos < len(l.src) && l.src[l.pos] == '.' {
		if l.pos+1 < len(l.src) && (isASCIIDigit(l.src[l.pos+1]) || l.src[l.pos+1] == '_') {
			hasDot = true
			l.pos++
			for l.pos < len(l.src) && (isASCIIDigit(l.src[l.pos]) || l.src[l.pos] == '_') {
				l.pos++
			}
		} else if l.pos+1 >= len(l.src) || !isASCIIIdentStart(l.src[l.pos+1]) {
			hasDot = true
			l.pos++
		}
	}

	// Exponent part: e/E[+-]?digits (only if no unit suffix like 10ms, or if followed by +/- or digit).
	if l.pos < len(l.src) && (l.src[l.pos] == 'e' || l.src[l.pos] == 'E') {
		if hasDot || (l.pos+1 < len(l.src) && (isASCIIDigit(l.src[l.pos+1]) || l.src[l.pos+1] == '+' || l.src[l.pos+1] == '-')) {
			hasExp = true
			l.pos++
			if l.pos < len(l.src) && (l.src[l.pos] == '+' || l.src[l.pos] == '-') {
				l.pos++
			}
			for l.pos < len(l.src) && (isASCIIDigit(l.src[l.pos]) || l.src[l.pos] == '_') {
				l.pos++
			}
		}
	}

	// Trailing alphabetic suffix (duration/size unit or invalid suffix).
	if !hasDot && !hasExp && l.pos < len(l.src) && isASCIIAlpha(l.src[l.pos]) {
		for l.pos < len(l.src) && (isASCIIAlphaNum(l.src[l.pos]) || l.src[l.pos] == '_') {
			l.pos++
		}
		lex := l.src[start:l.pos]
		span := l.sf.SpanFromOffsets(start, l.pos)
		if _, err := token.ParseDurationLiteral(lex); err == nil {
			return token.Token{Kind: token.DurationLit, Lexeme: lex, Span: span}
		}
		if _, err := token.ParseSizeLiteral(lex); err == nil {
			return token.Token{Kind: token.SizeLit, Lexeme: lex, Span: span}
		}
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0006", source.SeverityError,
			fmt.Sprintf("invalid duration or size literal %q", lex), span))
		return token.Token{Kind: token.Illegal, Lexeme: lex, Span: span}
	}

	lex := l.src[start:l.pos]
	span := l.sf.SpanFromOffsets(start, l.pos)
	if hasDot || hasExp {
		if !token.IsValidFloatLiteral(lex) {
			l.diags.Add(source.NewDiagnostic("ELEN-LEX-0002", source.SeverityError,
				fmt.Sprintf("malformed float literal %q", lex), span))
			return token.Token{Kind: token.Illegal, Lexeme: lex, Span: span}
		}
		return token.Token{Kind: token.FloatLit, Lexeme: lex, Span: span}
	}
	if !token.IsValidIntLiteral(lex) {
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0002", source.SeverityError,
			fmt.Sprintf("malformed integer literal %q", lex), span))
		return token.Token{Kind: token.Illegal, Lexeme: lex, Span: span}
	}
	return token.Token{Kind: token.IntLit, Lexeme: lex, Span: span}
}

func (l *Lexer) scanIdentifier() token.Token {
	start := l.pos
	l.pos++
	for l.pos < len(l.src) && isASCIIIdentCont(l.src[l.pos]) {
		l.pos++
	}
	lex := l.src[start:l.pos]
	return token.Token{
		Kind:   token.LookupIdent(lex),
		Lexeme: lex,
		Span:   l.sf.SpanFromOffsets(start, l.pos),
	}
}

func (l *Lexer) scanPunctuation() token.Token {
	start := l.pos
	rem := l.src[l.pos:]

	// Special `&mut` token when followed by a non-identifier boundary.
	if strings.HasPrefix(rem, "&mut") && (len(rem) == 4 || !isASCIIIdentCont(rem[4])) {
		l.pos += 4
		return token.Token{Kind: token.AmpMut, Lexeme: "&mut", Span: l.sf.SpanFromOffsets(start, l.pos)}
	}

	if len(rem) >= 2 {
		two := rem[:2]
		var kind token.Kind
		switch two {
		case "==":
			kind = token.EqEq
		case "!=":
			kind = token.BangEq
		case "<=":
			kind = token.LtEq
		case ">=":
			kind = token.GtEq
		case "&&":
			kind = token.AndAnd
		case "||":
			kind = token.OrOr
		case "+=":
			kind = token.PlusAssign
		case "-=":
			kind = token.MinusAssign
		case "*=":
			kind = token.StarAssign
		case "/=":
			kind = token.SlashAssign
		case "%=":
			kind = token.PercentAssign
		case "->":
			kind = token.Arrow
		case "=>":
			kind = token.FatArrow
		}
		if kind != token.Illegal {
			l.pos += 2
			return token.Token{Kind: kind, Lexeme: two, Span: l.sf.SpanFromOffsets(start, l.pos)}
		}
	}

	b := rem[0]
	l.pos++
	var kind token.Kind
	switch b {
	case '=':
		kind = token.Assign
	case '!':
		kind = token.Bang
	case '<':
		kind = token.Lt
	case '>':
		kind = token.Gt
	case '+':
		kind = token.Plus
	case '-':
		kind = token.Minus
	case '*':
		kind = token.Star
	case '/':
		kind = token.Slash
	case '%':
		kind = token.Percent
	case '&':
		kind = token.Amp
	case '?':
		kind = token.Question
	case '(':
		kind = token.LParen
	case ')':
		kind = token.RParen
	case '{':
		kind = token.LBrace
	case '}':
		kind = token.RBrace
	case '[':
		kind = token.LBracket
	case ']':
		kind = token.RBracket
	case ',':
		kind = token.Comma
	case '.':
		kind = token.Dot
	case ':':
		kind = token.Colon
	case ';':
		kind = token.Semicolon
	case '|':
		kind = token.Pipe
	default:
		span := l.sf.SpanFromOffsets(start, l.pos)
		l.diags.Add(source.NewDiagnostic("ELEN-LEX-0001", source.SeverityError,
			fmt.Sprintf("unexpected character %q", b), span))
		return token.Token{Kind: token.Illegal, Lexeme: string(b), Span: span}
	}
	return token.Token{Kind: kind, Lexeme: string(b), Span: l.sf.SpanFromOffsets(start, l.pos)}
}

func isASCIIDigit(b byte) bool      { return b >= '0' && b <= '9' }
func isASCIIAlpha(b byte) bool      { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }
func isASCIIAlphaNum(b byte) bool   { return isASCIIAlpha(b) || isASCIIDigit(b) }
func isASCIIIdentStart(b byte) bool { return isASCIIAlpha(b) || b == '_' }
func isASCIIIdentCont(b byte) bool  { return isASCIIIdentStart(b) || isASCIIDigit(b) }
