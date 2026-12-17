// Package token defines Elenktis 1.0 lexical token kinds, keywords,
// operator precedence, source rules, and the normative EBNF grammar table.
package token

import (
	"fmt"

	"elenktis/compiler/source"
)

// Kind identifies a lexical token class in Elenktis 1.0.
type Kind uint16

const (
	Illegal Kind = iota
	EOF
	Newline

	// Comments (retained for source maps, formatter, and docgen).
	LineComment
	BlockComment
	DocComment

	// Identifiers and literals.
	Ident
	IntLit
	FloatLit
	StringLit
	BytesLit
	DurationLit
	SizeLit

	// Core language keywords.
	KwModule
	KwImport
	KwAs
	KwPub
	KwAsync
	KwFn
	KwType
	KwStruct
	KwEnum
	KwConst
	KwLet
	KwVar
	KwMut
	KwReturn
	KwIf
	KwElse
	KwWhile
	KwFor
	KwIn
	KwMatch
	KwBreak
	KwContinue
	KwDefer
	KwAwait
	KwWhere
	KwTrue
	KwFalse
	KwNull

	// Proxy declaration keywords (normative Section 1.3 grammar terminals).
	KwBackend
	KwProxy
	KwLimits
	KwRequest
	KwBody
	KwQuery
	KwHeaders
	KwAuthorize
	KwReplayProtection
	KwHook

	// Operators.
	Assign        // =
	PlusAssign    // +=
	MinusAssign   // -=
	StarAssign    // *=
	SlashAssign   // /=
	PercentAssign // %=

	OrOr   // ||
	AndAnd // &&
	Bang   // !

	EqEq   // ==
	BangEq // !=
	Lt     // <
	LtEq   // <=
	Gt     // >
	GtEq   // >=

	Plus    // +
	Minus   // -
	Star    // *
	Slash   // /
	Percent // %

	Amp      // &
	AmpMut   // &mut (canonical borrow-mut token)
	Question // ?

	// Punctuation and delimiters.
	LParen    // (
	RParen    // )
	LBrace    // {
	RBrace    // }
	LBracket  // [
	RBracket  // ]
	Comma     // ,
	Dot       // .
	Colon     // :
	Semicolon // ;
	Pipe      // |
	Arrow     // ->
	FatArrow  // =>
)

// Token represents a single lexical token and its exact source span.
type Token struct {
	Kind   Kind        `json:"kind"`
	Lexeme string      `json:"lexeme"`
	Span   source.Span `json:"span"`
}

var kindNames = map[Kind]string{
	Illegal:            "ILLEGAL",
	EOF:                "EOF",
	Newline:            "NEWLINE",
	LineComment:        "LINE_COMMENT",
	BlockComment:       "BLOCK_COMMENT",
	DocComment:         "DOC_COMMENT",
	Ident:              "IDENT",
	IntLit:             "INT_LIT",
	FloatLit:           "FLOAT_LIT",
	StringLit:          "STRING_LIT",
	BytesLit:           "BYTES_LIT",
	DurationLit:        "DURATION_LIT",
	SizeLit:            "SIZE_LIT",
	KwModule:           "module",
	KwImport:           "import",
	KwAs:               "as",
	KwPub:              "pub",
	KwAsync:            "async",
	KwFn:               "fn",
	KwType:             "type",
	KwStruct:           "struct",
	KwEnum:             "enum",
	KwConst:            "const",
	KwLet:              "let",
	KwVar:              "var",
	KwMut:              "mut",
	KwReturn:           "return",
	KwIf:               "if",
	KwElse:             "else",
	KwWhile:            "while",
	KwFor:              "for",
	KwIn:               "in",
	KwMatch:            "match",
	KwBreak:            "break",
	KwContinue:         "continue",
	KwDefer:            "defer",
	KwAwait:            "await",
	KwWhere:            "where",
	KwTrue:             "true",
	KwFalse:            "false",
	KwNull:             "null",
	KwBackend:          "backend",
	KwProxy:            "proxy",
	KwLimits:           "limits",
	KwRequest:          "request",
	KwBody:             "body",
	KwQuery:            "query",
	KwHeaders:          "headers",
	KwAuthorize:        "authorize",
	KwReplayProtection: "replay_protection",
	KwHook:             "hook",
	Assign:             "=",
	PlusAssign:         "+=",
	MinusAssign:        "-=",
	StarAssign:         "*=",
	SlashAssign:        "/=",
	PercentAssign:      "%=",
	OrOr:               "||",
	AndAnd:             "&&",
	Bang:               "!",
	EqEq:               "==",
	BangEq:             "!=",
	Lt:                 "<",
	LtEq:               "<=",
	Gt:                 ">",
	GtEq:               ">=",
	Plus:               "+",
	Minus:              "-",
	Star:               "*",
	Slash:              "/",
	Percent:            "%",
	Amp:                "&",
	AmpMut:             "&mut",
	Question:           "?",
	LParen:             "(",
	RParen:             ")",
	LBrace:             "{",
	RBrace:             "}",
	LBracket:           "[",
	RBracket:           "]",
	Comma:              ",",
	Dot:                ".",
	Colon:              ":",
	Semicolon:          ";",
	Pipe:               "|",
	Arrow:              "->",
	FatArrow:           "=>",
}

var keywords = map[string]Kind{
	"module":            KwModule,
	"import":            KwImport,
	"as":                KwAs,
	"pub":               KwPub,
	"async":             KwAsync,
	"fn":                KwFn,
	"type":              KwType,
	"struct":            KwStruct,
	"enum":              KwEnum,
	"const":             KwConst,
	"let":               KwLet,
	"var":               KwVar,
	"mut":               KwMut,
	"return":            KwReturn,
	"if":                KwIf,
	"else":              KwElse,
	"while":             KwWhile,
	"for":               KwFor,
	"in":                KwIn,
	"match":             KwMatch,
	"break":             KwBreak,
	"continue":          KwContinue,
	"defer":             KwDefer,
	"await":             KwAwait,
	"where":             KwWhere,
	"true":              KwTrue,
	"false":             KwFalse,
	"null":              KwNull,
	"backend":           KwBackend,
	"proxy":             KwProxy,
	"limits":            KwLimits,
	"request":           KwRequest,
	"body":              KwBody,
	"query":             KwQuery,
	"headers":           KwHeaders,
	"authorize":         KwAuthorize,
	"replay_protection": KwReplayProtection,
	"hook":              KwHook,
}

var terminalLookup = buildTerminalLookup()

func buildTerminalLookup() map[string]Kind {
	m := make(map[string]Kind, len(kindNames))
	for k, name := range kindNames {
		switch k {
		case Illegal, EOF, Newline, LineComment, BlockComment, DocComment,
			Ident, IntLit, FloatLit, StringLit, BytesLit, DurationLit, SizeLit:
			continue
		default:
			m[name] = k
		}
	}
	return m
}

// String returns the canonical printable representation of a token Kind.
func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}
	return fmt.Sprintf("TOKEN(%d)", k)
}

// LookupIdent resolves an identifier string to a keyword Kind or Ident.
func LookupIdent(ident string) Kind {
	if k, ok := keywords[ident]; ok {
		return k
	}
	return Ident
}

// LookupTerminal resolves an exact grammar terminal string (keyword, operator,
// or delimiter) to its token Kind.
func LookupTerminal(lit string) (Kind, bool) {
	k, ok := terminalLookup[lit]
	return k, ok
}

// IsKeyword reports whether k is a language or proxy keyword.
func (k Kind) IsKeyword() bool {
	return k >= KwModule && k <= KwHook
}

// IsProxyKeyword reports whether k is a proxy-specific declaration keyword
// that may be treated contextually inside proxy/request scopes if needed.
func (k Kind) IsProxyKeyword() bool {
	return k >= KwBackend && k <= KwHook
}

// IsTrivia reports whether k is a comment token.
func (k Kind) IsTrivia() bool {
	return k == LineComment || k == BlockComment || k == DocComment
}

// IsLiteral reports whether k represents a value literal token.
func (k Kind) IsLiteral() bool {
	return (k >= IntLit && k <= SizeLit) || k == KwTrue || k == KwFalse || k == KwNull
}

// IsLineContinuationSuffix reports whether a trailing token before a newline
// continues a statement onto the next line per Section 1.1.
func (k Kind) IsLineContinuationSuffix() bool {
	switch k {
	case Assign, PlusAssign, MinusAssign, StarAssign, SlashAssign, PercentAssign,
		OrOr, AndAnd, EqEq, BangEq, Lt, LtEq, Gt, GtEq,
		Plus, Minus, Star, Slash, Percent,
		Comma, Dot, Colon, Pipe, Arrow, FatArrow,
		LParen, LBracket, LBrace:
		return true
	default:
		return false
	}
}
