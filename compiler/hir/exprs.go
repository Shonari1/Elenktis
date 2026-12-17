package hir

import (
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

// Expr represents a statically typed HIR expression.
type Expr interface {
	ExprType() types.Type
	ExprSpan() source.Span
	hirExpr()
}

type LiteralExpr struct {
	TokenKind token.Kind
	Raw       string
	Negated   bool
	Type      types.Type
	Span      source.Span
}

func (e *LiteralExpr) ExprType() types.Type  { return e.Type }
func (e *LiteralExpr) ExprSpan() source.Span { return e.Span }
func (*LiteralExpr) hirExpr()                {}

type VarExpr struct {
	Symbol SymbolRef
	Name   string
	Moved  bool
	Type   types.Type
	Span   source.Span
}

func (e *VarExpr) ExprType() types.Type  { return e.Type }
func (e *VarExpr) ExprSpan() source.Span { return e.Span }
func (*VarExpr) hirExpr()                {}

type UnaryExpr struct {
	Op      token.Kind
	Operand Expr
	Type    types.Type
	Span    source.Span
}

func (e *UnaryExpr) ExprType() types.Type  { return e.Type }
func (e *UnaryExpr) ExprSpan() source.Span { return e.Span }
func (*UnaryExpr) hirExpr()                {}

type BinaryExpr struct {
	Left  Expr
	Op    token.Kind
	Right Expr
	Type  types.Type
	Span  source.Span
}

func (e *BinaryExpr) ExprType() types.Type  { return e.Type }
func (e *BinaryExpr) ExprSpan() source.Span { return e.Span }
func (*BinaryExpr) hirExpr()                {}

type CallExpr struct {
	Callee       Expr
	Args         []Expr
	TargetSym    SymbolRef
	StdlibMod    string
	StdlibMember string
	Builtin      string
	EnumType     *types.EnumType
	EnumVariant  string
	Type         types.Type
	Span         source.Span
}

func (e *CallExpr) ExprType() types.Type  { return e.Type }
func (e *CallExpr) ExprSpan() source.Span { return e.Span }
func (*CallExpr) hirExpr()                {}

type MemberExpr struct {
	Object      Expr
	Member      string
	Symbol      SymbolRef
	EnumType    *types.EnumType
	EnumVariant string
	Type        types.Type
	Span        source.Span
}

func (e *MemberExpr) ExprType() types.Type  { return e.Type }
func (e *MemberExpr) ExprSpan() source.Span { return e.Span }
func (*MemberExpr) hirExpr()                {}

type IndexExpr struct {
	Target Expr
	Index  Expr
	Type   types.Type
	Span   source.Span
}

func (e *IndexExpr) ExprType() types.Type  { return e.Type }
func (e *IndexExpr) ExprSpan() source.Span { return e.Span }
func (*IndexExpr) hirExpr()                {}

type TryExpr struct {
	Expr Expr
	Type types.Type
	Span source.Span
}

func (e *TryExpr) ExprType() types.Type  { return e.Type }
func (e *TryExpr) ExprSpan() source.Span { return e.Span }
func (*TryExpr) hirExpr()                {}

type ArrayExpr struct {
	Elements []Expr
	Type     types.Type
	Span     source.Span
}

func (e *ArrayExpr) ExprType() types.Type  { return e.Type }
func (e *ArrayExpr) ExprSpan() source.Span { return e.Span }
func (*ArrayExpr) hirExpr()                {}

type MapEntry struct {
	Key   Expr
	Value Expr
}

type MapExpr struct {
	Entries []MapEntry
	Type    types.Type
	Span    source.Span
}

func (e *MapExpr) ExprType() types.Type  { return e.Type }
func (e *MapExpr) ExprSpan() source.Span { return e.Span }
func (*MapExpr) hirExpr()                {}

type FieldInit struct {
	Name  string
	Value Expr
}

type StructExpr struct {
	StructType *types.StructType
	Fields     []FieldInit
	Type       types.Type
	Span       source.Span
}

func (e *StructExpr) ExprType() types.Type  { return e.Type }
func (e *StructExpr) ExprSpan() source.Span { return e.Span }
func (*StructExpr) hirExpr()                {}

type LambdaExpr struct {
	Params     []Param
	ReturnType types.Type
	Body       *Block
	Captured   []SymbolRef
	Type       types.Type
	Span       source.Span
}

func (e *LambdaExpr) ExprType() types.Type  { return e.Type }
func (e *LambdaExpr) ExprSpan() source.Span { return e.Span }
func (*LambdaExpr) hirExpr()                {}

type AwaitExpr struct {
	Expr Expr
	Type types.Type
	Span source.Span
}

func (e *AwaitExpr) ExprType() types.Type  { return e.Type }
func (e *AwaitExpr) ExprSpan() source.Span { return e.Span }
func (*AwaitExpr) hirExpr()                {}

type MatchExpr struct {
	Subject Expr
	Arms    []MatchArm
	Type    types.Type
	Span    source.Span
}

func (e *MatchExpr) ExprType() types.Type  { return e.Type }
func (e *MatchExpr) ExprSpan() source.Span { return e.Span }
func (*MatchExpr) hirExpr()                {}
