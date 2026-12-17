package ast

import (
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// LiteralExpr represents a scalar literal token.
type LiteralExpr struct {
	TokenKind token.Kind
	Raw       string
	Span      source.Span
}

func (l *LiteralExpr) Kind() NodeKind        { return NodeLiteralExpr }
func (l *LiteralExpr) NodeSpan() source.Span { return l.Span }
func (*LiteralExpr) exprNode()               {}

// IdentExpr represents an identifier reference.
type IdentExpr struct {
	Name string
	Span source.Span
}

func (i *IdentExpr) Kind() NodeKind        { return NodeIdentExpr }
func (i *IdentExpr) NodeSpan() source.Span { return i.Span }
func (*IdentExpr) exprNode()               {}

// QualifiedExpr represents a dotted qualified name parsed directly where applicable.
type QualifiedExpr struct {
	Name QualifiedName
	Span source.Span
}

func (q *QualifiedExpr) Kind() NodeKind        { return NodeQualifiedExpr }
func (q *QualifiedExpr) NodeSpan() source.Span { return q.Span }
func (*QualifiedExpr) exprNode()               {}

// BinaryExpr represents `left op right`.
type BinaryExpr struct {
	Left  Expr
	Op    token.Kind
	Right Expr
	Span  source.Span
}

func (b *BinaryExpr) Kind() NodeKind        { return NodeBinaryExpr }
func (b *BinaryExpr) NodeSpan() source.Span { return b.Span }
func (*BinaryExpr) exprNode()               {}

// UnaryExpr represents `op operand` (`!`, `-`, `+`, `&`, `&mut`, `*`).
type UnaryExpr struct {
	Op      token.Kind
	Operand Expr
	Span    source.Span
}

func (u *UnaryExpr) Kind() NodeKind        { return NodeUnaryExpr }
func (u *UnaryExpr) NodeSpan() source.Span { return u.Span }
func (*UnaryExpr) exprNode()               {}

// CallExpr represents `callee(args...)`.
type CallExpr struct {
	Callee Expr
	Args   []Expr
	Span   source.Span
}

func (c *CallExpr) Kind() NodeKind        { return NodeCallExpr }
func (c *CallExpr) NodeSpan() source.Span { return c.Span }
func (*CallExpr) exprNode()               {}

// MemberExpr represents `object.member`.
type MemberExpr struct {
	Object Expr
	Member string
	Span   source.Span
}

func (m *MemberExpr) Kind() NodeKind        { return NodeMemberExpr }
func (m *MemberExpr) NodeSpan() source.Span { return m.Span }
func (*MemberExpr) exprNode()               {}

// IndexExpr represents `target[index]`.
type IndexExpr struct {
	Target Expr
	Index  Expr
	Span   source.Span
}

func (i *IndexExpr) Kind() NodeKind        { return NodeIndexExpr }
func (i *IndexExpr) NodeSpan() source.Span { return i.Span }
func (*IndexExpr) exprNode()               {}

// TryExpr represents `expr?`.
type TryExpr struct {
	Expr Expr
	Span source.Span
}

func (t *TryExpr) Kind() NodeKind        { return NodeTryExpr }
func (t *TryExpr) NodeSpan() source.Span { return t.Span }
func (*TryExpr) exprNode()               {}

// ParenExpr represents `(expr)`.
type ParenExpr struct {
	Inner Expr
	Span  source.Span
}

func (p *ParenExpr) Kind() NodeKind        { return NodeParenExpr }
func (p *ParenExpr) NodeSpan() source.Span { return p.Span }
func (*ParenExpr) exprNode()               {}

// ArrayLiteralExpr represents `[e1, e2, ...]`.
type ArrayLiteralExpr struct {
	Elements []Expr
	Span     source.Span
}

func (a *ArrayLiteralExpr) Kind() NodeKind        { return NodeArrayLiteralExpr }
func (a *ArrayLiteralExpr) NodeSpan() source.Span { return a.Span }
func (*ArrayLiteralExpr) exprNode()               {}

// MapEntry represents `key: value` inside a map literal.
type MapEntry struct {
	Key   Expr
	Value Expr
	Span  source.Span
}

func (m *MapEntry) Kind() NodeKind        { return NodeMapEntry }
func (m *MapEntry) NodeSpan() source.Span { return m.Span }

// MapLiteralExpr represents `{ k: v, ... }`.
type MapLiteralExpr struct {
	Entries []MapEntry
	Span    source.Span
}

func (m *MapLiteralExpr) Kind() NodeKind        { return NodeMapLiteralExpr }
func (m *MapLiteralExpr) NodeSpan() source.Span { return m.Span }
func (*MapLiteralExpr) exprNode()               {}

// FieldInit represents `field: value` inside a struct literal.
type FieldInit struct {
	Name  string
	Value Expr
	Span  source.Span
}

func (f *FieldInit) Kind() NodeKind        { return NodeFieldInit }
func (f *FieldInit) NodeSpan() source.Span { return f.Span }

// StructLiteralExpr represents `TypeName { field: expr, ... }`.
type StructLiteralExpr struct {
	TypeName QualifiedName
	Fields   []FieldInit
	Span     source.Span
}

func (s *StructLiteralExpr) Kind() NodeKind        { return NodeStructLiteralExpr }
func (s *StructLiteralExpr) NodeSpan() source.Span { return s.Span }
func (*StructLiteralExpr) exprNode()               {}

// LambdaExpr represents `|params...| [-> Type] { ... }`.
type LambdaExpr struct {
	Params     []Param
	ReturnType TypeExpr
	Body       *BlockStmt
	Span       source.Span
}

func (l *LambdaExpr) Kind() NodeKind        { return NodeLambdaExpr }
func (l *LambdaExpr) NodeSpan() source.Span { return l.Span }
func (*LambdaExpr) exprNode()               {}

// AwaitExpr represents `await expr`.
type AwaitExpr struct {
	Expr Expr
	Span source.Span
}

func (a *AwaitExpr) Kind() NodeKind        { return NodeAwaitExpr }
func (a *AwaitExpr) NodeSpan() source.Span { return a.Span }
func (*AwaitExpr) exprNode()               {}

// MatchExpr represents `match expr { arms... }` in expression position.
type MatchExpr struct {
	Subject Expr
	Arms    []MatchArm
	Span    source.Span
}

func (m *MatchExpr) Kind() NodeKind        { return NodeMatchExpr }
func (m *MatchExpr) NodeSpan() source.Span { return m.Span }
func (*MatchExpr) exprNode()               {}

// --- Type Expressions ---

// NamedType represents `qualified_name [<type_list>]`.
type NamedType struct {
	Name     QualifiedName
	TypeArgs []TypeExpr
	Span     source.Span
}

func (n *NamedType) Kind() NodeKind        { return NodeNamedType }
func (n *NamedType) NodeSpan() source.Span { return n.Span }
func (*NamedType) typeExprNode()           {}

// UnionType represents `A | B | ...`.
type UnionType struct {
	Options []TypeExpr
	Span    source.Span
}

func (u *UnionType) Kind() NodeKind        { return NodeUnionType }
func (u *UnionType) NodeSpan() source.Span { return u.Span }
func (*UnionType) typeExprNode()           {}

// OptionalType represents `T?`.
type OptionalType struct {
	Inner TypeExpr
	Span  source.Span
}

func (o *OptionalType) Kind() NodeKind        { return NodeOptionalType }
func (o *OptionalType) NodeSpan() source.Span { return o.Span }
func (*OptionalType) typeExprNode()           {}

// ArrayType represents `[T]`.
type ArrayType struct {
	Elem TypeExpr
	Span source.Span
}

func (a *ArrayType) Kind() NodeKind        { return NodeArrayType }
func (a *ArrayType) NodeSpan() source.Span { return a.Span }
func (*ArrayType) typeExprNode()           {}

// TupleType represents `(T1, T2, ...)` or `()`.
type TupleType struct {
	Elements []TypeExpr
	Span     source.Span
}

func (t *TupleType) Kind() NodeKind        { return NodeTupleType }
func (t *TupleType) NodeSpan() source.Span { return t.Span }
func (*TupleType) typeExprNode()           {}
