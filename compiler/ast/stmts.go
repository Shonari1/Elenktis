package ast

import (
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// BlockStmt represents `{ stmt... }`.
type BlockStmt struct {
	Stmts []Stmt
	Span  source.Span
}

func (b *BlockStmt) Kind() NodeKind        { return NodeBlockStmt }
func (b *BlockStmt) NodeSpan() source.Span { return b.Span }
func (*BlockStmt) stmtNode()               {}

// LetStmt represents `let name [: Type] = expr`.
type LetStmt struct {
	Name  string
	Type  TypeExpr
	Value Expr
	Span  source.Span
}

func (l *LetStmt) Kind() NodeKind        { return NodeLetStmt }
func (l *LetStmt) NodeSpan() source.Span { return l.Span }
func (*LetStmt) stmtNode()               {}

// VarStmt represents `var name [: Type] = expr`.
type VarStmt struct {
	Name  string
	Type  TypeExpr
	Value Expr
	Span  source.Span
}

func (v *VarStmt) Kind() NodeKind        { return NodeVarStmt }
func (v *VarStmt) NodeSpan() source.Span { return v.Span }
func (*VarStmt) stmtNode()               {}

// AssignStmt represents `target (=|+=|-=|*=|/=|%=) value`.
type AssignStmt struct {
	Target Expr
	Op     token.Kind
	Value  Expr
	Span   source.Span
}

func (a *AssignStmt) Kind() NodeKind        { return NodeAssignStmt }
func (a *AssignStmt) NodeSpan() source.Span { return a.Span }
func (*AssignStmt) stmtNode()               {}

// ExprStmt wraps a standalone expression statement.
type ExprStmt struct {
	Expr Expr
	Span source.Span
}

func (e *ExprStmt) Kind() NodeKind        { return NodeExprStmt }
func (e *ExprStmt) NodeSpan() source.Span { return e.Span }
func (*ExprStmt) stmtNode()               {}

// ReturnStmt represents `return [expr]`.
type ReturnStmt struct {
	Value Expr
	Span  source.Span
}

func (r *ReturnStmt) Kind() NodeKind        { return NodeReturnStmt }
func (r *ReturnStmt) NodeSpan() source.Span { return r.Span }
func (*ReturnStmt) stmtNode()               {}

// IfStmt represents `if cond { ... } [else (block | if_stmt)]`.
type IfStmt struct {
	Cond Expr
	Then *BlockStmt
	Else Stmt // *BlockStmt or *IfStmt or nil
	Span source.Span
}

func (i *IfStmt) Kind() NodeKind        { return NodeIfStmt }
func (i *IfStmt) NodeSpan() source.Span { return i.Span }
func (*IfStmt) stmtNode()               {}

// WhileStmt represents `while cond { ... }`.
type WhileStmt struct {
	Cond Expr
	Body *BlockStmt
	Span source.Span
}

func (w *WhileStmt) Kind() NodeKind        { return NodeWhileStmt }
func (w *WhileStmt) NodeSpan() source.Span { return w.Span }
func (*WhileStmt) stmtNode()               {}

// ForStmt represents `for item in iterable { ... }`.
type ForStmt struct {
	Var      string
	Iterable Expr
	Body     *BlockStmt
	Span     source.Span
}

func (f *ForStmt) Kind() NodeKind        { return NodeForStmt }
func (f *ForStmt) NodeSpan() source.Span { return f.Span }
func (*ForStmt) stmtNode()               {}

// PatternKind distinguishes pattern variants in `match` arms.
type PatternKind uint8

const (
	PatternWildcard PatternKind = iota
	PatternLiteral
	PatternIdent
	PatternQualified
	PatternOr
)

// Pattern represents a `match` arm pattern.
type Pattern struct {
	PatternKind  PatternKind
	Literal      *LiteralExpr
	Name         *QualifiedName
	Alternatives []*Pattern
	Span         source.Span
}

func (p *Pattern) Kind() NodeKind        { return NodePattern }
func (p *Pattern) NodeSpan() source.Span { return p.Span }

// MatchArm represents `pattern [if guard] => (expr | block)`.
type MatchArm struct {
	Pattern *Pattern
	Guard   Expr       // optional
	Expr    Expr       // non-nil if expression arm
	Block   *BlockStmt // non-nil if block arm
	Span    source.Span
}

func (m *MatchArm) Kind() NodeKind        { return NodeMatchArm }
func (m *MatchArm) NodeSpan() source.Span { return m.Span }

// MatchStmt represents `match expr { arms... }`.
type MatchStmt struct {
	Subject Expr
	Arms    []MatchArm
	Span    source.Span
}

func (m *MatchStmt) Kind() NodeKind        { return NodeMatchStmt }
func (m *MatchStmt) NodeSpan() source.Span { return m.Span }
func (*MatchStmt) stmtNode()               {}

// BreakStmt represents `break`.
type BreakStmt struct {
	Span source.Span
}

func (b *BreakStmt) Kind() NodeKind        { return NodeBreakStmt }
func (b *BreakStmt) NodeSpan() source.Span { return b.Span }
func (*BreakStmt) stmtNode()               {}

// ContinueStmt represents `continue`.
type ContinueStmt struct {
	Span source.Span
}

func (c *ContinueStmt) Kind() NodeKind        { return NodeContinueStmt }
func (c *ContinueStmt) NodeSpan() source.Span { return c.Span }
func (*ContinueStmt) stmtNode()               {}

// DeferStmt represents `defer expr`.
type DeferStmt struct {
	Expr Expr
	Span source.Span
}

func (d *DeferStmt) Kind() NodeKind        { return NodeDeferStmt }
func (d *DeferStmt) NodeSpan() source.Span { return d.Span }
func (*DeferStmt) stmtNode()               {}
