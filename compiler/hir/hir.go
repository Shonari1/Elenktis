// Package hir defines Elenktis 1.0 High-Level Intermediate Representation (HIR),
// AST-to-HIR lowering preserving source structure and static types, and HIR
// precondition/postcondition verifier contracts.
package hir

import (
	"elenktis/compiler/ast"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

// SymbolRef aliases *resolver.Symbol cleanly inside package hir.
type SymbolRef = *resolver.Symbol

// Program is the verified HIR representation across all modules in topological order.
type Program struct {
	Ownership   *ownership.OwnershipProgram
	Modules     []*Module
	ModuleIndex map[string]*Module
	Functions   map[*resolver.Symbol]*Function
	Globals     map[*resolver.Symbol]*Global
	Consts      map[*resolver.Symbol]*Const
}

// Module holds HIR declarations for one compiled Elenktis module.
type Module struct {
	Name      string
	Types     []*TypeDef
	Consts    []*Const
	Globals   []*Global
	Functions []*Function
	Proxies   []*ast.ProxyDecl
	Backends  []*ast.BackendDecl
}

// TypeDef represents a nominal or alias type definition in HIR.
type TypeDef struct {
	Name   string
	Module string
	Pub    bool
	Type   types.Type
	Span   source.Span
}

// Const represents a compile-time constant declaration in HIR.
type Const struct {
	Symbol *resolver.Symbol
	Module string
	Name   string
	Pub    bool
	Type   types.Type
	Init   Expr
	Span   source.Span
}

// Global represents a module-level let/var binding in HIR.
type Global struct {
	Symbol  *resolver.Symbol
	Module  string
	Name    string
	Pub     bool
	Mutable bool
	Type    types.Type
	Init    Expr
	Span    source.Span
}

// Param represents a typed function or closure parameter.
type Param struct {
	Symbol *resolver.Symbol
	Name   string
	Type   types.Type
	Span   source.Span
}

// Function represents a compilable function in HIR.
type Function struct {
	Symbol     *resolver.Symbol
	Module     string
	Name       string
	Pub        bool
	Async      bool
	TypeParams []*types.TypeParam
	Params     []Param
	ReturnType types.Type
	Body       *Block
	Span       source.Span
}

// Block retains lexical statements and Stage 5 deterministic LIFO cleanup metadata.
type Block struct {
	Stmts       []Stmt
	CleanupSyms []*resolver.Symbol
	Defers      []Expr
	SourceAST   *ast.BlockStmt
	Span        source.Span
}

// Stmt represents an HIR statement.
type Stmt interface {
	StmtSpan() source.Span
	hirStmt()
}

type LetStmt struct {
	Symbol  *resolver.Symbol
	Name    string
	Mutable bool
	Type    types.Type
	Init    Expr
	Span    source.Span
}

func (s *LetStmt) StmtSpan() source.Span { return s.Span }
func (*LetStmt) hirStmt()                {}

type AssignStmt struct {
	Target Expr
	Op     token.Kind
	Value  Expr
	Span   source.Span
}

func (s *AssignStmt) StmtSpan() source.Span { return s.Span }
func (*AssignStmt) hirStmt()                {}

type ExprStmt struct {
	Expr Expr
	Span source.Span
}

func (s *ExprStmt) StmtSpan() source.Span { return s.Span }
func (*ExprStmt) hirStmt()                {}

type ReturnStmt struct {
	Value Expr
	Span  source.Span
}

func (s *ReturnStmt) StmtSpan() source.Span { return s.Span }
func (*ReturnStmt) hirStmt()                {}

type IfStmt struct {
	Cond Expr
	Then *Block
	Else *Block
	Span source.Span
}

func (s *IfStmt) StmtSpan() source.Span { return s.Span }
func (*IfStmt) hirStmt()                {}

type WhileStmt struct {
	Cond Expr
	Body *Block
	Span source.Span
}

func (s *WhileStmt) StmtSpan() source.Span { return s.Span }
func (*WhileStmt) hirStmt()                {}

type ForStmt struct {
	VarSym   *resolver.Symbol
	VarName  string
	VarType  types.Type
	Iterable Expr
	Body     *Block
	Span     source.Span
}

func (s *ForStmt) StmtSpan() source.Span { return s.Span }
func (*ForStmt) hirStmt()                {}

type MatchArm struct {
	Pattern     *ast.Pattern
	BoundSym    *resolver.Symbol
	BoundType   types.Type
	VariantName string
	Guard       Expr
	Block       *Block
	Expr        Expr
	Span        source.Span
}

type MatchStmt struct {
	Subject Expr
	Arms    []MatchArm
	Span    source.Span
}

func (s *MatchStmt) StmtSpan() source.Span { return s.Span }
func (*MatchStmt) hirStmt()                {}

type BreakStmt struct{ Span source.Span }

func (s *BreakStmt) StmtSpan() source.Span { return s.Span }
func (*BreakStmt) hirStmt()                {}

type ContinueStmt struct{ Span source.Span }

func (s *ContinueStmt) StmtSpan() source.Span { return s.Span }
func (*ContinueStmt) hirStmt()                {}

type DeferStmt struct {
	Expr Expr
	Span source.Span
}

func (s *DeferStmt) StmtSpan() source.Span { return s.Span }
func (*DeferStmt) hirStmt()                {}
