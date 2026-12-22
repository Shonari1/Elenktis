package ast

import "elenktis/compiler/source"

// GenericParam represents `<T: Bound1 + Bound2>`.
type GenericParam struct {
	Name   string
	Bounds []QualifiedName
	Span   source.Span
}

func (g *GenericParam) Kind() NodeKind        { return NodeGenericParam }
func (g *GenericParam) NodeSpan() source.Span { return g.Span }

// Param represents a typed parameter `name: Type`.
type Param struct {
	Name string
	Type TypeExpr
	Span source.Span
}

func (p *Param) Kind() NodeKind        { return NodeParam }
func (p *Param) NodeSpan() source.Span { return p.Span }

// FuncDecl represents `[pub] [async] fn name<...>(...) -> Type { ... }`.
type FuncDecl struct {
	Pub           bool
	Async         bool
	Name          string
	GenericParams []GenericParam
	Params        []Param
	ReturnType    TypeExpr
	Body          *BlockStmt
	Span          source.Span
}

func (f *FuncDecl) Kind() NodeKind        { return NodeFuncDecl }
func (f *FuncDecl) NodeSpan() source.Span { return f.Span }
func (*FuncDecl) declNode()               {}

// TypeDeclBody represents the right-hand side of a `type` declaration.
type TypeDeclBody interface {
	Node
	typeDeclBodyNode()
}

// TypeDecl represents `[pub] type Name<...> (struct ... | enum ... | = Type)`.
type TypeDecl struct {
	Pub           bool
	Name          string
	GenericParams []GenericParam
	Body          TypeDeclBody
	Alias         TypeExpr // non-nil when `type Name = Type`
	Span          source.Span
}

func (t *TypeDecl) Kind() NodeKind        { return NodeTypeDecl }
func (t *TypeDecl) NodeSpan() source.Span { return t.Span }
func (*TypeDecl) declNode()               {}

// StructField represents `[pub] name: Type`.
type StructField struct {
	Pub  bool
	Name string
	Type TypeExpr
	Span source.Span
}

func (s *StructField) Kind() NodeKind        { return NodeStructField }
func (s *StructField) NodeSpan() source.Span { return s.Span }

// StructDecl represents `struct { ... }`.
type StructDecl struct {
	Fields []StructField
	Span   source.Span
}

func (s *StructDecl) Kind() NodeKind        { return NodeStructDecl }
func (s *StructDecl) NodeSpan() source.Span { return s.Span }
func (*StructDecl) typeDeclBodyNode()       {}

// EnumVariantKind distinguishes unit, tuple, and struct enum variants.
type EnumVariantKind uint8

const (
	EnumVariantUnit EnumVariantKind = iota
	EnumVariantTuple
	EnumVariantStruct
)

// EnumVariant represents one variant inside `enum { ... }`.
type EnumVariant struct {
	Name        string
	VariantKind EnumVariantKind
	TupleTypes  []TypeExpr
	Fields      []StructField
	Span        source.Span
}

func (e *EnumVariant) Kind() NodeKind        { return NodeEnumVariant }
func (e *EnumVariant) NodeSpan() source.Span { return e.Span }

// EnumDecl represents `enum { ... }`.
type EnumDecl struct {
	Variants []EnumVariant
	Span     source.Span
}

func (e *EnumDecl) Kind() NodeKind        { return NodeEnumDecl }
func (e *EnumDecl) NodeSpan() source.Span { return e.Span }
func (*EnumDecl) typeDeclBodyNode()       {}

// ConstDecl represents `[pub] const NAME: Type = expr`.
type ConstDecl struct {
	Pub   bool
	Name  string
	Type  TypeExpr
	Value Expr
	Span  source.Span
}

func (c *ConstDecl) Kind() NodeKind        { return NodeConstDecl }
func (c *ConstDecl) NodeSpan() source.Span { return c.Span }
func (*ConstDecl) declNode()               {}

// GlobalDecl represents `[pub] (let|var) name: Type = expr`.
type GlobalDecl struct {
	Pub     bool
	Mutable bool
	Name    string
	Type    TypeExpr
	Value   Expr
	Span    source.Span
}

func (g *GlobalDecl) Kind() NodeKind        { return NodeGlobalDecl }
func (g *GlobalDecl) NodeSpan() source.Span { return g.Span }
func (*GlobalDecl) declNode()               {}

// PropertyAssign represents `key = expr` inside backend, proxy, limits, request, or replay_protection.
type PropertyAssign struct {
	Name  string
	Value Expr
	Span  source.Span
}

func (p *PropertyAssign) Kind() NodeKind        { return NodePropertyAssign }
func (p *PropertyAssign) NodeSpan() source.Span { return p.Span }

// PolicyBlock represents a nested policy block such as `cors { ... }`, `threat { ... }`,
// `load_balance { ... }`, `origin_pool { ... }`, or `rewrite { ... }`.
type PolicyBlock struct {
	Name       string
	Properties []PropertyAssign
	Span       source.Span
}

func (p *PolicyBlock) Kind() NodeKind        { return NodePolicyBlock }
func (p *PolicyBlock) NodeSpan() source.Span { return p.Span }

// BackendDecl represents `[pub] backend Name { ... }`.
type BackendDecl struct {
	Pub        bool
	Name       string
	Properties []PropertyAssign
	Policies   []PolicyBlock
	Span       source.Span
}

func (b *BackendDecl) Kind() NodeKind        { return NodeBackendDecl }
func (b *BackendDecl) NodeSpan() source.Span { return b.Span }
func (*BackendDecl) declNode()               {}

// LimitsDecl represents `limits { ... }`.
type LimitsDecl struct {
	Properties []PropertyAssign
	Span       source.Span
}

func (l *LimitsDecl) Kind() NodeKind        { return NodeLimitsDecl }
func (l *LimitsDecl) NodeSpan() source.Span { return l.Span }

// SchemaSectionKind identifies `body`, `query`, or `headers`.
type SchemaSectionKind uint8

const (
	SchemaBody SchemaSectionKind = iota
	SchemaQuery
	SchemaHeaders
)

// SchemaField represents `name: Type [where expr]`.
type SchemaField struct {
	Name       string
	Type       TypeExpr
	Constraint Expr // optional
	Span       source.Span
}

func (s *SchemaField) Kind() NodeKind        { return NodeSchemaField }
func (s *SchemaField) NodeSpan() source.Span { return s.Span }

// SchemaBlock represents `body { ... }`, `query { ... }`, or `headers { ... }`.
type SchemaBlock struct {
	Section SchemaSectionKind
	Fields  []SchemaField
	Span    source.Span
}

func (s *SchemaBlock) Kind() NodeKind        { return NodeSchemaBlock }
func (s *SchemaBlock) NodeSpan() source.Span { return s.Span }

// ReplayDecl represents `replay_protection { ... }`.
type ReplayDecl struct {
	Properties []PropertyAssign
	Span       source.Span
}

func (r *ReplayDecl) Kind() NodeKind        { return NodeReplayDecl }
func (r *ReplayDecl) NodeSpan() source.Span { return r.Span }

// AuthorizeDecl represents `authorize { ... }`.
type AuthorizeDecl struct {
	Body *BlockStmt
	Span source.Span
}

func (a *AuthorizeDecl) Kind() NodeKind        { return NodeAuthorizeDecl }
func (a *AuthorizeDecl) NodeSpan() source.Span { return a.Span }

// RequestDecl represents `request Name { ... }`.
type RequestDecl struct {
	Name       string
	Properties []PropertyAssign
	Policies   []PolicyBlock
	Body       *SchemaBlock
	Query      *SchemaBlock
	Headers    *SchemaBlock
	Replay     *ReplayDecl
	Authorize  *AuthorizeDecl
	Span       source.Span
}

func (r *RequestDecl) Kind() NodeKind        { return NodeRequestDecl }
func (r *RequestDecl) NodeSpan() source.Span { return r.Span }

// HookDecl represents `hook stage = fn_expr`.
type HookDecl struct {
	Stage  string
	Target Expr
	Span   source.Span
}

func (h *HookDecl) Kind() NodeKind        { return NodeHookDecl }
func (h *HookDecl) NodeSpan() source.Span { return h.Span }

// ProxyDecl represents `[pub] proxy Name { ... }`.
type ProxyDecl struct {
	Pub        bool
	Name       string
	Properties []PropertyAssign
	Policies   []PolicyBlock
	Limits     *LimitsDecl
	Requests   []*RequestDecl
	Hooks      []HookDecl
	Span       source.Span
}

func (p *ProxyDecl) Kind() NodeKind        { return NodeProxyDecl }
func (p *ProxyDecl) NodeSpan() source.Span { return p.Span }
func (*ProxyDecl) declNode()               {}
