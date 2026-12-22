// Package ast defines explicit, strongly typed abstract syntax tree nodes
// for Elenktis 1.0 declarations, statements, expressions, types, and proxy rules.
package ast

import (
	"fmt"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// NodeKind identifies every AST node type stably.
type NodeKind uint16

const (
	NodeUnknown NodeKind = iota
	NodeFile
	NodeModuleDecl
	NodeImportDecl

	// Declarations.
	NodeFuncDecl
	NodeParam
	NodeGenericParam
	NodeTypeDecl
	NodeStructDecl
	NodeStructField
	NodeEnumDecl
	NodeEnumVariant
	NodeConstDecl
	NodeGlobalDecl
	NodeBackendDecl
	NodeProxyDecl
	NodeLimitsDecl
	NodeRequestDecl
	NodeSchemaBlock
	NodeSchemaField
	NodeAuthorizeDecl
	NodeReplayDecl
	NodeHookDecl
	NodePropertyAssign
	NodePolicyBlock

	// Statements.
	NodeBlockStmt
	NodeLetStmt
	NodeVarStmt
	NodeAssignStmt
	NodeExprStmt
	NodeReturnStmt
	NodeIfStmt
	NodeWhileStmt
	NodeForStmt
	NodeMatchStmt
	NodeMatchArm
	NodePattern
	NodeBreakStmt
	NodeContinueStmt
	NodeDeferStmt

	// Expressions.
	NodeLiteralExpr
	NodeIdentExpr
	NodeQualifiedExpr
	NodeBinaryExpr
	NodeUnaryExpr
	NodeCallExpr
	NodeMemberExpr
	NodeIndexExpr
	NodeTryExpr
	NodeParenExpr
	NodeArrayLiteralExpr
	NodeMapLiteralExpr
	NodeMapEntry
	NodeStructLiteralExpr
	NodeFieldInit
	NodeLambdaExpr
	NodeAwaitExpr
	NodeMatchExpr

	// Type expressions.
	NodeNamedType
	NodeUnionType
	NodeOptionalType
	NodeArrayType
	NodeTupleType
)

var nodeKindNames = map[NodeKind]string{
	NodeUnknown:           "Unknown",
	NodeFile:              "File",
	NodeModuleDecl:        "ModuleDecl",
	NodeImportDecl:        "ImportDecl",
	NodeFuncDecl:          "FuncDecl",
	NodeParam:             "Param",
	NodeGenericParam:      "GenericParam",
	NodeTypeDecl:          "TypeDecl",
	NodeStructDecl:        "StructDecl",
	NodeStructField:       "StructField",
	NodeEnumDecl:          "EnumDecl",
	NodeEnumVariant:       "EnumVariant",
	NodeConstDecl:         "ConstDecl",
	NodeGlobalDecl:        "GlobalDecl",
	NodeBackendDecl:       "BackendDecl",
	NodeProxyDecl:         "ProxyDecl",
	NodeLimitsDecl:        "LimitsDecl",
	NodeRequestDecl:       "RequestDecl",
	NodeSchemaBlock:       "SchemaBlock",
	NodeSchemaField:       "SchemaField",
	NodeAuthorizeDecl:     "AuthorizeDecl",
	NodeReplayDecl:        "ReplayDecl",
	NodeHookDecl:          "HookDecl",
	NodePropertyAssign:    "PropertyAssign",
	NodePolicyBlock:       "PolicyBlock",
	NodeBlockStmt:         "BlockStmt",
	NodeLetStmt:           "LetStmt",
	NodeVarStmt:           "VarStmt",
	NodeAssignStmt:        "AssignStmt",
	NodeExprStmt:          "ExprStmt",
	NodeReturnStmt:        "ReturnStmt",
	NodeIfStmt:            "IfStmt",
	NodeWhileStmt:         "WhileStmt",
	NodeForStmt:           "ForStmt",
	NodeMatchStmt:         "MatchStmt",
	NodeMatchArm:          "MatchArm",
	NodePattern:           "Pattern",
	NodeBreakStmt:         "BreakStmt",
	NodeContinueStmt:      "ContinueStmt",
	NodeDeferStmt:         "DeferStmt",
	NodeLiteralExpr:       "LiteralExpr",
	NodeIdentExpr:         "IdentExpr",
	NodeQualifiedExpr:     "QualifiedExpr",
	NodeBinaryExpr:        "BinaryExpr",
	NodeUnaryExpr:         "UnaryExpr",
	NodeCallExpr:          "CallExpr",
	NodeMemberExpr:        "MemberExpr",
	NodeIndexExpr:         "IndexExpr",
	NodeTryExpr:           "TryExpr",
	NodeParenExpr:         "ParenExpr",
	NodeArrayLiteralExpr:  "ArrayLiteralExpr",
	NodeMapLiteralExpr:    "MapLiteralExpr",
	NodeMapEntry:          "MapEntry",
	NodeStructLiteralExpr: "StructLiteralExpr",
	NodeFieldInit:         "FieldInit",
	NodeLambdaExpr:        "LambdaExpr",
	NodeAwaitExpr:         "AwaitExpr",
	NodeMatchExpr:         "MatchExpr",
	NodeNamedType:         "NamedType",
	NodeUnionType:         "UnionType",
	NodeOptionalType:      "OptionalType",
	NodeArrayType:         "ArrayType",
	NodeTupleType:         "TupleType",
}

// String returns the canonical name of a NodeKind.
func (k NodeKind) String() string {
	if s, ok := nodeKindNames[k]; ok {
		return s
	}
	return fmt.Sprintf("NodeKind(%d)", k)
}

// Node is implemented by every typed AST node.
type Node interface {
	Kind() NodeKind
	NodeSpan() source.Span
}

// Decl is a top-level declaration node.
type Decl interface {
	Node
	declNode()
}

// Stmt is a block statement node.
type Stmt interface {
	Node
	stmtNode()
}

// Expr is an expression node.
type Expr interface {
	Node
	exprNode()
}

// TypeExpr is a type expression node.
type TypeExpr interface {
	Node
	typeExprNode()
}

// QualifiedName represents a dotted identifier sequence (a.b.c).
type QualifiedName struct {
	Parts []string
	Span  source.Span
}

// File is the root AST node for a single .elen source file.
type File struct {
	Module   *ModuleDecl
	Imports  []*ImportDecl
	Decls    []Decl
	Comments []token.Token
	Span     source.Span
}

func (f *File) Kind() NodeKind        { return NodeFile }
func (f *File) NodeSpan() source.Span { return f.Span }

// ModuleDecl represents `module <qualified_name>`.
type ModuleDecl struct {
	Name QualifiedName
	Span source.Span
}

func (m *ModuleDecl) Kind() NodeKind        { return NodeModuleDecl }
func (m *ModuleDecl) NodeSpan() source.Span { return m.Span }

// ImportDecl represents `import <qualified_name> [as <ident>]`.
type ImportDecl struct {
	Path  QualifiedName
	Alias string
	Span  source.Span
}

func (i *ImportDecl) Kind() NodeKind        { return NodeImportDecl }
func (i *ImportDecl) NodeSpan() source.Span { return i.Span }
