package ast

import (
	"testing"

	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func TestASTNodeKindsAndSpans(t *testing.T) {
	sp := source.Span{
		File:  "test.elen",
		Start: source.Position{Line: 1, Column: 1},
		End:   source.Position{Line: 1, Column: 10},
	}
	nodes := []Node{
		&File{Span: sp},
		&ModuleDecl{Span: sp},
		&ImportDecl{Span: sp},
		&FuncDecl{Span: sp},
		&TypeDecl{Span: sp},
		&ConstDecl{Span: sp},
		&GlobalDecl{Span: sp},
		&BackendDecl{Span: sp},
		&ProxyDecl{Span: sp},
		&BlockStmt{Span: sp},
		&LetStmt{Span: sp},
		&VarStmt{Span: sp},
		&AssignStmt{Op: token.Assign, Span: sp},
		&ExprStmt{Span: sp},
		&ReturnStmt{Span: sp},
		&IfStmt{Span: sp},
		&WhileStmt{Span: sp},
		&ForStmt{Span: sp},
		&MatchStmt{Span: sp},
		&BreakStmt{Span: sp},
		&ContinueStmt{Span: sp},
		&DeferStmt{Span: sp},
		&LiteralExpr{Span: sp},
		&IdentExpr{Span: sp},
		&BinaryExpr{Span: sp},
		&UnaryExpr{Span: sp},
		&CallExpr{Span: sp},
		&MemberExpr{Span: sp},
		&IndexExpr{Span: sp},
		&TryExpr{Span: sp},
		&ParenExpr{Span: sp},
		&ArrayLiteralExpr{Span: sp},
		&MapLiteralExpr{Span: sp},
		&StructLiteralExpr{Span: sp},
		&LambdaExpr{Span: sp},
		&AwaitExpr{Span: sp},
		&MatchExpr{Span: sp},
		&NamedType{Span: sp},
		&UnionType{Span: sp},
		&OptionalType{Span: sp},
		&ArrayType{Span: sp},
		&TupleType{Span: sp},
	}
	for _, n := range nodes {
		if n.Kind() == NodeUnknown {
			t.Fatalf("unexpected NodeUnknown for %T", n)
		}
		if n.NodeSpan() != sp {
			t.Fatalf("span mismatch for %s", n.Kind())
		}
		if n.Kind().String() == "" {
			t.Fatalf("empty Kind().String() for %T", n)
		}
	}
}
