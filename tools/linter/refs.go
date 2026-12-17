package linter

import "elenktis/compiler/ast"

func collectFileIdentRefs(file *ast.File) map[string]bool {
	out := make(map[string]bool)
	for _, d := range file.Decls {
		collectRefsFromNode(d, out)
	}
	return out
}

func (l *lintCtx) collectDeclIdents(d ast.Decl) {
	collectRefsFromNode(d, l.usedIds)
}

func collectRefsFromNode(n ast.Node, out map[string]bool) {
	if n == nil {
		return
	}
	switch v := n.(type) {
	case *ast.FuncDecl:
		for _, p := range v.Params {
			collectTypeRefs(p.Type, out)
		}
		collectTypeRefs(v.ReturnType, out)
		collectRefsFromNode(v.Body, out)
	case *ast.TypeDecl:
		if v.Alias != nil {
			collectTypeRefs(v.Alias, out)
		}
		if sd, ok := v.Body.(*ast.StructDecl); ok {
			for _, f := range sd.Fields {
				collectTypeRefs(f.Type, out)
			}
		}
		if ed, ok := v.Body.(*ast.EnumDecl); ok {
			for _, ev := range ed.Variants {
				for _, t := range ev.TupleTypes {
					collectTypeRefs(t, out)
				}
				for _, f := range ev.Fields {
					collectTypeRefs(f.Type, out)
				}
			}
		}
	case *ast.ConstDecl:
		collectTypeRefs(v.Type, out)
		collectExprRefs(v.Value, out)
	case *ast.GlobalDecl:
		collectTypeRefs(v.Type, out)
		collectExprRefs(v.Value, out)
	case *ast.BackendDecl:
		for _, p := range v.Properties {
			collectExprRefs(p.Value, out)
		}
	case *ast.ProxyDecl:
		for _, p := range v.Properties {
			collectExprRefs(p.Value, out)
		}
		for _, r := range v.Requests {
			for _, p := range r.Properties {
				collectExprRefs(p.Value, out)
			}
			for _, sb := range []*ast.SchemaBlock{r.Body, r.Query, r.Headers} {
				if sb != nil {
					for _, f := range sb.Fields {
						collectTypeRefs(f.Type, out)
						collectExprRefs(f.Constraint, out)
					}
				}
			}
			if r.Authorize != nil {
				collectRefsFromNode(r.Authorize.Body, out)
			}
		}
		for _, hk := range v.Hooks {
			collectExprRefs(hk.Target, out)
		}
	case *ast.BlockStmt:
		for _, st := range v.Stmts {
			collectRefsFromNode(st, out)
		}
	case *ast.LetStmt:
		collectTypeRefs(v.Type, out)
		collectExprRefs(v.Value, out)
	case *ast.VarStmt:
		collectTypeRefs(v.Type, out)
		collectExprRefs(v.Value, out)
	case *ast.AssignStmt:
		collectExprRefs(v.Target, out)
		collectExprRefs(v.Value, out)
	case *ast.ExprStmt:
		collectExprRefs(v.Expr, out)
	case *ast.ReturnStmt:
		collectExprRefs(v.Value, out)
	case *ast.IfStmt:
		collectExprRefs(v.Cond, out)
		collectRefsFromNode(v.Then, out)
		collectRefsFromNode(v.Else, out)
	case *ast.WhileStmt:
		collectExprRefs(v.Cond, out)
		collectRefsFromNode(v.Body, out)
	case *ast.ForStmt:
		collectExprRefs(v.Iterable, out)
		collectRefsFromNode(v.Body, out)
	case *ast.MatchStmt:
		collectExprRefs(v.Subject, out)
		for _, arm := range v.Arms {
			collectPatternRefs(arm.Pattern, out)
			collectExprRefs(arm.Guard, out)
			if arm.Block != nil {
				collectRefsFromNode(arm.Block, out)
			} else {
				collectExprRefs(arm.Expr, out)
			}
		}
	case *ast.DeferStmt:
		collectExprRefs(v.Expr, out)
	}
}

func collectExprRefs(e ast.Expr, out map[string]bool) {
	if e == nil {
		return
	}
	switch v := e.(type) {
	case *ast.IdentExpr:
		out[v.Name] = true
	case *ast.QualifiedExpr:
		if len(v.Name.Parts) > 0 {
			out[v.Name.Parts[0]] = true
		}
	case *ast.BinaryExpr:
		collectExprRefs(v.Left, out)
		collectExprRefs(v.Right, out)
	case *ast.UnaryExpr:
		collectExprRefs(v.Operand, out)
	case *ast.CallExpr:
		collectExprRefs(v.Callee, out)
		for _, a := range v.Args {
			collectExprRefs(a, out)
		}
	case *ast.MemberExpr:
		collectExprRefs(v.Object, out)
	case *ast.IndexExpr:
		collectExprRefs(v.Target, out)
		collectExprRefs(v.Index, out)
	case *ast.TryExpr:
		collectExprRefs(v.Expr, out)
	case *ast.ParenExpr:
		collectExprRefs(v.Inner, out)
	case *ast.ArrayLiteralExpr:
		for _, el := range v.Elements {
			collectExprRefs(el, out)
		}
	case *ast.MapLiteralExpr:
		for _, en := range v.Entries {
			collectExprRefs(en.Key, out)
			collectExprRefs(en.Value, out)
		}
	case *ast.StructLiteralExpr:
		if len(v.TypeName.Parts) > 0 {
			out[v.TypeName.Parts[0]] = true
		}
		for _, fl := range v.Fields {
			collectExprRefs(fl.Value, out)
		}
	case *ast.LambdaExpr:
		for _, p := range v.Params {
			collectTypeRefs(p.Type, out)
		}
		collectTypeRefs(v.ReturnType, out)
		collectRefsFromNode(v.Body, out)
	case *ast.AwaitExpr:
		collectExprRefs(v.Expr, out)
	case *ast.MatchExpr:
		collectExprRefs(v.Subject, out)
		for _, arm := range v.Arms {
			collectPatternRefs(arm.Pattern, out)
			collectExprRefs(arm.Guard, out)
			if arm.Block != nil {
				collectRefsFromNode(arm.Block, out)
			} else {
				collectExprRefs(arm.Expr, out)
			}
		}
	}
}

func collectTypeRefs(t ast.TypeExpr, out map[string]bool) {
	if t == nil {
		return
	}
	switch v := t.(type) {
	case *ast.NamedType:
		if len(v.Name.Parts) > 0 {
			out[v.Name.Parts[0]] = true
		}
		for _, ta := range v.TypeArgs {
			collectTypeRefs(ta, out)
		}
	case *ast.UnionType:
		for _, o := range v.Options {
			collectTypeRefs(o, out)
		}
	case *ast.OptionalType:
		collectTypeRefs(v.Inner, out)
	case *ast.ArrayType:
		collectTypeRefs(v.Elem, out)
	case *ast.TupleType:
		for _, el := range v.Elements {
			collectTypeRefs(el, out)
		}
	}
}

func collectPatternRefs(p *ast.Pattern, out map[string]bool) {
	if p == nil {
		return
	}
	if p.Name != nil && len(p.Name.Parts) > 0 {
		out[p.Name.Parts[0]] = true
	}
	for _, a := range p.Alternatives {
		collectPatternRefs(a, out)
	}
}
