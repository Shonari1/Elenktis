package types

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

func (c *checker) checkMatch(subj ast.Expr, arms []ast.MatchArm, expected Type, span source.Span, scope *resolver.Scope) Type {
	subjT := materializeType(c.inferExpr(subj, scope))
	hasWildcard := false
	covered := make(map[string]bool)

	var resultT Type = expected
	for _, arm := range arms {
		armScope := c.newChildScope(scope, resolver.ScopeBlock)
		c.bindPattern(arm.Pattern, subjT, armScope)
		if arm.Guard != nil {
			c.checkExpr(arm.Guard, TypBool, armScope)
		}
		if arm.Guard == nil {
			collectCoverage(arm.Pattern, subjT, covered, &hasWildcard)
		}
		var armT Type
		if arm.Block != nil {
			c.checkBlock(arm.Block, armScope)
			armT = TypUnit
		} else if arm.Expr != nil {
			if expected != nil {
				armT = c.checkExpr(arm.Expr, expected, armScope)
			} else {
				armT = c.inferExpr(arm.Expr, armScope)
			}
		}
		if resultT == nil && armT != nil {
			resultT = materializeType(armT)
		} else if resultT != nil && armT != nil {
			c.expectAssignable(armT, resultT, arm.Span)
		}
	}

	if !hasWildcard && subjT.Kind() != KindError {
		switch s := subjT.(type) {
		case *PrimitiveType:
			if s.kind == KindBool && (!covered["true"] || !covered["false"]) {
				c.err("ELEN-TYP-0014", "non-exhaustive match on Bool: cover both 'true' and 'false' or add '_'", span)
			}
		case *GenericType:
			if s.kind == KindOption && (!covered["Some"] || (!covered["None"] && !covered["null"])) {
				c.err("ELEN-TYP-0014", "non-exhaustive match on Option: cover 'Some' and 'None'/'null' or add '_'", span)
			}
			if s.kind == KindResult && (!covered["Ok"] || !covered["Err"]) {
				c.err("ELEN-TYP-0014", "non-exhaustive match on Result: cover both 'Ok' and 'Err' or add '_'", span)
			}
		case *EnumType:
			var missing []string
			for _, v := range s.Variants {
				if !covered[v.Name] {
					missing = append(missing, v.Name)
				}
			}
			if len(missing) > 0 {
				c.err("ELEN-TYP-0014", fmt.Sprintf("non-exhaustive match on enum %s: missing variants %s", s.Name, strings.Join(missing, ", ")), span)
			}
		}
	}

	if resultT == nil {
		return TypUnit
	}
	return resultT
}

func isNullExpr(e ast.Expr) bool {
	lit, ok := e.(*ast.LiteralExpr)
	return ok && lit.TokenKind == token.KwNull
}

func (c *checker) bindPattern(pat *ast.Pattern, subjT Type, scope *resolver.Scope) {
	if pat == nil {
		return
	}
	switch pat.PatternKind {
	case ast.PatternLiteral:
		if pat.Literal != nil {
			c.checkLiteralExpr(pat.Literal, subjT, false)
		}
	case ast.PatternIdent:
		if pat.Name != nil && len(pat.Name.Parts) == 1 {
			name := pat.Name.Parts[0]
			if existing := c.prog.Resolutions[pat]; existing != nil {
				return
			}
			sym := &resolver.Symbol{Name: name, Kind: resolver.SymVar, Module: c.curMod, Span: pat.Span}
			_, _ = scope.Define(sym)
			c.localTypes[sym] = subjT
		}
	case ast.PatternOr:
		for _, alt := range pat.Alternatives {
			c.bindPattern(alt, subjT, scope)
		}
	}
}

func collectCoverage(pat *ast.Pattern, subjT Type, covered map[string]bool, hasWildcard *bool) {
	if pat == nil {
		return
	}
	switch pat.PatternKind {
	case ast.PatternWildcard:
		*hasWildcard = true
	case ast.PatternLiteral:
		if pat.Literal != nil {
			covered[pat.Literal.Raw] = true
		}
	case ast.PatternIdent:
		if pat.Name != nil && len(pat.Name.Parts) == 1 {
			name := pat.Name.Parts[0]
			switch name {
			case "Some", "None", "Ok", "Err":
				covered[name] = true
			default:
				if en, ok := subjT.(*EnumType); ok {
					if _, exists := en.VariantIndex[name]; exists {
						covered[name] = true
						return
					}
				}
				*hasWildcard = true
			}
		}
	case ast.PatternQualified:
		if pat.Name != nil && len(pat.Name.Parts) > 0 {
			covered[pat.Name.Parts[len(pat.Name.Parts)-1]] = true
		}
	case ast.PatternOr:
		for _, alt := range pat.Alternatives {
			collectCoverage(alt, subjT, covered, hasWildcard)
		}
	}
}
