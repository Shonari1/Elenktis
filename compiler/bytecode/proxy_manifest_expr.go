package bytecode

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/mir"
	"elenktis/compiler/resolver"
	"elenktis/compiler/token"
)

func compileHookBinding(modName string, hk ast.HookDecl, mp *mir.Program, res *resolver.ResolvedProgram) ManifestHook {
	hb := ManifestHook{
		Stage:    hk.Stage,
		Function: refName(hk.Target),
		Module:   modName,
	}
	var mfn *mir.Function
	if res != nil && hk.Target != nil {
		if sym := res.Resolutions[hk.Target]; sym != nil {
			mfn = mp.FuncIndex[sym]
		}
	}
	if mfn == nil {
		for _, fn := range mp.Functions {
			if fn.Name == hb.Function && (fn.Module == modName || strings.HasSuffix(hb.Function, "."+fn.Name)) {
				mfn = fn
				break
			}
		}
	}
	if mfn != nil {
		hb.FuncID = uint32(mfn.ID)
		hb.Module = mfn.Module
		hb.Function = mfn.Name
		hb.ExpectsBody = len(mfn.Params) >= 2
	}
	return hb
}

func compileRequestSpec(req *ast.RequestDecl, defaultBackend string) ManifestRequest {
	mr := ManifestRequest{
		Name:            req.Name,
		Authentication:  "session",
		Signature:       "required",
		UnknownFields:   "reject",
		DuplicateFields: "reject",
		ForwardTo:       defaultBackend,
	}
	for _, prop := range req.Properties {
		switch prop.Name {
		case "id":
			if s, ok := litString(prop.Value); ok {
				mr.ID = s
			}
		case "method":
			mr.Method = refName(prop.Value)
		case "path":
			if s, ok := litString(prop.Value); ok {
				mr.Path = s
				mr.CanonicalPath, mr.Segments = canonicalizePath(s)
			}
		case "content_type":
			if s, ok := litString(prop.Value); ok {
				mr.ContentType = s
			}
		case "authentication":
			mr.Authentication = refName(prop.Value)
		case "signature":
			mr.Signature = refName(prop.Value)
		case "unknown_fields":
			mr.UnknownFields = refName(prop.Value)
		case "duplicate_fields":
			mr.DuplicateFields = refName(prop.Value)
		case "forward_to":
			if target := refName(prop.Value); target != "" {
				mr.ForwardTo = target
			}
		}
	}
	mr.Headers = compileSchemaFields(req.Headers)
	mr.Query = compileSchemaFields(req.Query)
	mr.Body = compileSchemaFields(req.Body)
	if req.Replay != nil {
		rp := &ManifestReplay{Enabled: true, Store: "distributed"}
		for _, prop := range req.Replay.Properties {
			switch prop.Name {
			case "enabled":
				if v, ok := litBool(prop.Value); ok {
					rp.Enabled = v
				}
			case "nonce_required":
				if v, ok := litBool(prop.Value); ok {
					rp.NonceRequired = v
				}
			case "max_age", "window":
				if ns, ok := litDuration(prop.Value); ok {
					rp.MaxAgeNs = ns
				}
			case "clock_skew":
				if ns, ok := litDuration(prop.Value); ok {
					rp.ClockSkewNs = ns
					rp.HasClockSkew = true
				}
			case "store":
				rp.Store = refName(prop.Value)
			}
		}
		mr.ReplayProtection = rp
	}
	if req.Authorize != nil && req.Authorize.Body != nil && len(req.Authorize.Body.Stmts) > 0 {
		if es, ok := req.Authorize.Body.Stmts[0].(*ast.ExprStmt); ok && es.Expr != nil {
			mr.Authorize = &ManifestAuthorize{
				Required: true,
				Expr:     formatExpr(es.Expr),
				AST:      lowerPredicate(es.Expr),
			}
		}
	}
	applyRequestPolicies(&mr, req.Policies)
	return mr
}

func compileSchemaFields(blk *ast.SchemaBlock) []ManifestField {
	if blk == nil {
		return nil
	}
	out := make([]ManifestField, 0, len(blk.Fields))
	for _, f := range blk.Fields {
		typStr, req := formatSchemaType(f.Type)
		mf := ManifestField{
			Name:     f.Name,
			Type:     typStr,
			Required: req,
		}
		if f.Constraint != nil {
			mf.Constraint = &ManifestConstraint{
				Expr: formatExpr(f.Constraint),
				AST:  lowerPredicate(f.Constraint),
			}
		}
		out = append(out, mf)
	}
	return out
}

func formatSchemaType(te ast.TypeExpr) (string, bool) {
	if te == nil {
		return "Any", true
	}
	switch t := te.(type) {
	case *ast.OptionalType:
		inner, _ := formatSchemaType(t.Inner)
		return inner + "?", false
	case *ast.ArrayType:
		inner, _ := formatSchemaType(t.Elem)
		return "[" + inner + "]", true
	case *ast.NamedType:
		name := strings.Join(t.Name.Parts, ".")
		if len(t.TypeArgs) == 0 {
			return name, true
		}
		args := make([]string, len(t.TypeArgs))
		for i, a := range t.TypeArgs {
			args[i], _ = formatSchemaType(a)
		}
		if name == "Option" && len(args) == 1 {
			return fmt.Sprintf("Option<%s>", args[0]), false
		}
		return fmt.Sprintf("%s<%s>", name, strings.Join(args, ", ")), true
	default:
		return "Any", true
	}
}

func canonicalizePath(raw string) (string, []ManifestSegment) {
	if raw == "" || raw == "/" {
		return "/", nil
	}
	trimmed := raw
	if len(trimmed) > 1 {
		trimmed = strings.TrimRight(trimmed, "/")
		if trimmed == "" {
			trimmed = "/"
		}
	}
	if trimmed == "/" {
		return "/", nil
	}
	parts := strings.Split(trimmed[1:], "/")
	segs := make([]ManifestSegment, 0, len(parts))
	canon := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			inner := p[1 : len(p)-1]
			if strings.HasSuffix(inner, "...") {
				name := strings.TrimSuffix(inner, "...")
				segs = append(segs, ManifestSegment{Kind: "wildcard", Value: name})
				canon = append(canon, "{"+name+"...}")
				continue
			}
			segs = append(segs, ManifestSegment{Kind: "param", Value: inner})
			canon = append(canon, "{"+inner+"}")
			continue
		}
		if strings.HasPrefix(p, ":") {
			name := p[1:]
			segs = append(segs, ManifestSegment{Kind: "param", Value: name})
			canon = append(canon, "{"+name+"}")
			continue
		}
		segs = append(segs, ManifestSegment{Kind: "literal", Value: p})
		canon = append(canon, p)
	}
	return "/" + strings.Join(canon, "/"), segs
}

func lowerPredicate(e ast.Expr) *PredicateNode {
	if e == nil {
		return nil
	}
	switch n := e.(type) {
	case *ast.ParenExpr:
		return lowerPredicate(n.Inner)
	case *ast.IdentExpr:
		return &PredicateNode{Op: "ident", Str: n.Name}
	case *ast.QualifiedExpr:
		return &PredicateNode{Op: "ident", Str: strings.Join(n.Name.Parts, ".")}
	case *ast.MemberExpr:
		return &PredicateNode{Op: "member", Arg: lowerPredicate(n.Object), Str: n.Member}
	case *ast.UnaryExpr:
		return &PredicateNode{Op: "unary", Str: n.Op.String(), Arg: lowerPredicate(n.Operand)}
	case *ast.BinaryExpr:
		return &PredicateNode{Op: "binary", Str: n.Op.String(), Left: lowerPredicate(n.Left), Right: lowerPredicate(n.Right)}
	case *ast.CallExpr:
		args := make([]*PredicateNode, len(n.Args))
		for i, a := range n.Args {
			args[i] = lowerPredicate(a)
		}
		return &PredicateNode{Op: "call", Arg: lowerPredicate(n.Callee), Args: args}
	case *ast.LiteralExpr:
		p := &PredicateNode{Op: "lit"}
		switch n.TokenKind {
		case token.StringLit:
			p.Kind = "string"
			p.Str, _ = litString(n)
		case token.IntLit:
			p.Kind = "int"
			p.Int, _ = litInt(n)
		case token.FloatLit:
			p.Kind = "float"
			p.Float, _ = strconv.ParseFloat(strings.ReplaceAll(n.Raw, "_", ""), 64)
		case token.KwTrue, token.KwFalse:
			p.Kind = "bool"
			p.Bool = n.TokenKind == token.KwTrue
		case token.KwNull:
			p.Kind = "null"
		case token.DurationLit:
			p.Kind = "duration"
			p.Int, _ = litDuration(n)
		case token.SizeLit:
			p.Kind = "size"
			p.UInt, _ = litSizeOrUint(n)
		}
		return p
	}
	return nil
}

func formatExpr(e ast.Expr) string {
	if e == nil {
		return ""
	}
	switch n := e.(type) {
	case *ast.LiteralExpr:
		return n.Raw
	case *ast.IdentExpr:
		return n.Name
	case *ast.QualifiedExpr:
		return strings.Join(n.Name.Parts, ".")
	case *ast.ParenExpr:
		return "(" + formatExpr(n.Inner) + ")"
	case *ast.MemberExpr:
		return formatExpr(n.Object) + "." + n.Member
	case *ast.UnaryExpr:
		return n.Op.String() + formatExpr(n.Operand)
	case *ast.BinaryExpr:
		return formatExpr(n.Left) + " " + n.Op.String() + " " + formatExpr(n.Right)
	case *ast.CallExpr:
		args := make([]string, len(n.Args))
		for i, a := range n.Args {
			args[i] = formatExpr(a)
		}
		return formatExpr(n.Callee) + "(" + strings.Join(args, ", ") + ")"
	default:
		return ""
	}
}

func refName(e ast.Expr) string {
	switch n := e.(type) {
	case *ast.IdentExpr:
		return n.Name
	case *ast.QualifiedExpr:
		return strings.Join(n.Name.Parts, ".")
	default:
		return ""
	}
}

func litString(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok || lit.TokenKind != token.StringLit || len(lit.Raw) < 2 {
		return "", false
	}
	s, err := token.UnescapeString(lit.Raw[1 : len(lit.Raw)-1])
	return s, err == nil
}

func litBool(e ast.Expr) (bool, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok {
		return false, false
	}
	if lit.TokenKind == token.KwTrue {
		return true, true
	}
	if lit.TokenKind == token.KwFalse {
		return false, true
	}
	return false, false
}

func litDuration(e ast.Expr) (int64, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok || lit.TokenKind != token.DurationLit {
		return 0, false
	}
	ns, err := token.ParseDurationLiteral(lit.Raw)
	return ns, err == nil
}

func litInt(e ast.Expr) (int64, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok || lit.TokenKind != token.IntLit {
		return 0, false
	}
	bi, ok := new(big.Int).SetString(strings.ReplaceAll(lit.Raw, "_", ""), 0)
	if !ok || !bi.IsInt64() {
		return 0, false
	}
	return bi.Int64(), true
}

func litSizeOrUint(e ast.Expr) (uint64, bool) {
	lit, ok := e.(*ast.LiteralExpr)
	if !ok {
		return 0, false
	}
	if lit.TokenKind == token.SizeLit {
		sz, err := token.ParseSizeLiteral(lit.Raw)
		return sz, err == nil
	}
	if lit.TokenKind == token.IntLit {
		bi, ok := new(big.Int).SetString(strings.ReplaceAll(lit.Raw, "_", ""), 0)
		if !ok || !bi.IsUint64() {
			return 0, false
		}
		return bi.Uint64(), true
	}
	return 0, false
}
