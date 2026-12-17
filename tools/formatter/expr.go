package formatter

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/token"
)

func (p *printer) indentStr(depth int) string {
	return strings.Repeat(indentUnit, depth)
}

func (p *printer) formatBlockInlineOpen(b *ast.BlockStmt) {
	if b == nil {
		p.buf.WriteString("{}\n")
		return
	}
	if len(b.Stmts) == 0 && !p.hasCommentBefore(b.Span.End.Line) {
		tc := p.consumeTrailingComment(b.Span.End.Line)
		p.buf.WriteString("{}" + tc + "\n")
		return
	}
	p.buf.WriteString("{\n")
	p.indent++
	for _, st := range b.Stmts {
		p.emitCommentsBefore(st.NodeSpan().Start.Line)
		p.formatStmt(st)
	}
	p.emitCommentsBefore(b.Span.End.Line)
	p.indent--
	tc := p.consumeTrailingComment(b.Span.End.Line)
	p.line("}" + tc)
}

func (p *printer) hasCommentBefore(line uint) bool {
	return p.cIdx < len(p.comments) && p.comments[p.cIdx].Span.Start.Line < line
}

func (p *printer) formatStmt(s ast.Stmt) {
	if s == nil {
		return
	}
	tc := p.consumeTrailingComment(s.NodeSpan().End.Line)
	switch n := s.(type) {
	case *ast.BlockStmt:
		p.writeIndent()
		p.formatBlockInlineOpen(n)
	case *ast.LetStmt:
		ty := ""
		if n.Type != nil {
			ty = ": " + formatTypeExpr(n.Type)
		}
		p.line(fmt.Sprintf("let %s%s = %s%s", n.Name, ty, p.formatExpr(n.Value), tc))
	case *ast.VarStmt:
		ty := ""
		if n.Type != nil {
			ty = ": " + formatTypeExpr(n.Type)
		}
		p.line(fmt.Sprintf("var %s%s = %s%s", n.Name, ty, p.formatExpr(n.Value), tc))
	case *ast.AssignStmt:
		p.line(fmt.Sprintf("%s %s %s%s", p.formatExpr(n.Target), n.Op.String(), p.formatExpr(n.Value), tc))
	case *ast.ExprStmt:
		p.line(p.formatExpr(n.Expr) + tc)
	case *ast.ReturnStmt:
		if n.Value == nil {
			p.line("return" + tc)
		} else {
			p.line("return " + p.formatExpr(n.Value) + tc)
		}
	case *ast.IfStmt:
		p.writeIndent()
		p.formatIfChain(n)
	case *ast.WhileStmt:
		p.writeIndent()
		p.buf.WriteString("while " + p.formatExpr(n.Cond) + " ")
		p.formatBlockInlineOpen(n.Body)
	case *ast.ForStmt:
		p.writeIndent()
		p.buf.WriteString("for " + n.Var + " in " + p.formatExpr(n.Iterable) + " ")
		p.formatBlockInlineOpen(n.Body)
	case *ast.MatchStmt:
		p.writeIndent()
		p.buf.WriteString("match " + p.formatExpr(n.Subject) + " {\n")
		p.indent++
		p.formatMatchArms(n.Arms, n.Span.End.Line)
		p.indent--
		p.line("}" + tc)
	case *ast.BreakStmt:
		p.line("break" + tc)
	case *ast.ContinueStmt:
		p.line("continue" + tc)
	case *ast.DeferStmt:
		p.line("defer " + p.formatExpr(n.Expr) + tc)
	}
}

func (p *printer) formatIfChain(n *ast.IfStmt) {
	p.buf.WriteString("if " + p.formatExpr(n.Cond) + " {\n")
	p.indent++
	if n.Then != nil {
		for _, st := range n.Then.Stmts {
			p.emitCommentsBefore(st.NodeSpan().Start.Line)
			p.formatStmt(st)
		}
		p.emitCommentsBefore(n.Then.Span.End.Line)
	}
	p.indent--
	p.writeIndent()
	p.buf.WriteByte('}')
	if n.Else != nil {
		p.buf.WriteString(" else ")
		switch e := n.Else.(type) {
		case *ast.IfStmt:
			p.formatIfChain(e)
			return
		case *ast.BlockStmt:
			p.formatBlockInlineOpen(e)
			return
		}
	}
	p.buf.WriteByte('\n')
}

func (p *printer) formatMatchArms(arms []ast.MatchArm, closeLine uint) {
	for _, arm := range arms {
		p.emitCommentsBefore(arm.Span.Start.Line)
		head := formatPattern(arm.Pattern)
		if arm.Guard != nil {
			head += " if " + p.formatExpr(arm.Guard)
		}
		head += " => "
		if arm.Block != nil {
			p.writeIndent()
			p.buf.WriteString(head)
			p.formatBlockInlineOpen(arm.Block)
		} else {
			tc := p.consumeTrailingComment(arm.Span.End.Line)
			p.line(head + p.formatExpr(arm.Expr) + "," + tc)
		}
	}
	p.emitCommentsBefore(closeLine)
}

func formatPattern(pat *ast.Pattern) string {
	if pat == nil {
		return "_"
	}
	switch pat.PatternKind {
	case ast.PatternWildcard:
		return "_"
	case ast.PatternLiteral:
		if pat.Literal != nil {
			return pat.Literal.Raw
		}
	case ast.PatternIdent, ast.PatternQualified:
		if pat.Name != nil {
			return strings.Join(pat.Name.Parts, ".")
		}
	case ast.PatternOr:
		parts := make([]string, len(pat.Alternatives))
		for i, a := range pat.Alternatives {
			parts[i] = formatPattern(a)
		}
		return strings.Join(parts, " | ")
	}
	return "_"
}

func (p *printer) formatExpr(e ast.Expr) string {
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
	case *ast.BinaryExpr:
		return fmt.Sprintf("%s %s %s", p.formatExpr(n.Left), n.Op.String(), p.formatExpr(n.Right))
	case *ast.UnaryExpr:
		if n.Op == token.AmpMut {
			return "&mut " + p.formatExpr(n.Operand)
		}
		return n.Op.String() + p.formatExpr(n.Operand)
	case *ast.CallExpr:
		callee := p.formatExpr(n.Callee)
		args := make([]string, len(n.Args))
		hasMultiline := false
		for i, a := range n.Args {
			args[i] = p.formatExpr(a)
			if strings.Contains(args[i], "\n") {
				hasMultiline = true
			}
		}
		single := callee + "(" + strings.Join(args, ", ") + ")"
		if len(args) > 0 && (hasMultiline || len(args) > 4 || len(single) > 96) {
			return formatMultilineWrap(callee+"(", ")", args, p.indent)
		}
		return single
	case *ast.MemberExpr:
		return p.formatExpr(n.Object) + "." + n.Member
	case *ast.IndexExpr:
		return p.formatExpr(n.Target) + "[" + p.formatExpr(n.Index) + "]"
	case *ast.TryExpr:
		return p.formatExpr(n.Expr) + "?"
	case *ast.ParenExpr:
		return "(" + p.formatExpr(n.Inner) + ")"
	case *ast.ArrayLiteralExpr:
		elems := make([]string, len(n.Elements))
		hasML := false
		for i, el := range n.Elements {
			elems[i] = p.formatExpr(el)
			if strings.Contains(elems[i], "\n") {
				hasML = true
			}
		}
		single := "[" + strings.Join(elems, ", ") + "]"
		if len(elems) > 0 && (hasML || len(elems) > 5 || len(single) > 88) {
			return formatMultilineWrap("[", "]", elems, p.indent)
		}
		return single
	case *ast.MapLiteralExpr:
		entries := make([]string, len(n.Entries))
		hasML := false
		for i, en := range n.Entries {
			entries[i] = p.formatExpr(en.Key) + ": " + p.formatExpr(en.Value)
			if strings.Contains(entries[i], "\n") {
				hasML = true
			}
		}
		single := "{" + strings.Join(entries, ", ") + "}"
		if len(entries) > 0 {
			single = "{ " + strings.Join(entries, ", ") + " }"
		}
		if len(entries) > 0 && (hasML || len(entries) > 3 || len(single) > 88) {
			return formatMultilineWrap("{", "}", entries, p.indent)
		}
		return single
	case *ast.StructLiteralExpr:
		name := strings.Join(n.TypeName.Parts, ".")
		if len(n.Fields) == 0 {
			return name + " {}"
		}
		fields := make([]string, len(n.Fields))
		hasML := false
		for i, fl := range n.Fields {
			fields[i] = fl.Name + ": " + p.formatExpr(fl.Value)
			if strings.Contains(fields[i], "\n") {
				hasML = true
			}
		}
		single := name + " { " + strings.Join(fields, ", ") + " }"
		if hasML || len(fields) > 3 || len(single) > 88 {
			return formatMultilineWrap(name+" {", "}", fields, p.indent)
		}
		return single
	case *ast.LambdaExpr:
		return p.formatLambdaExpr(n)
	case *ast.AwaitExpr:
		return "await " + p.formatExpr(n.Expr)
	case *ast.MatchExpr:
		var b strings.Builder
		b.WriteString("match " + p.formatExpr(n.Subject) + " {\n")
		p.indent++
		for _, arm := range n.Arms {
			b.WriteString(p.indentStr(p.indent))
			b.WriteString(formatPattern(arm.Pattern))
			if arm.Guard != nil {
				b.WriteString(" if " + p.formatExpr(arm.Guard))
			}
			b.WriteString(" => ")
			if arm.Block != nil {
				b.WriteString(p.formatSubBlock(arm.Block))
			} else {
				b.WriteString(p.formatExpr(arm.Expr) + ",")
			}
			b.WriteByte('\n')
		}
		p.indent--
		b.WriteString(p.indentStr(p.indent) + "}")
		return b.String()
	}
	return ""
}

func (p *printer) formatLambdaExpr(n *ast.LambdaExpr) string {
	var head strings.Builder
	if len(n.Params) == 0 {
		head.WriteString("||")
	} else {
		pars := make([]string, len(n.Params))
		for i, par := range n.Params {
			pars[i] = par.Name + ": " + formatTypeExpr(par.Type)
		}
		head.WriteString("|" + strings.Join(pars, ", ") + "|")
	}
	if n.ReturnType != nil {
		head.WriteString(" -> " + formatTypeExpr(n.ReturnType))
	}
	head.WriteByte(' ')
	head.WriteString(p.formatSubBlock(n.Body))
	return head.String()
}

func (p *printer) formatSubBlock(blk *ast.BlockStmt) string {
	if blk == nil || len(blk.Stmts) == 0 {
		return "{}"
	}
	sub := &printer{
		indent:   p.indent + 1,
		comments: p.comments,
		cIdx:     p.cIdx,
	}
	sub.buf.WriteString("{\n")
	for _, st := range blk.Stmts {
		sub.emitCommentsBefore(st.NodeSpan().Start.Line)
		sub.formatStmt(st)
	}
	sub.emitCommentsBefore(blk.Span.End.Line)
	p.cIdx = sub.cIdx
	sub.indent--
	sub.writeIndent()
	sub.buf.WriteByte('}')
	return sub.buf.String()
}

func formatMultilineWrap(open, close string, items []string, baseIndent int) string {
	var b strings.Builder
	b.WriteString(open)
	b.WriteByte('\n')
	inner := strings.Repeat(indentUnit, baseIndent+1)
	for _, item := range items {
		b.WriteString(inner)
		b.WriteString(item)
		b.WriteString(",\n")
	}
	b.WriteString(strings.Repeat(indentUnit, baseIndent))
	b.WriteString(close)
	return b.String()
}

func formatGenericParams(gp []ast.GenericParam) string {
	if len(gp) == 0 {
		return ""
	}
	parts := make([]string, len(gp))
	for i, g := range gp {
		if len(g.Bounds) == 0 {
			parts[i] = g.Name
			continue
		}
		bs := make([]string, len(g.Bounds))
		for j, b := range g.Bounds {
			bs[j] = strings.Join(b.Parts, ".")
		}
		parts[i] = g.Name + ": " + strings.Join(bs, " + ")
	}
	return "<" + strings.Join(parts, ", ") + ">"
}

func formatTypeExpr(t ast.TypeExpr) string {
	if t == nil {
		return ""
	}
	switch n := t.(type) {
	case *ast.NamedType:
		base := strings.Join(n.Name.Parts, ".")
		if len(n.TypeArgs) == 0 {
			return base
		}
		args := make([]string, len(n.TypeArgs))
		for i, a := range n.TypeArgs {
			args[i] = formatTypeExpr(a)
		}
		return base + "<" + strings.Join(args, ", ") + ">"
	case *ast.UnionType:
		opts := make([]string, len(n.Options))
		for i, o := range n.Options {
			opts[i] = formatTypeExpr(o)
		}
		return strings.Join(opts, " | ")
	case *ast.OptionalType:
		return formatTypeExpr(n.Inner) + "?"
	case *ast.ArrayType:
		return "[" + formatTypeExpr(n.Elem) + "]"
	case *ast.TupleType:
		if len(n.Elements) == 0 {
			return "()"
		}
		elems := make([]string, len(n.Elements))
		for i, el := range n.Elements {
			elems[i] = formatTypeExpr(el)
		}
		return "(" + strings.Join(elems, ", ") + ")"
	}
	return ""
}
