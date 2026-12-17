package formatter

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/parser"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

const indentUnit = "    "

// FormatBytes deterministically formats an Elenktis source buffer.
// On lexical or syntax errors it fails cleanly without mutating the source.
func FormatBytes(path string, src []byte) ([]byte, []source.Diagnostic, error) {
	limits := token.DefaultSourceLimits()
	sf, err := source.NewSourceFile(path, src, limits.MaxFileBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("load %q for formatting: %w", path, err)
	}
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	fileAST := parser.Parse(sf, limits, bag)
	if bag.HasErrors() || fileAST == nil {
		diags := bag.Diagnostics()
		return nil, diags, fmt.Errorf("cannot format %q due to syntax errors (%d diagnostic(s))", path, len(diags))
	}
	out := []byte(FormatAST(fileAST))
	return out, bag.Diagnostics(), nil
}

// NeedsFormat reports whether src differs from its canonical formatted output.
func NeedsFormat(path string, src []byte) (bool, []byte, []source.Diagnostic, error) {
	formatted, diags, err := FormatBytes(path, src)
	if err != nil {
		return false, nil, diags, err
	}
	return !bytes.Equal(src, formatted), formatted, diags, nil
}

// FormatAST renders a parsed *ast.File into canonical Elenktis 1.0 source text.
func FormatAST(file *ast.File) string {
	p := &printer{
		comments: append([]token.Token(nil), file.Comments...),
	}
	sort.SliceStable(p.comments, func(i, j int) bool {
		return p.comments[i].Span.Start.Offset < p.comments[j].Span.Start.Offset
	})
	p.formatFile(file)
	out := p.buf.String()
	out = strings.TrimRight(out, "\n") + "\n"
	return out
}

type printer struct {
	buf      strings.Builder
	indent   int
	comments []token.Token
	cIdx     int
}

func (p *printer) writeIndent() {
	for i := 0; i < p.indent; i++ {
		p.buf.WriteString(indentUnit)
	}
}

func (p *printer) line(s string) {
	p.writeIndent()
	p.buf.WriteString(s)
	p.buf.WriteByte('\n')
}

func (p *printer) consumeTrailingComment(line uint) string {
	if line == 0 || p.cIdx >= len(p.comments) {
		return ""
	}
	c := p.comments[p.cIdx]
	if c.Span.Start.Line == line {
		p.cIdx++
		return " " + strings.TrimSpace(c.Lexeme)
	}
	return ""
}

func (p *printer) emitCommentsBefore(line uint) {
	if line == 0 {
		return
	}
	for p.cIdx < len(p.comments) && p.comments[p.cIdx].Span.Start.Line < line {
		p.line(strings.TrimRight(p.comments[p.cIdx].Lexeme, " \t"))
		p.cIdx++
	}
}

func (p *printer) emitRemainingComments() {
	for p.cIdx < len(p.comments) {
		p.line(strings.TrimRight(p.comments[p.cIdx].Lexeme, " \t"))
		p.cIdx++
	}
}

type importEntry struct {
	decl     *ast.ImportDecl
	path     string
	leading  []token.Token
	trailing string
}

func (p *printer) formatFile(f *ast.File) {
	if f.Module != nil {
		p.emitCommentsBefore(f.Module.Span.Start.Line)
		tc := p.consumeTrailingComment(f.Module.Span.End.Line)
		p.line("module " + strings.Join(f.Module.Name.Parts, ".") + tc)
	}

	if len(f.Imports) > 0 {
		p.buf.WriteByte('\n')
		entries := make([]importEntry, 0, len(f.Imports))
		for _, imp := range f.Imports {
			var leading []token.Token
			for p.cIdx < len(p.comments) && p.comments[p.cIdx].Span.Start.Line < imp.Span.Start.Line {
				leading = append(leading, p.comments[p.cIdx])
				p.cIdx++
			}
			tc := p.consumeTrailingComment(imp.Span.End.Line)
			entries = append(entries, importEntry{
				decl:     imp,
				path:     strings.Join(imp.Path.Parts, "."),
				leading:  leading,
				trailing: tc,
			})
		}
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].path != entries[j].path {
				return entries[i].path < entries[j].path
			}
			return entries[i].decl.Alias < entries[j].decl.Alias
		})
		for _, e := range entries {
			for _, lc := range e.leading {
				p.line(strings.TrimRight(lc.Lexeme, " \t"))
			}
			stmt := "import " + e.path
			if e.decl.Alias != "" {
				stmt += " as " + e.decl.Alias
			}
			p.line(stmt + e.trailing)
		}
	}

	for _, decl := range f.Decls {
		p.buf.WriteByte('\n')
		p.emitCommentsBefore(decl.NodeSpan().Start.Line)
		p.formatDecl(decl)
	}

	if p.cIdx < len(p.comments) {
		p.buf.WriteByte('\n')
		p.emitRemainingComments()
	}
}

func (p *printer) formatDecl(d ast.Decl) {
	switch n := d.(type) {
	case *ast.FuncDecl:
		p.formatFuncDecl(n)
	case *ast.TypeDecl:
		p.formatTypeDecl(n)
	case *ast.ConstDecl:
		p.formatConstDecl(n)
	case *ast.GlobalDecl:
		p.formatGlobalDecl(n)
	case *ast.BackendDecl:
		p.formatBackendDecl(n)
	case *ast.ProxyDecl:
		p.formatProxyDecl(n)
	}
}

func (p *printer) formatFuncDecl(f *ast.FuncDecl) {
	var sig strings.Builder
	if f.Pub {
		sig.WriteString("pub ")
	}
	if f.Async {
		sig.WriteString("async ")
	}
	sig.WriteString("fn ")
	sig.WriteString(f.Name)
	sig.WriteString(formatGenericParams(f.GenericParams))

	params := make([]string, len(f.Params))
	for i, par := range f.Params {
		params[i] = par.Name + ": " + formatTypeExpr(par.Type)
	}
	retPart := ""
	if f.ReturnType != nil {
		retPart = " -> " + formatTypeExpr(f.ReturnType)
	}

	single := sig.String() + "(" + strings.Join(params, ", ") + ")" + retPart + " {"
	if len(params) > 3 || len(single) > 100 {
		p.line(sig.String() + "(")
		p.indent++
		for _, par := range params {
			p.line(par + ",")
		}
		p.indent--
		p.writeIndent()
		p.buf.WriteString(")" + retPart + " ")
	} else {
		p.writeIndent()
		p.buf.WriteString(sig.String() + "(" + strings.Join(params, ", ") + ")" + retPart + " ")
	}
	p.formatBlockInlineOpen(f.Body)
}

func (p *printer) formatTypeDecl(t *ast.TypeDecl) {
	var head strings.Builder
	if t.Pub {
		head.WriteString("pub ")
	}
	head.WriteString("type ")
	head.WriteString(t.Name)
	head.WriteString(formatGenericParams(t.GenericParams))

	if t.Alias != nil {
		tc := p.consumeTrailingComment(t.Span.End.Line)
		p.line(head.String() + " = " + formatTypeExpr(t.Alias) + tc)
		return
	}
	switch body := t.Body.(type) {
	case *ast.StructDecl:
		if len(body.Fields) == 0 {
			tc := p.consumeTrailingComment(t.Span.End.Line)
			p.line(head.String() + " struct {}" + tc)
			return
		}
		p.line(head.String() + " struct {")
		p.indent++
		for _, fl := range body.Fields {
			p.emitCommentsBefore(fl.Span.Start.Line)
			tc := p.consumeTrailingComment(fl.Span.End.Line)
			prefix := ""
			if fl.Pub {
				prefix = "pub "
			}
			p.line(prefix + fl.Name + ": " + formatTypeExpr(fl.Type) + "," + tc)
		}
		p.emitCommentsBefore(body.Span.End.Line)
		p.indent--
		p.line("}")
	case *ast.EnumDecl:
		if len(body.Variants) == 0 {
			tc := p.consumeTrailingComment(t.Span.End.Line)
			p.line(head.String() + " enum {}" + tc)
			return
		}
		p.line(head.String() + " enum {")
		p.indent++
		for _, v := range body.Variants {
			p.emitCommentsBefore(v.Span.Start.Line)
			tc := p.consumeTrailingComment(v.Span.End.Line)
			switch v.VariantKind {
			case ast.EnumVariantUnit:
				p.line(v.Name + "," + tc)
			case ast.EnumVariantTuple:
				ts := make([]string, len(v.TupleTypes))
				for i, tt := range v.TupleTypes {
					ts[i] = formatTypeExpr(tt)
				}
				p.line(v.Name + "(" + strings.Join(ts, ", ") + ")," + tc)
			case ast.EnumVariantStruct:
				p.line(v.Name + " {")
				p.indent++
				for _, fl := range v.Fields {
					p.emitCommentsBefore(fl.Span.Start.Line)
					ftc := p.consumeTrailingComment(fl.Span.End.Line)
					prefix := ""
					if fl.Pub {
						prefix = "pub "
					}
					p.line(prefix + fl.Name + ": " + formatTypeExpr(fl.Type) + "," + ftc)
				}
				p.indent--
				p.line("}," + tc)
			}
		}
		p.emitCommentsBefore(body.Span.End.Line)
		p.indent--
		p.line("}")
	}
}

func (p *printer) formatConstDecl(c *ast.ConstDecl) {
	prefix := ""
	if c.Pub {
		prefix = "pub "
	}
	tc := p.consumeTrailingComment(c.Span.End.Line)
	p.line(fmt.Sprintf("%sconst %s: %s = %s%s", prefix, c.Name, formatTypeExpr(c.Type), p.formatExpr(c.Value), tc))
}

func (p *printer) formatGlobalDecl(g *ast.GlobalDecl) {
	prefix := ""
	if g.Pub {
		prefix = "pub "
	}
	kw := "let"
	if g.Mutable {
		kw = "var"
	}
	tc := p.consumeTrailingComment(g.Span.End.Line)
	p.line(fmt.Sprintf("%s%s %s: %s = %s%s", prefix, kw, g.Name, formatTypeExpr(g.Type), p.formatExpr(g.Value), tc))
}
