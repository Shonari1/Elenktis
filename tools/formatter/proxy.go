package formatter

import "elenktis/compiler/ast"

func (p *printer) formatBackendDecl(b *ast.BackendDecl) {
	prefix := ""
	if b.Pub {
		prefix = "pub "
	}
	p.line(prefix + "backend " + b.Name + " {")
	p.indent++
	for _, prop := range b.Properties {
		p.emitCommentsBefore(prop.Span.Start.Line)
		tc := p.consumeTrailingComment(prop.Span.End.Line)
		p.line(prop.Name + " = " + p.formatExpr(prop.Value) + tc)
	}
	p.emitCommentsBefore(b.Span.End.Line)
	p.indent--
	p.line("}")
}

func (p *printer) formatProxyDecl(px *ast.ProxyDecl) {
	prefix := ""
	if px.Pub {
		prefix = "pub "
	}
	p.line(prefix + "proxy " + px.Name + " {")
	p.indent++
	for _, prop := range px.Properties {
		p.emitCommentsBefore(prop.Span.Start.Line)
		tc := p.consumeTrailingComment(prop.Span.End.Line)
		p.line(prop.Name + " = " + p.formatExpr(prop.Value) + tc)
	}
	if px.Limits != nil {
		p.emitCommentsBefore(px.Limits.Span.Start.Line)
		p.line("limits {")
		p.indent++
		for _, prop := range px.Limits.Properties {
			p.emitCommentsBefore(prop.Span.Start.Line)
			tc := p.consumeTrailingComment(prop.Span.End.Line)
			p.line(prop.Name + " = " + p.formatExpr(prop.Value) + tc)
		}
		p.emitCommentsBefore(px.Limits.Span.End.Line)
		p.indent--
		p.line("}")
	}
	for _, req := range px.Requests {
		p.formatRequestDecl(req)
	}
	for _, hk := range px.Hooks {
		p.emitCommentsBefore(hk.Span.Start.Line)
		tc := p.consumeTrailingComment(hk.Span.End.Line)
		p.line("hook " + hk.Stage + " = " + p.formatExpr(hk.Target) + tc)
	}
	p.emitCommentsBefore(px.Span.End.Line)
	p.indent--
	p.line("}")
}

func (p *printer) formatRequestDecl(req *ast.RequestDecl) {
	p.emitCommentsBefore(req.Span.Start.Line)
	p.line("request " + req.Name + " {")
	p.indent++
	for _, prop := range req.Properties {
		p.emitCommentsBefore(prop.Span.Start.Line)
		tc := p.consumeTrailingComment(prop.Span.End.Line)
		p.line(prop.Name + " = " + p.formatExpr(prop.Value) + tc)
	}
	for _, sb := range []*ast.SchemaBlock{req.Body, req.Query, req.Headers} {
		if sb == nil {
			continue
		}
		p.emitCommentsBefore(sb.Span.Start.Line)
		kw := "body"
		switch sb.Section {
		case ast.SchemaQuery:
			kw = "query"
		case ast.SchemaHeaders:
			kw = "headers"
		}
		p.line(kw + " {")
		p.indent++
		for _, fl := range sb.Fields {
			p.emitCommentsBefore(fl.Span.Start.Line)
			tc := p.consumeTrailingComment(fl.Span.End.Line)
			line := fl.Name + ": " + formatTypeExpr(fl.Type)
			if fl.Constraint != nil {
				line += " where " + p.formatExpr(fl.Constraint)
			}
			p.line(line + "," + tc)
		}
		p.emitCommentsBefore(sb.Span.End.Line)
		p.indent--
		p.line("}")
	}
	if req.Replay != nil {
		p.emitCommentsBefore(req.Replay.Span.Start.Line)
		p.line("replay_protection {")
		p.indent++
		for _, prop := range req.Replay.Properties {
			p.emitCommentsBefore(prop.Span.Start.Line)
			tc := p.consumeTrailingComment(prop.Span.End.Line)
			p.line(prop.Name + " = " + p.formatExpr(prop.Value) + tc)
		}
		p.emitCommentsBefore(req.Replay.Span.End.Line)
		p.indent--
		p.line("}")
	}
	if req.Authorize != nil {
		p.emitCommentsBefore(req.Authorize.Span.Start.Line)
		p.writeIndent()
		p.buf.WriteString("authorize ")
		p.formatBlockInlineOpen(req.Authorize.Body)
	}
	p.emitCommentsBefore(req.Span.End.Line)
	p.indent--
	p.line("}")
}
