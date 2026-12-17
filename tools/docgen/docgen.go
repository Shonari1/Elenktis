package docgen

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
)

// DocItem captures documentation metadata for a single exported symbol.
type DocItem struct {
	Kind      string
	Name      string
	Signature string
	Doc       string
}

// GenerateDirectory loads .elen files in rootDir and produces deterministic markdown docs keyed by filename.
func GenerateDirectory(rootDir string) (map[string]string, error) {
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, err := resolver.LoadDirectory(rootDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		return nil, err
	}
	if bag.HasErrors() {
		return nil, fmt.Errorf("cannot generate docs due to syntax errors (%d diagnostic(s))", len(bag.Diagnostics()))
	}
	return Generate(units), nil
}

// WriteDirectory generates documentation for rootDir and writes deterministic markdown files into outDir.
func WriteDirectory(rootDir, outDir string) ([]string, error) {
	docs, err := GenerateDirectory(rootDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("create doc output directory %q: %w", outDir, err)
	}
	names := make([]string, 0, len(docs))
	for k := range docs {
		names = append(names, k)
	}
	sort.Strings(names)
	written := make([]string, 0, len(names))
	for _, name := range names {
		clean := filepath.Clean(name)
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
			return nil, fmt.Errorf("unsafe doc output filename %q", name)
		}
		target := filepath.Join(outDir, clean)
		if err := os.WriteFile(target, []byte(docs[name]), 0o644); err != nil {
			return nil, fmt.Errorf("write doc file %q: %w", target, err)
		}
		written = append(written, target)
	}
	return written, nil
}

// Generate renders deterministic Markdown documentation for parsed ModuleUnits.
func Generate(units []*resolver.ModuleUnit) map[string]string {
	out := make(map[string]string, len(units)+1)
	sorted := append([]*resolver.ModuleUnit(nil), units...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	var index strings.Builder
	index.WriteString("# Elenktis Module Index\n\n")

	for _, unit := range sorted {
		if unit == nil {
			continue
		}
		modDoc, items := extractModuleDocs(unit)
		mdName := unit.Name + ".md"
		out[mdName] = renderModuleMarkdown(unit.Name, modDoc, items)

		summary := "No module summary."
		if modDoc != "" {
			summary = strings.SplitN(modDoc, "\n", 2)[0]
		}
		fmt.Fprintf(&index, "- [`%s`](%s) — %s\n", unit.Name, mdName, summary)
	}
	out["INDEX.md"] = index.String()
	return out
}

func extractModuleDocs(unit *resolver.ModuleUnit) (string, []DocItem) {
	var modDoc string
	var items []DocItem
	for _, pu := range unit.Files {
		if pu == nil || pu.AST == nil {
			continue
		}
		if pu.AST.Module != nil && modDoc == "" {
			modDoc = docBeforeLine(pu.AST.Comments, pu.AST.Module.Span.Start.Line)
		}
		for _, decl := range pu.AST.Decls {
			if item, ok := extractDeclDoc(pu.AST.Comments, decl); ok {
				items = append(items, item)
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].Name < items[j].Name
	})
	return modDoc, items
}

func extractDeclDoc(comments []token.Token, d ast.Decl) (DocItem, bool) {
	switch n := d.(type) {
	case *ast.FuncDecl:
		if !n.Pub {
			return DocItem{}, false
		}
		return DocItem{
			Kind:      "Function",
			Name:      n.Name,
			Signature: formatFuncSig(n),
			Doc:       docBeforeLine(comments, n.Span.Start.Line),
		}, true
	case *ast.TypeDecl:
		if !n.Pub {
			return DocItem{}, false
		}
		return DocItem{
			Kind:      "Type",
			Name:      n.Name,
			Signature: formatTypeDeclSig(n),
			Doc:       docBeforeLine(comments, n.Span.Start.Line),
		}, true
	case *ast.ConstDecl:
		if !n.Pub {
			return DocItem{}, false
		}
		return DocItem{
			Kind:      "Constant",
			Name:      n.Name,
			Signature: fmt.Sprintf("pub const %s: %s", n.Name, formatTypeExpr(n.Type)),
			Doc:       docBeforeLine(comments, n.Span.Start.Line),
		}, true
	case *ast.GlobalDecl:
		if !n.Pub {
			return DocItem{}, false
		}
		kw := "let"
		if n.Mutable {
			kw = "var"
		}
		return DocItem{
			Kind:      "Global",
			Name:      n.Name,
			Signature: fmt.Sprintf("pub %s %s: %s", kw, n.Name, formatTypeExpr(n.Type)),
			Doc:       docBeforeLine(comments, n.Span.Start.Line),
		}, true
	case *ast.BackendDecl:
		if !n.Pub {
			return DocItem{}, false
		}
		return DocItem{
			Kind:      "Backend",
			Name:      n.Name,
			Signature: fmt.Sprintf("pub backend %s", n.Name),
			Doc:       docBeforeLine(comments, n.Span.Start.Line),
		}, true
	case *ast.ProxyDecl:
		if !n.Pub {
			return DocItem{}, false
		}
		return DocItem{
			Kind:      "Proxy",
			Name:      n.Name,
			Signature: fmt.Sprintf("pub proxy %s", n.Name),
			Doc:       docBeforeLine(comments, n.Span.Start.Line),
		}, true
	}
	return DocItem{}, false
}

func docBeforeLine(comments []token.Token, declLine uint) string {
	if declLine <= 1 {
		return ""
	}
	byLine := make(map[uint]string)
	for _, c := range comments {
		if c.Kind == token.DocComment {
			byLine[c.Span.Start.Line] = c.Lexeme
		}
	}
	var lines []string
	cur := declLine - 1
	for cur >= 1 {
		raw, ok := byLine[cur]
		if !ok {
			break
		}
		text := strings.TrimPrefix(raw, "///")
		text = strings.TrimPrefix(text, " ")
		lines = append(lines, strings.TrimRight(text, " \t"))
		cur--
	}
	if len(lines) == 0 {
		return ""
	}
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return strings.Join(lines, "\n")
}

func renderModuleMarkdown(modName, modDoc string, items []DocItem) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Module `%s`\n\n", modName)
	if modDoc != "" {
		b.WriteString(modDoc + "\n\n")
	}
	if len(items) == 0 {
		b.WriteString("_No public declarations._\n")
		return b.String()
	}
	for _, item := range items {
		fmt.Fprintf(&b, "## %s `%s`\n\n", item.Kind, item.Name)
		fmt.Fprintf(&b, "```elen\n%s\n```\n\n", item.Signature)
		if item.Doc != "" {
			b.WriteString(item.Doc + "\n\n")
		}
	}
	return b.String()
}

func formatFuncSig(f *ast.FuncDecl) string {
	var b strings.Builder
	b.WriteString("pub ")
	if f.Async {
		b.WriteString("async ")
	}
	b.WriteString("fn " + f.Name)
	if len(f.GenericParams) > 0 {
		gp := make([]string, len(f.GenericParams))
		for i, g := range f.GenericParams {
			gp[i] = g.Name
		}
		b.WriteString("<" + strings.Join(gp, ", ") + ">")
	}
	pars := make([]string, len(f.Params))
	for i, p := range f.Params {
		pars[i] = p.Name + ": " + formatTypeExpr(p.Type)
	}
	b.WriteString("(" + strings.Join(pars, ", ") + ")")
	if f.ReturnType != nil {
		b.WriteString(" -> " + formatTypeExpr(f.ReturnType))
	}
	return b.String()
}

func formatTypeDeclSig(t *ast.TypeDecl) string {
	head := "pub type " + t.Name
	if t.Alias != nil {
		return head + " = " + formatTypeExpr(t.Alias)
	}
	switch t.Body.(type) {
	case *ast.StructDecl:
		return head + " struct { ... }"
	case *ast.EnumDecl:
		return head + " enum { ... }"
	}
	return head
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
