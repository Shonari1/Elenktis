package linter

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

// Lint runs static and security lint checks across a type-checked Elenktis program.
func Lint(typed *types.TypedProgram, bag *source.DiagnosticBag) []source.Diagnostic {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	if typed == nil || typed.Resolved == nil {
		return bag.Diagnostics()
	}

	hookFns := collectHookFunctions(typed.Resolved)
	l := &lintCtx{
		typed:   typed,
		res:     typed.Resolved,
		bag:     bag,
		hookFns: hookFns,
	}
	l.collectReferences()

	for _, modName := range typed.Resolved.TopoOrder {
		rm := typed.Resolved.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		for _, pu := range rm.Unit.Files {
			l.checkFile(rm, pu.AST)
		}
	}
	return bag.Diagnostics()
}

// LintInputs parses, resolves, type-checks, and lints in-memory source inputs.
func LintInputs(inputs []resolver.SourceInput) ([]source.Diagnostic, error) {
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, err := resolver.LoadInputs(inputs, token.DefaultSourceLimits(), bag)
	if err != nil {
		return bag.Diagnostics(), err
	}
	if bag.HasErrors() {
		return bag.Diagnostics(), fmt.Errorf("source contains parse errors")
	}
	resolved := resolver.Resolve(units, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	if bag.HasErrors() {
		return bag.Diagnostics(), fmt.Errorf("source contains compiler errors")
	}
	return Lint(typed, bag), nil
}

// LintDirectory loads, resolves, type-checks, and lints an entire directory.
func LintDirectory(rootDir string) ([]source.Diagnostic, error) {
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, err := resolver.LoadDirectory(rootDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		return bag.Diagnostics(), err
	}
	if bag.HasErrors() {
		return bag.Diagnostics(), fmt.Errorf("project contains parse errors")
	}
	resolved := resolver.Resolve(units, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	if bag.HasErrors() {
		return bag.Diagnostics(), fmt.Errorf("project contains compiler errors")
	}
	return Lint(typed, bag), nil
}

type lintCtx struct {
	typed    *types.TypedProgram
	res      *resolver.ResolvedProgram
	bag      *source.DiagnosticBag
	hookFns  map[*ast.FuncDecl]bool
	usedSyms map[*resolver.Symbol]bool
	usedIds  map[string]bool
}

func (l *lintCtx) warn(code, msg, help string, span source.Span) {
	d := source.NewDiagnostic(code, source.SeverityWarning, msg, span)
	if help != "" {
		d = d.WithHelp(help)
	}
	l.bag.Add(d)
}

func (l *lintCtx) secErr(code, msg, help string, span source.Span) {
	d := source.NewDiagnostic(code, source.SeverityError, msg, span)
	if help != "" {
		d = d.WithHelp(help)
	}
	l.bag.Add(d)
}

func collectHookFunctions(res *resolver.ResolvedProgram) map[*ast.FuncDecl]bool {
	hooks := make(map[*ast.FuncDecl]bool)
	for _, modName := range res.TopoOrder {
		rm := res.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		for _, pu := range rm.Unit.Files {
			for _, d := range pu.AST.Decls {
				px, ok := d.(*ast.ProxyDecl)
				if !ok || px == nil {
					continue
				}
				for _, hk := range px.Hooks {
					if sym := res.Resolutions[hk.Target]; sym != nil {
						if fn, ok := sym.Decl.(*ast.FuncDecl); ok {
							hooks[fn] = true
						}
					} else if id, ok := hk.Target.(*ast.IdentExpr); ok {
						if sym := rm.Members[id.Name]; sym != nil {
							if fn, ok := sym.Decl.(*ast.FuncDecl); ok {
								hooks[fn] = true
							}
						}
					}
				}
			}
		}
	}
	return hooks
}

func (l *lintCtx) collectReferences() {
	l.usedSyms = make(map[*resolver.Symbol]bool, len(l.res.Resolutions))
	l.usedIds = make(map[string]bool)
	for node, sym := range l.res.Resolutions {
		if sym == nil {
			continue
		}
		// Skip the declaration site itself; only count usages.
		switch node.(type) {
		case *ast.FuncDecl, *ast.TypeDecl, *ast.ConstDecl, *ast.GlobalDecl, *ast.LetStmt, *ast.VarStmt, *ast.Param:
			continue
		}
		l.usedSyms[sym] = true
	}
	for _, modName := range l.res.TopoOrder {
		rm := l.res.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		for _, pu := range rm.Unit.Files {
			for _, d := range pu.AST.Decls {
				l.collectDeclIdents(d)
			}
		}
	}
}

func (l *lintCtx) checkFile(rm *resolver.ResolvedModule, file *ast.File) {
	if file == nil {
		return
	}
	hasProxyDecl := false
	for _, d := range file.Decls {
		switch d.(type) {
		case *ast.ProxyDecl, *ast.BackendDecl:
			hasProxyDecl = true
		}
	}

	// ELEN-LINT-0001: unused imports in file.
	l.checkUnusedImports(file, hasProxyDecl)

	for _, d := range file.Decls {
		switch n := d.(type) {
		case *ast.FuncDecl:
			l.checkFuncDecl(n)
		case *ast.BackendDecl:
			l.checkBackendDecl(n)
		case *ast.ProxyDecl:
			l.checkProxyDecl(n)
		}
	}
	_ = rm
}

func (l *lintCtx) checkUnusedImports(file *ast.File, hasProxyDecl bool) {
	fileNames := collectFileIdentRefs(file)
	for _, imp := range file.Imports {
		path := strings.Join(imp.Path.Parts, ".")
		if hasProxyDecl && (path == "proxy" || strings.HasPrefix(path, "security.")) {
			continue
		}
		localName := imp.Alias
		if localName == "" && len(imp.Path.Parts) > 0 {
			localName = imp.Path.Parts[len(imp.Path.Parts)-1]
		}
		if localName == "" || fileNames[localName] {
			continue
		}
		l.warn(
			"ELEN-LINT-0001",
			fmt.Sprintf("unused import %q", path),
			fmt.Sprintf("remove unused import %q or reference %q", path, localName),
			imp.Span,
		)
	}
}
