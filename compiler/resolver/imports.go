package resolver

import (
	"fmt"
	"sort"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

func (c *resolverCtx) resolveImportGraph(units []*ModuleUnit) {
	deps := make(map[string][]string, len(units))
	for _, u := range units {
		rm := c.prog.Modules[u.Name]
		seenModDeps := make(map[string]bool)

		for _, pu := range u.Files {
			fileImports := make(map[string]*Symbol)
			c.prog.ImportScopes[pu.AST] = fileImports

			for _, imp := range pu.AST.Imports {
				target := strings.Join(imp.Path.Parts, ".")
				if target == u.Name {
					c.diags.Add(source.NewDiagnostic("ELEN-RES-0002", source.SeverityError,
						fmt.Sprintf("module %q cannot import itself", u.Name), imp.Span))
					continue
				}

				var modSym *Symbol
				if targetRM, ok := c.prog.Modules[target]; ok {
					modSym = &Symbol{
						Name:      target,
						Kind:      SymModule,
						Pub:       true,
						Module:    target,
						Exports:   targetRM.Exports,
						AllMember: targetRM.Members,
					}
					if !seenModDeps[target] {
						seenModDeps[target] = true
						deps[u.Name] = append(deps[u.Name], target)
					}
				} else if stdSym, ok := c.prog.Stdlib[target]; ok {
					modSym = stdSym
				} else {
					c.diags.Add(source.NewDiagnostic("ELEN-RES-0001", source.SeverityError,
						fmt.Sprintf("unknown module %q in import declaration", target), imp.Span))
					continue
				}

				localName := imp.Alias
				if localName == "" {
					localName = imp.Path.Parts[len(imp.Path.Parts)-1]
				}
				if prev, exists := fileImports[localName]; exists {
					c.diags.Add(source.NewDiagnostic("ELEN-RES-0004", source.SeverityError,
						fmt.Sprintf("duplicate import binding %q", localName), imp.Span).
						WithNote(source.DiagnosticNote{
							Message:     fmt.Sprintf("previously imported module %q here", prev.Module),
							File:        prev.Span.File,
							StartLine:   prev.Span.Start.Line,
							StartColumn: prev.Span.Start.Column,
						}))
					continue
				}
				boundSym := *modSym
				boundSym.Name = localName
				boundSym.Span = imp.Span
				fileImports[localName] = &boundSym
				c.prog.Resolutions[imp] = &boundSym
			}
		}
		sort.Strings(deps[u.Name])
		rm.Imports = deps[u.Name]
	}

	// 3-color DFS topological sort & cycle detection.
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(units))
	var stack []string
	var order []string

	var visit func(name string)
	visit = func(name string) {
		color[name] = visiting
		stack = append(stack, name)
		for _, dep := range deps[name] {
			switch color[dep] {
			case unvisited:
				visit(dep)
			case visiting:
				cycleStart := 0
				for i, s := range stack {
					if s == dep {
						cycleStart = i
						break
					}
				}
				cycle := append(append([]string{}, stack[cycleStart:]...), dep)
				var span source.Span
				if rm := c.prog.Modules[name]; rm != nil && len(rm.Unit.Files) > 0 {
					span = rm.Unit.Files[0].AST.Module.Span
				}
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0003", source.SeverityError,
					fmt.Sprintf("cyclic module import detected: %s", strings.Join(cycle, " -> ")), span))
			}
		}
		stack = stack[:len(stack)-1]
		color[name] = visited
		order = append(order, name)
	}

	modNames := make([]string, 0, len(units))
	for _, u := range units {
		modNames = append(modNames, u.Name)
	}
	sort.Strings(modNames)
	for _, name := range modNames {
		if color[name] == unvisited {
			visit(name)
		}
	}
	c.prog.TopoOrder = order
}

func (c *resolverCtx) registerModuleDecls(rm *ResolvedModule) {
	defineTop := func(sym *Symbol) {
		if prev, ok := rm.Scope.Define(sym); !ok {
			c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
				fmt.Sprintf("duplicate declaration %q in module %q", sym.Name, rm.Name), sym.Span).
				WithNote(source.DiagnosticNote{
					Message:     fmt.Sprintf("previous %s declaration here", prev.Kind),
					File:        prev.Span.File,
					StartLine:   prev.Span.Start.Line,
					StartColumn: prev.Span.Start.Column,
				}))
			return
		}
		rm.Members[sym.Name] = sym
		if sym.Pub {
			rm.Exports[sym.Name] = sym
		}
		c.prog.Resolutions[sym.Decl] = sym
	}

	for _, pu := range rm.Unit.Files {
		for _, d := range pu.AST.Decls {
			switch decl := d.(type) {
			case *ast.FuncDecl:
				if decl == nil {
					continue
				}
				defineTop(&Symbol{
					Name:     decl.Name,
					Kind:     SymFunc,
					Pub:      decl.Pub,
					Async:    decl.Async,
					Module:   rm.Name,
					Span:     decl.Span,
					Decl:     decl,
					TypeExpr: decl.ReturnType,
				})
			case *ast.TypeDecl:
				kind := SymTypeAlias
				fields := make(map[string]*Symbol)
				variants := make(map[string]*Symbol)
				switch body := decl.Body.(type) {
				case *ast.StructDecl:
					kind = SymStruct
					for _, f := range body.Fields {
						if prev, exists := fields[f.Name]; exists {
							c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
								fmt.Sprintf("duplicate field %q in struct %q", f.Name, decl.Name), f.Span).
								WithNote(source.DiagnosticNote{
									Message:     "previous field defined here",
									File:        prev.Span.File,
									StartLine:   prev.Span.Start.Line,
									StartColumn: prev.Span.Start.Column,
								}))
							continue
						}
						fields[f.Name] = &Symbol{
							Name:     f.Name,
							Kind:     SymField,
							Pub:      f.Pub,
							Module:   rm.Name,
							Span:     f.Span,
							TypeExpr: f.Type,
						}
					}
				case *ast.EnumDecl:
					kind = SymEnum
					for _, v := range body.Variants {
						if prev, exists := variants[v.Name]; exists {
							c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
								fmt.Sprintf("duplicate variant %q in enum %q", v.Name, decl.Name), v.Span).
								WithNote(source.DiagnosticNote{
									Message:     "previous variant defined here",
									File:        prev.Span.File,
									StartLine:   prev.Span.Start.Line,
									StartColumn: prev.Span.Start.Column,
								}))
							continue
						}
						variants[v.Name] = &Symbol{
							Name:   v.Name,
							Kind:   SymEnumVariant,
							Pub:    decl.Pub,
							Module: rm.Name,
							Span:   v.Span,
						}
					}
				}
				defineTop(&Symbol{
					Name:     decl.Name,
					Kind:     kind,
					Pub:      decl.Pub,
					Module:   rm.Name,
					Span:     decl.Span,
					Decl:     decl,
					TypeExpr: decl.Alias,
					Fields:   fields,
					Variants: variants,
				})
			case *ast.ConstDecl:
				defineTop(&Symbol{
					Name:     decl.Name,
					Kind:     SymConst,
					Pub:      decl.Pub,
					Module:   rm.Name,
					Span:     decl.Span,
					Decl:     decl,
					TypeExpr: decl.Type,
				})
			case *ast.GlobalDecl:
				defineTop(&Symbol{
					Name:     decl.Name,
					Kind:     SymGlobal,
					Pub:      decl.Pub,
					Mutable:  decl.Mutable,
					Module:   rm.Name,
					Span:     decl.Span,
					Decl:     decl,
					TypeExpr: decl.Type,
				})
			case *ast.BackendDecl:
				defineTop(&Symbol{
					Name:   decl.Name,
					Kind:   SymBackend,
					Pub:    decl.Pub,
					Module: rm.Name,
					Span:   decl.Span,
					Decl:   decl,
				})
			case *ast.ProxyDecl:
				defineTop(&Symbol{
					Name:   decl.Name,
					Kind:   SymProxy,
					Pub:    decl.Pub,
					Module: rm.Name,
					Span:   decl.Span,
					Decl:   decl,
				})
			}
		}
	}
}

func (c *resolverCtx) resolveModuleBodies(rm *ResolvedModule) {
	c.curMod = rm
	for _, pu := range rm.Unit.Files {
		c.curFile = pu.AST
		fileScope := NewScope(rm.Scope, ScopeFile, rm.Name)
		c.prog.FileScopes[pu.AST] = fileScope
		c.fileScope = fileScope

		for localName, modSym := range c.prog.ImportScopes[pu.AST] {
			if existing, ok := rm.Members[localName]; ok {
				c.diags.Add(source.NewDiagnostic("ELEN-RES-0005", source.SeverityError,
					fmt.Sprintf("import binding %q conflicts with declaration in module %q", localName, rm.Name), modSym.Span).
					WithNote(source.DiagnosticNote{
						Message:     fmt.Sprintf("declared as %s here", existing.Kind),
						File:        existing.Span.File,
						StartLine:   existing.Span.Start.Line,
						StartColumn: existing.Span.Start.Column,
					}))
				continue
			}
			_, _ = fileScope.Define(modSym)
		}

		for _, d := range pu.AST.Decls {
			c.resolveDecl(d, fileScope)
		}
	}
}
