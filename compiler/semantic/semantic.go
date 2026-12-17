// Package semantic enforces Elenktis 1.0 semantic validation rules over
// resolved AST modules, including control-flow, mutability, struct completeness,
// return-path, and proxy declaration invariants.
package semantic

import (
	"fmt"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
)

var allowedHookStages = map[string]bool{
	"after_authentication":    true,
	"after_schema_validation": true,
	"before_forward":          true,
	"after_response":          true,
}

type validator struct {
	prog       *resolver.ResolvedProgram
	diags      *source.DiagnosticBag
	inAsync    bool
	loopDepth  int
	inFunc     bool
	inAuth     bool
	seenReqIDs map[string]source.Span
}

// Validate runs all Stage 3 semantic checks over the resolved program.
func Validate(prog *resolver.ResolvedProgram, bag *source.DiagnosticBag) {
	if prog == nil {
		return
	}
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	v := &validator{
		prog:       prog,
		diags:      bag,
		seenReqIDs: make(map[string]source.Span),
	}
	for _, modName := range prog.TopoOrder {
		rm := prog.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		for _, pu := range rm.Unit.Files {
			for _, d := range pu.AST.Decls {
				v.validateDecl(d)
			}
		}
	}
}

func (v *validator) validateDecl(d ast.Decl) {
	switch decl := d.(type) {
	case *ast.FuncDecl:
		prevAsync := v.inAsync
		prevFunc := v.inFunc
		prevLoop := v.loopDepth
		v.inAsync = decl.Async
		v.inFunc = true
		v.loopDepth = 0
		if decl.Body != nil {
			v.validateBlock(decl.Body)
			if !isVoidReturn(decl.ReturnType) && !alwaysReturnsBlock(decl.Body) {
				v.diags.Add(source.NewDiagnostic("ELEN-SEM-0009", source.SeverityError,
					fmt.Sprintf("function %q with return type may exit without returning a value", decl.Name), decl.Span))
			}
		}
		v.inAsync = prevAsync
		v.inFunc = prevFunc
		v.loopDepth = prevLoop
	case *ast.ConstDecl:
		v.validateExpr(decl.Value)
	case *ast.GlobalDecl:
		v.validateExpr(decl.Value)
	case *ast.BackendDecl:
		v.validateBackend(decl)
	case *ast.ProxyDecl:
		v.validateProxy(decl)
	}
}

func (v *validator) checkDuplicateProps(ctx string, props []ast.PropertyAssign) {
	seen := make(map[string]source.Span, len(props))
	for _, p := range props {
		if prev, dup := seen[p.Name]; dup {
			v.diags.Add(source.NewDiagnostic("ELEN-SEM-0006", source.SeverityError,
				fmt.Sprintf("duplicate property %q in %s", p.Name, ctx), p.Span).
				WithNote(source.DiagnosticNote{
					Message:     "previous property assignment here",
					File:        prev.File,
					StartLine:   prev.Start.Line,
					StartColumn: prev.Start.Column,
				}))
		} else {
			seen[p.Name] = p.Span
		}
	}
}
