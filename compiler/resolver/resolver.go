package resolver

import (
	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

// SymbolKind classifies every bindable entity in Elenktis 1.0.
type SymbolKind uint8

const (
	SymUnknown SymbolKind = iota
	SymModule
	SymFunc
	SymStruct
	SymEnum
	SymEnumVariant
	SymTypeAlias
	SymConst
	SymGlobal
	SymVar
	SymParam
	SymGenericParam
	SymField
	SymBackend
	SymProxy
	SymRequest
	SymBuiltinType
	SymBuiltinInterface
	SymBuiltinFunc
	SymBuiltinValue
)

func (k SymbolKind) String() string {
	switch k {
	case SymModule:
		return "module"
	case SymFunc:
		return "function"
	case SymStruct:
		return "struct"
	case SymEnum:
		return "enum"
	case SymEnumVariant:
		return "enum variant"
	case SymTypeAlias:
		return "type alias"
	case SymConst:
		return "constant"
	case SymGlobal:
		return "global"
	case SymVar:
		return "variable"
	case SymParam:
		return "parameter"
	case SymGenericParam:
		return "type parameter"
	case SymField:
		return "field"
	case SymBackend:
		return "backend"
	case SymProxy:
		return "proxy"
	case SymRequest:
		return "request"
	case SymBuiltinType:
		return "built-in type"
	case SymBuiltinInterface:
		return "built-in interface"
	case SymBuiltinFunc:
		return "built-in function"
	case SymBuiltinValue:
		return "built-in value"
	default:
		return "unknown"
	}
}

// IsType reports whether this symbol denotes a type or type parameter.
func (k SymbolKind) IsType() bool {
	switch k {
	case SymStruct, SymEnum, SymTypeAlias, SymGenericParam, SymBuiltinType, SymBuiltinInterface:
		return true
	default:
		return false
	}
}

// Symbol represents a resolved declaration or binding.
type Symbol struct {
	Name      string
	Kind      SymbolKind
	Pub       bool
	Mutable   bool
	Async     bool
	IsStdlib  bool
	Module    string
	Span      source.Span
	Decl      ast.Node
	TypeExpr  ast.TypeExpr
	Fields    map[string]*Symbol
	Variants  map[string]*Symbol
	Exports   map[string]*Symbol // populated for SymModule
	AllMember map[string]*Symbol // populated for SymModule (pub + private)
}

// ScopeKind identifies lexical scope boundaries.
type ScopeKind uint8

const (
	ScopeUniverse ScopeKind = iota
	ScopeModule
	ScopeFile
	ScopeGeneric
	ScopeFunc
	ScopeBlock
	ScopeProxy
	ScopeRequest
	ScopeSchema
)

// Scope implements a lexical symbol table node.
type Scope struct {
	Parent  *Scope
	Kind    ScopeKind
	Module  string
	Symbols map[string]*Symbol
}

// NewScope constructs a lexical scope with an optional parent.
func NewScope(parent *Scope, kind ScopeKind, module string) *Scope {
	return &Scope{
		Parent:  parent,
		Kind:    kind,
		Module:  module,
		Symbols: make(map[string]*Symbol),
	}
}

// Define inserts sym into the current scope if not already defined in this scope.
func (s *Scope) Define(sym *Symbol) (*Symbol, bool) {
	if existing, ok := s.Symbols[sym.Name]; ok {
		return existing, false
	}
	s.Symbols[sym.Name] = sym
	return nil, true
}

// Lookup searches the current scope and parent chain.
func (s *Scope) Lookup(name string) (*Symbol, bool) {
	for cur := s; cur != nil; cur = cur.Parent {
		if sym, ok := cur.Symbols[name]; ok {
			return sym, true
		}
	}
	return nil, false
}

// ResolvedModule holds the symbol table and parsed units for one module.
type ResolvedModule struct {
	Name    string
	Unit    *ModuleUnit
	Scope   *Scope
	Imports []string
	Exports map[string]*Symbol
	Members map[string]*Symbol
}

// ResolvedProgram is the complete Stage 3 output consumed by Stages 4, 5, and 10.
type ResolvedProgram struct {
	Universe     *Scope
	Stdlib       map[string]*Symbol
	Modules      map[string]*ResolvedModule
	TopoOrder    []string
	Resolutions  map[ast.Node]*Symbol
	FileScopes   map[*ast.File]*Scope
	ImportScopes map[*ast.File]map[string]*Symbol
}

type resolverCtx struct {
	prog      *ResolvedProgram
	diags     *source.DiagnosticBag
	curMod    *ResolvedModule
	curFile   *ast.File
	fileScope *Scope
}

// Resolve performs module/import resolution, cycle detection, symbol binding,
// visibility enforcement, and name resolution across units.
func Resolve(units []*ModuleUnit, bag *source.DiagnosticBag) *ResolvedProgram {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}

	prog := &ResolvedProgram{
		Universe:     NewScope(nil, ScopeUniverse, ""),
		Stdlib:       make(map[string]*Symbol),
		Modules:      make(map[string]*ResolvedModule),
		Resolutions:  make(map[ast.Node]*Symbol),
		FileScopes:   make(map[*ast.File]*Scope),
		ImportScopes: make(map[*ast.File]map[string]*Symbol),
	}

	for _, b := range UniverseBuiltins() {
		var sk SymbolKind
		switch b.Kind {
		case BuiltinType:
			sk = SymBuiltinType
		case BuiltinInterface:
			sk = SymBuiltinInterface
		case BuiltinFunc:
			sk = SymBuiltinFunc
		case BuiltinValue:
			sk = SymBuiltinValue
		}
		_, _ = prog.Universe.Define(&Symbol{
			Name:     b.Name,
			Kind:     sk,
			Pub:      true,
			IsStdlib: true,
		})
	}

	for modName, syms := range StdlibModules {
		modSym := &Symbol{
			Name:      modName,
			Kind:      SymModule,
			Pub:       true,
			IsStdlib:  true,
			Module:    modName,
			Exports:   make(map[string]*Symbol),
			AllMember: make(map[string]*Symbol),
		}
		for _, b := range syms {
			var sk SymbolKind
			switch b.Kind {
			case BuiltinType:
				sk = SymBuiltinType
			case BuiltinInterface:
				sk = SymBuiltinInterface
			case BuiltinFunc:
				sk = SymBuiltinFunc
			case BuiltinValue:
				sk = SymBuiltinValue
			}
			s := &Symbol{
				Name:     b.Name,
				Kind:     sk,
				Pub:      true,
				IsStdlib: true,
				Module:   modName,
			}
			modSym.Exports[b.Name] = s
			modSym.AllMember[b.Name] = s
		}
		prog.Stdlib[modName] = modSym
	}

	for _, u := range units {
		rm := &ResolvedModule{
			Name:    u.Name,
			Unit:    u,
			Scope:   NewScope(prog.Universe, ScopeModule, u.Name),
			Exports: make(map[string]*Symbol),
			Members: make(map[string]*Symbol),
		}
		prog.Modules[u.Name] = rm
	}

	ctx := &resolverCtx{prog: prog, diags: bag}

	// Pass 1: Validate imports and build topological module order.
	ctx.resolveImportGraph(units)

	// Pass 2: Register top-level module symbols & composite member tables.
	for _, modName := range prog.TopoOrder {
		ctx.registerModuleDecls(prog.Modules[modName])
	}

	// Pass 3: Bind file import scopes and resolve all declarations, types, and bodies.
	for _, modName := range prog.TopoOrder {
		ctx.resolveModuleBodies(prog.Modules[modName])
	}

	return prog
}
