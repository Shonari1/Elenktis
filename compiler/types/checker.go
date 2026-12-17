package types

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
)

// DefaultMaxInstantiationDepth limits recursive generic expansion (Section 2.5).
const DefaultMaxInstantiationDepth = 64

// Config controls type-checking and generic monomorphization limits.
type Config struct {
	MaxInstantiationDepth int
}

// DefaultConfig returns the standard Elenktis 1.0 type-checker configuration.
func DefaultConfig() Config {
	return Config{
		MaxInstantiationDepth: DefaultMaxInstantiationDepth,
	}
}

// MonomorphInstance records a concrete instantiation of a generic type or function.
type MonomorphInstance struct {
	Key      string
	Module   string
	Name     string
	TypeArgs []Type
	Type     Type
	Span     source.Span
}

// FuncSignature records a declared function's generic parameters and typed signature.
type FuncSignature struct {
	Module     string
	Name       string
	Pub        bool
	Async      bool
	TypeParams []*TypeParam
	Params     []Type
	Return     Type
	Decl       *ast.FuncDecl
}

// TypedProgram holds all type information produced by Stage 4 for downstream Stage 5–10 passes.
type TypedProgram struct {
	Resolved           *resolver.ResolvedProgram
	NodeTypes          map[ast.Node]Type
	FuncSigs           map[*ast.FuncDecl]*FuncSignature
	TypeDefs           map[*ast.TypeDecl]Type
	ConstTypes         map[*ast.ConstDecl]Type
	GlobalTypes        map[*ast.GlobalDecl]Type
	LocalTypes         map[*resolver.Symbol]Type
	InstantiationCache map[string]Type
	Monomorphs         []MonomorphInstance
}

type checker struct {
	prog       *resolver.ResolvedProgram
	out        *TypedProgram
	diags      *source.DiagnosticBag
	cfg        Config
	nextTPID   int
	curMod     string
	curFile    *ast.File
	curScope   *resolver.Scope
	curRetType Type
	curInAsync bool
	curInAuth  bool

	declTypes  map[*resolver.Symbol]Type
	typeState  map[*ast.TypeDecl]int // 0=unvisited, 1=visiting, 2=done
	funcState  map[*ast.FuncDecl]*FuncSignature
	localTypes map[*resolver.Symbol]Type

	monoSet      map[string]bool
	typeNest     int
	monoNest     int
	unaryNegLit  map[*ast.LiteralExpr]bool
	asyncLambdas map[*ast.LambdaExpr]bool
}

// Check runs Stage 4 static type resolution, inference, checking, and generic monomorphization.
func Check(prog *resolver.ResolvedProgram, cfg Config, bag *source.DiagnosticBag) *TypedProgram {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	if cfg.MaxInstantiationDepth <= 0 {
		cfg.MaxInstantiationDepth = DefaultMaxInstantiationDepth
	}
	out := &TypedProgram{
		Resolved:           prog,
		NodeTypes:          make(map[ast.Node]Type),
		FuncSigs:           make(map[*ast.FuncDecl]*FuncSignature),
		TypeDefs:           make(map[*ast.TypeDecl]Type),
		ConstTypes:         make(map[*ast.ConstDecl]Type),
		GlobalTypes:        make(map[*ast.GlobalDecl]Type),
		LocalTypes:         make(map[*resolver.Symbol]Type),
		InstantiationCache: make(map[string]Type),
	}
	if prog == nil {
		return out
	}

	c := &checker{
		prog:         prog,
		out:          out,
		diags:        bag,
		cfg:          cfg,
		declTypes:    make(map[*resolver.Symbol]Type),
		typeState:    make(map[*ast.TypeDecl]int),
		funcState:    make(map[*ast.FuncDecl]*FuncSignature),
		localTypes:   out.LocalTypes,
		monoSet:      make(map[string]bool),
		unaryNegLit:  make(map[*ast.LiteralExpr]bool),
		asyncLambdas: make(map[*ast.LambdaExpr]bool),
	}

	// Pass 1: Pre-register all nominal type skeletons (structs/enums) so mutually
	// recursive struct/enum types within a module resolve smoothly.
	for _, modName := range prog.TopoOrder {
		rm := prog.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		c.curMod = modName
		for _, pu := range rm.Unit.Files {
			c.curFile = pu.AST
			c.curScope = prog.FileScopes[pu.AST]
			for _, d := range pu.AST.Decls {
				if td, ok := d.(*ast.TypeDecl); ok && td != nil {
					c.initTypeSkeleton(td)
				}
			}
		}
	}

	// Pass 2: Complete type definitions (aliases, struct fields, enum variants, bounds).
	for _, modName := range prog.TopoOrder {
		rm := prog.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		c.curMod = modName
		for _, pu := range rm.Unit.Files {
			c.curFile = pu.AST
			c.curScope = prog.FileScopes[pu.AST]
			for _, d := range pu.AST.Decls {
				if td, ok := d.(*ast.TypeDecl); ok && td != nil {
					c.finishTypeDecl(td)
				}
			}
		}
	}

	// Pass 3: Build signatures for all functions, constants, and globals.
	for _, modName := range prog.TopoOrder {
		rm := prog.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		c.curMod = modName
		for _, pu := range rm.Unit.Files {
			c.curFile = pu.AST
			c.curScope = prog.FileScopes[pu.AST]
			for _, d := range pu.AST.Decls {
				c.buildDeclHeader(d)
			}
		}
	}

	// Pass 4: Type-check all constants, globals, function bodies, and proxy declarations.
	for _, modName := range prog.TopoOrder {
		rm := prog.Modules[modName]
		if rm == nil || rm.Unit == nil {
			continue
		}
		c.curMod = modName
		for _, pu := range rm.Unit.Files {
			c.curFile = pu.AST
			c.curScope = prog.FileScopes[pu.AST]
			for _, d := range pu.AST.Decls {
				c.checkDeclBody(d)
			}
		}
	}

	return out
}

func (c *checker) err(code, msg string, span source.Span) {
	c.diags.Add(source.NewDiagnostic(code, source.SeverityError, msg, span))
}

func (c *checker) newChildScope(parent *resolver.Scope, kind resolver.ScopeKind) *resolver.Scope {
	return resolver.NewScope(parent, kind, c.curMod)
}

func (c *checker) expectAssignable(actual, expected Type, span source.Span) bool {
	if actual == nil || expected == nil {
		return true
	}
	if actual.Kind() == KindError || expected.Kind() == KindError || actual.Kind() == KindNever {
		return true
	}
	if Equal(actual, expected) {
		return true
	}
	if actual.Kind() == KindUntypedInt && IsInteger(expected.Kind()) {
		return true
	}
	if actual.Kind() == KindUntypedFloat && IsFloat(expected.Kind()) {
		return true
	}
	if ut, ok := expected.(*UnionType); ok {
		for _, opt := range ut.Options {
			if Equal(actual, opt) {
				return true
			}
		}
	}
	c.err("ELEN-TYP-0003", fmt.Sprintf("type mismatch: expected %s, got %s", expected.String(), actual.String()), span)
	return false
}

func materializeType(t Type) Type {
	if t == nil {
		return TypInvalid
	}
	switch t.Kind() {
	case KindUntypedInt:
		return TypInt
	case KindUntypedFloat:
		return TypF64
	default:
		return t
	}
}

// ParseSizeBytes converts a size literal token lexeme (base 1000/1024) for diagnostics/tests.
func ParseSizeBytes(lexeme string) (uint64, bool) {
	suffixes := []struct {
		suf  string
		mult uint64
	}{
		{"GiB", 1024 * 1024 * 1024},
		{"MiB", 1024 * 1024},
		{"KiB", 1024},
		{"GB", 1000 * 1000 * 1000},
		{"MB", 1000 * 1000},
		{"KB", 1000},
		{"B", 1},
	}
	for _, s := range suffixes {
		if strings.HasSuffix(lexeme, s.suf) {
			numStr := strings.TrimSuffix(lexeme, s.suf)
			n, err := strconv.ParseUint(numStr, 10, 64)
			if err != nil {
				return 0, false
			}
			if n > math.MaxUint64/s.mult {
				return 0, false
			}
			return n * s.mult, true
		}
	}
	return 0, false
}
