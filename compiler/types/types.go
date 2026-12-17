// Package types implements Elenktis 1.0's static type representation,
// bidirectional type inference, interface capability checks, and generic monomorphization.
package types

import (
	"fmt"
	"strings"

	"elenktis/compiler/ast"
	"elenktis/compiler/source"
)

// Kind identifies every canonical static type form in Elenktis 1.0.
type Kind uint8

const (
	KindInvalid Kind = iota
	KindError        // poison type after a diagnostic to avoid cascading errors
	KindUnit         // ()
	KindNever        // bottom type produced by diverging control flow (return, break, continue)

	// Literals undergoing bidirectional inference.
	KindUntypedInt
	KindUntypedFloat

	// Scalar primitives (Section 2.1).
	KindBool
	KindI8
	KindI16
	KindI32
	KindI64
	KindInt
	KindU8
	KindU16
	KindU32
	KindU64
	KindUInt
	KindF32
	KindF64
	KindString
	KindChar
	KindBytes

	// Domain primitives / opaque standard types (Section 2.1 & proxy runtime).
	KindDuration
	KindTimestamp
	KindUUID
	KindIPAddress
	KindURL
	KindErrorValue
	KindArena
	KindTaskGroup
	KindHookContext
	KindHookDecision
	KindValidatedBody
	KindOpaque // standard library opaque types like Request, Response, KeyHandle

	// Parameterized built-ins & composites.
	KindArray
	KindList
	KindMap
	KindSet
	KindOrderedMap
	KindOrderedSet
	KindOption
	KindResult
	KindTask
	KindChannel
	KindMutex
	KindRwLock
	KindShared
	KindWeak
	KindTuple
	KindUnion
	KindFunc
	KindRef

	// Nominal user-defined & generic types.
	KindStruct
	KindEnum
	KindTypeParam
)

// Interface identifies Section 2.1 / 2.4 / 3.2 standard interfaces.
type Interface string

const (
	IfaceCopy         Interface = "Copy"
	IfaceEq           Interface = "Eq"
	IfaceOrd          Interface = "Ord"
	IfaceHash         Interface = "Hash"
	IfaceClose        Interface = "Close"
	IfaceDisplay      Interface = "Display"
	IfaceSerializable Interface = "Serializable"
)

// Type is the immutable representation of an Elenktis static type.
type Type interface {
	Kind() Kind
	String() string
	typeNode()
}

// Singletons for stateless types.
var (
	TypInvalid       = &PrimitiveType{kind: KindInvalid, name: "<invalid>"}
	TypError         = &PrimitiveType{kind: KindError, name: "<error>"}
	TypUnit          = &PrimitiveType{kind: KindUnit, name: "()"}
	TypNever         = &PrimitiveType{kind: KindNever, name: "Never"}
	TypUntypedInt    = &PrimitiveType{kind: KindUntypedInt, name: "{int}"}
	TypUntypedFloat  = &PrimitiveType{kind: KindUntypedFloat, name: "{float}"}
	TypBool          = &PrimitiveType{kind: KindBool, name: "Bool"}
	TypI8            = &PrimitiveType{kind: KindI8, name: "I8"}
	TypI16           = &PrimitiveType{kind: KindI16, name: "I16"}
	TypI32           = &PrimitiveType{kind: KindI32, name: "I32"}
	TypI64           = &PrimitiveType{kind: KindI64, name: "I64"}
	TypInt           = &PrimitiveType{kind: KindInt, name: "Int"}
	TypU8            = &PrimitiveType{kind: KindU8, name: "U8"}
	TypU16           = &PrimitiveType{kind: KindU16, name: "U16"}
	TypU32           = &PrimitiveType{kind: KindU32, name: "U32"}
	TypU64           = &PrimitiveType{kind: KindU64, name: "U64"}
	TypUInt          = &PrimitiveType{kind: KindUInt, name: "UInt"}
	TypF32           = &PrimitiveType{kind: KindF32, name: "F32"}
	TypF64           = &PrimitiveType{kind: KindF64, name: "F64"}
	TypString        = &PrimitiveType{kind: KindString, name: "String"}
	TypChar          = &PrimitiveType{kind: KindChar, name: "Char"}
	TypBytes         = &PrimitiveType{kind: KindBytes, name: "Bytes"}
	TypDuration      = &PrimitiveType{kind: KindDuration, name: "Duration"}
	TypTimestamp     = &PrimitiveType{kind: KindTimestamp, name: "Timestamp"}
	TypUUID          = &PrimitiveType{kind: KindUUID, name: "UUID"}
	TypIPAddress     = &PrimitiveType{kind: KindIPAddress, name: "IPAddress"}
	TypURL           = &PrimitiveType{kind: KindURL, name: "URL"}
	TypErrorValue    = &PrimitiveType{kind: KindErrorValue, name: "Error"}
	TypArena         = &PrimitiveType{kind: KindArena, name: "Arena"}
	TypTaskGroup     = &PrimitiveType{kind: KindTaskGroup, name: "TaskGroup"}
	TypHookContext   = &PrimitiveType{kind: KindHookContext, name: "HookContext"}
	TypHookDecision  = &PrimitiveType{kind: KindHookDecision, name: "HookDecision"}
	TypValidatedBody = &PrimitiveType{kind: KindValidatedBody, name: "ValidatedBody"}
)

// PrimitiveType represents a stateless built-in type.
type PrimitiveType struct {
	kind Kind
	name string
}

func (p *PrimitiveType) Kind() Kind     { return p.kind }
func (p *PrimitiveType) String() string { return p.name }
func (*PrimitiveType) typeNode()        {}

// OpaqueType represents a named standard library type with module identity.
type OpaqueType struct {
	Module    string
	Name      string
	Closeable bool
}

func (o *OpaqueType) Kind() Kind { return KindOpaque }
func (o *OpaqueType) String() string {
	if o.Module == "" {
		return o.Name
	}
	return o.Module + "." + o.Name
}
func (*OpaqueType) typeNode() {}

// GenericType represents a parameterized built-in container or concurrency type
// such as List<T>, Map<K, V>, Option<T>, Result<T, E>, Task<T>, Channel<T>, etc.
type GenericType struct {
	kind Kind
	name string
	Args []Type
}

func NewGenericType(kind Kind, name string, args ...Type) *GenericType {
	copied := make([]Type, len(args))
	copy(copied, args)
	return &GenericType{kind: kind, name: name, Args: copied}
}

func (g *GenericType) Kind() Kind { return g.kind }
func (g *GenericType) String() string {
	parts := make([]string, len(g.Args))
	for i, a := range g.Args {
		parts[i] = a.String()
	}
	return fmt.Sprintf("%s<%s>", g.name, strings.Join(parts, ", "))
}
func (*GenericType) typeNode() {}

// TupleType represents `(T1, T2, ...)`.
type TupleType struct {
	Elements []Type
}

func (t *TupleType) Kind() Kind { return KindTuple }
func (t *TupleType) String() string {
	if len(t.Elements) == 0 {
		return "()"
	}
	parts := make([]string, len(t.Elements))
	for i, el := range t.Elements {
		parts[i] = el.String()
	}
	return "(" + strings.Join(parts, ", ") + ")"
}
func (*TupleType) typeNode() {}

// UnionType represents `A | B | ...`.
type UnionType struct {
	Options []Type
}

func (u *UnionType) Kind() Kind { return KindUnion }
func (u *UnionType) String() string {
	parts := make([]string, len(u.Options))
	for i, o := range u.Options {
		parts[i] = o.String()
	}
	return strings.Join(parts, " | ")
}
func (*UnionType) typeNode() {}

// FuncType represents a function or lambda signature.
type FuncType struct {
	Async  bool
	Params []Type
	Return Type
}

func (f *FuncType) Kind() Kind { return KindFunc }
func (f *FuncType) String() string {
	parts := make([]string, len(f.Params))
	for i, p := range f.Params {
		parts[i] = p.String()
	}
	prefix := "fn"
	if f.Async {
		prefix = "async fn"
	}
	ret := f.Return
	if ret == nil {
		ret = TypUnit
	}
	return fmt.Sprintf("%s(%s) -> %s", prefix, strings.Join(parts, ", "), ret.String())
}
func (*FuncType) typeNode() {}

// RefType represents `&T` or `&mut T`.
type RefType struct {
	Mutable bool
	Inner   Type
}

func (r *RefType) Kind() Kind { return KindRef }
func (r *RefType) String() string {
	if r.Mutable {
		return "&mut " + r.Inner.String()
	}
	return "&" + r.Inner.String()
}
func (*RefType) typeNode() {}

// TypeParam represents a generic type parameter `<T: Bound1 + Bound2>`.
type TypeParam struct {
	ID     int
	Name   string
	Bounds []Interface
}

func (tp *TypeParam) Kind() Kind     { return KindTypeParam }
func (tp *TypeParam) String() string { return tp.Name }
func (*TypeParam) typeNode()         {}

// FieldInfo stores a typed field in a struct or struct enum variant.
type FieldInfo struct {
	Name string
	Pub  bool
	Type Type
	Span source.Span
}

// StructType represents a nominal struct declaration or concrete instantiation.
type StructType struct {
	Module     string
	Name       string
	TypeParams []*TypeParam
	TypeArgs   []Type
	Fields     []FieldInfo
	FieldIndex map[string]FieldInfo
	Decl       *ast.TypeDecl
	Origin     *StructType
}

func (s *StructType) Kind() Kind { return KindStruct }
func (s *StructType) String() string {
	base := s.Name
	if s.Module != "" {
		base = s.Module + "." + s.Name
	}
	if len(s.TypeArgs) == 0 {
		return base
	}
	parts := make([]string, len(s.TypeArgs))
	for i, a := range s.TypeArgs {
		parts[i] = a.String()
	}
	return fmt.Sprintf("%s<%s>", base, strings.Join(parts, ", "))
}
func (*StructType) typeNode() {}

// EnumVariantInfo holds the resolved payload of an enum variant.
type EnumVariantInfo struct {
	Name        string
	VariantKind ast.EnumVariantKind
	TupleTypes  []Type
	Fields      []FieldInfo
	FieldIndex  map[string]FieldInfo
	Span        source.Span
}

// EnumType represents a nominal enum declaration or concrete instantiation.
type EnumType struct {
	Module       string
	Name         string
	TypeParams   []*TypeParam
	TypeArgs     []Type
	Variants     []EnumVariantInfo
	VariantIndex map[string]EnumVariantInfo
	Decl         *ast.TypeDecl
	Origin       *EnumType
}

func (e *EnumType) Kind() Kind { return KindEnum }
func (e *EnumType) String() string {
	base := e.Name
	if e.Module != "" {
		base = e.Module + "." + e.Name
	}
	if len(e.TypeArgs) == 0 {
		return base
	}
	parts := make([]string, len(e.TypeArgs))
	for i, a := range e.TypeArgs {
		parts[i] = a.String()
	}
	return fmt.Sprintf("%s<%s>", base, strings.Join(parts, ", "))
}
func (*EnumType) typeNode() {}
