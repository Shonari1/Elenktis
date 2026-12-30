// Package memory implements Elenktis 1.0 typed VM values, bounded heap/arena
// accounting, and safe references without exposing Go pointers or reflection.
package memory

import (
	"bytes"
	"fmt"
	"strings"
)

// Kind identifies the concrete runtime tag of a VM Value.
type Kind uint8

const (
	ValUnit Kind = iota
	ValNull
	ValBool
	ValInt
	ValUInt
	ValFloat
	ValString
	ValBytes
	ValDuration
	ValArray
	ValList
	ValMap
	ValStruct
	ValEnum
	ValOption
	ValResult
	ValError
	ValRef
	ValClosure
	ValTask
	ValChannel
	ValLock
	ValArena
	ValProxyObj
	ValSet
	ValUUID
	ValTaskGroup
	ValRwLock
	ValShared
	ValWeak
	ValOpaque
)

// OpaqueData wraps a host/stdlib handle such as URL, Request, Response, Listener, or Conn.
type OpaqueData struct {
	Module   string
	TypeName string
	Val      any
}

// StructData stores named fields of a composite struct or proxy object.
type StructData struct {
	TypeName string
	Fields   map[string]Value
}

// EnumData stores a tagged enum variant with optional payload values.
type EnumData struct {
	TypeName string
	Tag      uint16
	Variant  string
	Args     []Value
}

// MapEntry stores one key-value pair inside an ordered/hashed VM Map.
type MapEntry struct {
	Key   Value
	Value Value
}

// RefTarget points safely to a typed VM storage slot without exposing a Go pointer to user code.
type RefTarget struct {
	Mutable bool
	Slot    *Value
	Alive   *bool
}

// ClosureData captures a bytecode function index and its captured environment values.
type ClosureData struct {
	FuncID   uint32
	Captures []Value
}

// Value is the sole runtime representation of an Elenktis VM value.
type Value struct {
	Kind     Kind
	Bool     bool
	Int      int64
	UInt     uint64
	Float    float64
	Str      string
	Bytes    []byte
	UUID     [16]byte
	HandleID uint64
	Items    *[]Value
	MapItems *[]MapEntry
	Struct   *StructData
	Enum     *EnumData
	Inner    *Value
	IsSome   bool
	IsOk     bool
	ErrCode  string
	ErrMsg   string
	Ref      *RefTarget
	Closure  *ClosureData
	Opaque   *OpaqueData
	ArenaID  uint64
}

func UnitVal() Value             { return Value{Kind: ValUnit} }
func NullVal() Value             { return Value{Kind: ValNull} }
func BoolVal(b bool) Value       { return Value{Kind: ValBool, Bool: b} }
func IntVal(v int64) Value       { return Value{Kind: ValInt, Int: v} }
func UIntVal(v uint64) Value     { return Value{Kind: ValUInt, UInt: v} }
func FloatVal(v float64) Value   { return Value{Kind: ValFloat, Float: v} }
func StringVal(s string) Value   { return Value{Kind: ValString, Str: s} }
func DurationVal(ns int64) Value { return Value{Kind: ValDuration, Int: ns} }
func UUIDVal(b [16]byte) Value   { return Value{Kind: ValUUID, UUID: b} }
func TaskVal(id uint64) Value    { return Value{Kind: ValTask, HandleID: id} }
func ChannelVal(id uint64) Value { return Value{Kind: ValChannel, HandleID: id} }
func LockVal(id uint64) Value    { return Value{Kind: ValLock, HandleID: id} }
func ArenaVal(id uint64) Value   { return Value{Kind: ValArena, HandleID: id} }
func TaskGroupVal(id uint64) Value {
	return Value{Kind: ValTaskGroup, HandleID: id}
}
func RwLockVal(id uint64) Value { return Value{Kind: ValRwLock, HandleID: id} }
func SharedVal(id uint64) Value { return Value{Kind: ValShared, HandleID: id} }
func WeakVal(id uint64) Value   { return Value{Kind: ValWeak, HandleID: id} }
func OpaqueVal(mod, typeName string, val any) Value {
	return Value{Kind: ValOpaque, Opaque: &OpaqueData{Module: mod, TypeName: typeName, Val: val}}
}

func BytesVal(b []byte) Value {
	cp := make([]byte, len(b))
	copy(cp, b)
	return Value{Kind: ValBytes, Bytes: cp}
}

func ArrayVal(elems []Value) Value {
	cp := make([]Value, len(elems))
	copy(cp, elems)
	return Value{Kind: ValArray, Items: &cp}
}

func ListVal(elems []Value) Value {
	cp := make([]Value, len(elems))
	copy(cp, elems)
	return Value{Kind: ValList, Items: &cp}
}

func SetVal(elems []Value) Value {
	cp := make([]Value, len(elems))
	copy(cp, elems)
	return Value{Kind: ValSet, Items: &cp}
}

func MapVal(entries []MapEntry) Value {
	cp := make([]MapEntry, len(entries))
	copy(cp, entries)
	return Value{Kind: ValMap, MapItems: &cp}
}

func StructVal(typeName string, fields map[string]Value) Value {
	cp := make(map[string]Value, len(fields))
	for k, v := range fields {
		cp[k] = v
	}
	return Value{Kind: ValStruct, Struct: &StructData{TypeName: typeName, Fields: cp}}
}

func ProxyObjVal(typeName string, fields map[string]Value) Value {
	v := StructVal(typeName, fields)
	v.Kind = ValProxyObj
	return v
}

func EnumVal(typeName string, tag uint16, variant string, args []Value) Value {
	cp := make([]Value, len(args))
	copy(cp, args)
	return Value{Kind: ValEnum, Enum: &EnumData{TypeName: typeName, Tag: tag, Variant: variant, Args: cp}}
}

func SomeVal(v Value) Value {
	return Value{Kind: ValOption, IsSome: true, Inner: &v}
}

func NoneVal() Value {
	return Value{Kind: ValOption, IsSome: false}
}

func OkVal(v Value) Value {
	return Value{Kind: ValResult, IsOk: true, Inner: &v}
}

func ErrVal(v Value) Value {
	return Value{Kind: ValResult, IsOk: false, Inner: &v}
}

func ErrorVal(code, msg string) Value {
	return Value{Kind: ValError, ErrCode: code, ErrMsg: msg}
}

func ClosureVal(funcID uint32, captures []Value) Value {
	cp := make([]Value, len(captures))
	copy(cp, captures)
	return Value{Kind: ValClosure, Closure: &ClosureData{FuncID: funcID, Captures: cp}}
}

func RefVal(slot *Value, mutable bool) Value {
	return Value{Kind: ValRef, Ref: &RefTarget{Mutable: mutable, Slot: slot}}
}

// Equal reports structural equality of two VM values.
func Equal(a, b Value) bool {
	if a.Kind != b.Kind {
		if (a.Kind == ValNull && b.Kind == ValOption && !b.IsSome) ||
			(b.Kind == ValNull && a.Kind == ValOption && !a.IsSome) {
			return true
		}
		return false
	}
	switch a.Kind {
	case ValUnit, ValNull:
		return true
	case ValBool:
		return a.Bool == b.Bool
	case ValInt, ValDuration:
		return a.Int == b.Int
	case ValUInt:
		return a.UInt == b.UInt
	case ValFloat:
		return a.Float == b.Float
	case ValString:
		return a.Str == b.Str
	case ValBytes:
		return bytes.Equal(a.Bytes, b.Bytes)
	case ValUUID:
		return a.UUID == b.UUID
	case ValTask, ValChannel, ValLock, ValArena, ValTaskGroup, ValRwLock, ValShared, ValWeak:
		return a.HandleID == b.HandleID
	case ValOpaque:
		return a.Opaque != nil && b.Opaque != nil && a.Opaque.Module == b.Opaque.Module && a.Opaque.TypeName == b.Opaque.TypeName && a.Opaque == b.Opaque
	case ValOption:
		if a.IsSome != b.IsSome {
			return false
		}
		if !a.IsSome {
			return true
		}
		return a.Inner != nil && b.Inner != nil && Equal(*a.Inner, *b.Inner)
	case ValResult:
		if a.IsOk != b.IsOk {
			return false
		}
		return a.Inner != nil && b.Inner != nil && Equal(*a.Inner, *b.Inner)
	case ValError:
		return a.ErrCode == b.ErrCode && a.ErrMsg == b.ErrMsg
	case ValEnum:
		if a.Enum == nil || b.Enum == nil || a.Enum.Tag != b.Enum.Tag || len(a.Enum.Args) != len(b.Enum.Args) {
			return false
		}
		for i := range a.Enum.Args {
			if !Equal(a.Enum.Args[i], b.Enum.Args[i]) {
				return false
			}
		}
		return true
	case ValArray, ValList:
		if a.Items == nil || b.Items == nil || len(*a.Items) != len(*b.Items) {
			return false
		}
		for i := range *a.Items {
			if !Equal((*a.Items)[i], (*b.Items)[i]) {
				return false
			}
		}
		return true
	case ValSet:
		if a.Items == nil || b.Items == nil || len(*a.Items) != len(*b.Items) {
			return false
		}
		for _, el := range *a.Items {
			found := false
			for _, other := range *b.Items {
				if Equal(el, other) {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case ValMap:
		if a.MapItems == nil || b.MapItems == nil || len(*a.MapItems) != len(*b.MapItems) {
			return false
		}
		for _, en := range *a.MapItems {
			matched := false
			for _, o := range *b.MapItems {
				if Equal(en.Key, o.Key) && Equal(en.Value, o.Value) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		return true
	case ValStruct, ValProxyObj:
		if a.Struct == nil || b.Struct == nil || a.Struct.TypeName != b.Struct.TypeName || len(a.Struct.Fields) != len(b.Struct.Fields) {
			return false
		}
		for k, av := range a.Struct.Fields {
			bv, ok := b.Struct.Fields[k]
			if !ok || !Equal(av, bv) {
				return false
			}
		}
		return true
	}
	return false
}

// Format renders a safe human-readable representation of v without Go pointer leakage.
func Format(v Value) string {
	switch v.Kind {
	case ValUnit:
		return "()"
	case ValNull:
		return "null"
	case ValBool:
		return fmt.Sprintf("%v", v.Bool)
	case ValInt, ValDuration:
		return fmt.Sprintf("%d", v.Int)
	case ValUInt:
		return fmt.Sprintf("%d", v.UInt)
	case ValFloat:
		return fmt.Sprintf("%g", v.Float)
	case ValString:
		return v.Str
	case ValBytes:
		return fmt.Sprintf("bytes(%d)", len(v.Bytes))
	case ValUUID:
		return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
			v.UUID[0:4], v.UUID[4:6], v.UUID[6:8], v.UUID[8:10], v.UUID[10:16])
	case ValArray, ValList, ValSet:
		if v.Items == nil {
			return "[]"
		}
		parts := make([]string, len(*v.Items))
		for i, el := range *v.Items {
			parts[i] = Format(el)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case ValMap:
		if v.MapItems == nil {
			return "{}"
		}
		parts := make([]string, len(*v.MapItems))
		for i, en := range *v.MapItems {
			parts[i] = Format(en.Key) + ": " + Format(en.Value)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case ValOption:
		if !v.IsSome || v.Inner == nil {
			return "None"
		}
		return fmt.Sprintf("Some(%s)", Format(*v.Inner))
	case ValResult:
		if v.Inner == nil {
			return "Result"
		}
		if v.IsOk {
			return fmt.Sprintf("Ok(%s)", Format(*v.Inner))
		}
		return fmt.Sprintf("Err(%s)", Format(*v.Inner))
	case ValError:
		return fmt.Sprintf("Error(%s: %s)", v.ErrCode, v.ErrMsg)
	case ValStruct, ValProxyObj:
		if v.Struct != nil {
			return v.Struct.TypeName + "{...}"
		}
		return "struct{}"
	case ValEnum:
		if v.Enum != nil {
			return v.Enum.TypeName + "." + v.Enum.Variant
		}
		return "enum"
	case ValTaskGroup:
		return fmt.Sprintf("TaskGroup(#%d)", v.HandleID)
	case ValRwLock:
		return fmt.Sprintf("RwLock(#%d)", v.HandleID)
	case ValShared:
		return fmt.Sprintf("Shared(#%d)", v.HandleID)
	case ValWeak:
		return fmt.Sprintf("Weak(#%d)", v.HandleID)
	case ValOpaque:
		if v.Opaque != nil {
			if s, ok := v.Opaque.Val.(fmt.Stringer); ok {
				return s.String()
			}
			return v.Opaque.Module + "." + v.Opaque.TypeName
		}
		return "opaque"
	default:
		return fmt.Sprintf("val(%d)", v.Kind)
	}
}
