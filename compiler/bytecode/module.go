package bytecode

import (
	"fmt"
	"strings"

	"elenktis/compiler/types"
)

// TypeTag identifies the VM-level runtime value type of locals, constants, and stack slots.
type TypeTag uint8

const (
	TypeAny TypeTag = iota
	TypeUnit
	TypeBool
	TypeInt
	TypeUInt
	TypeFloat
	TypeString
	TypeBytes
	TypeDuration
	TypeUUID
	TypeOption
	TypeResult
	TypeError
	TypeArray
	TypeList
	TypeMap
	TypeSet
	TypeStruct
	TypeEnum
	TypeTask
	TypeRef
	TypeMutRef
	TypeClosure
	TypeArena
	TypeChannel
	TypeProxy
)

var typeTagNames = map[TypeTag]string{
	TypeAny:      "Any",
	TypeUnit:     "Unit",
	TypeBool:     "Bool",
	TypeInt:      "Int",
	TypeUInt:     "UInt",
	TypeFloat:    "Float",
	TypeString:   "String",
	TypeBytes:    "Bytes",
	TypeDuration: "Duration",
	TypeUUID:     "UUID",
	TypeOption:   "Option",
	TypeResult:   "Result",
	TypeError:    "Error",
	TypeArray:    "Array",
	TypeList:     "List",
	TypeMap:      "Map",
	TypeSet:      "Set",
	TypeStruct:   "Struct",
	TypeEnum:     "Enum",
	TypeTask:     "Task",
	TypeRef:      "Ref",
	TypeMutRef:   "MutRef",
	TypeClosure:  "Closure",
	TypeArena:    "Arena",
	TypeChannel:  "Channel",
	TypeProxy:    "Proxy",
}

func (t TypeTag) String() string {
	if s, ok := typeTagNames[t]; ok {
		return s
	}
	return fmt.Sprintf("TypeTag(%d)", uint8(t))
}

// TypeToTag maps a compiler types.Type onto its runtime TypeTag.
func TypeToTag(t types.Type) TypeTag {
	if t == nil {
		return TypeUnit
	}
	switch t.Kind() {
	case types.KindUnit:
		return TypeUnit
	case types.KindBool:
		return TypeBool
	case types.KindI8, types.KindI16, types.KindI32, types.KindI64, types.KindInt:
		return TypeInt
	case types.KindU8, types.KindU16, types.KindU32, types.KindU64, types.KindUInt:
		return TypeUInt
	case types.KindF32, types.KindF64:
		return TypeFloat
	case types.KindString, types.KindChar:
		return TypeString
	case types.KindBytes:
		return TypeBytes
	case types.KindDuration, types.KindTimestamp:
		return TypeDuration
	case types.KindUUID:
		return TypeUUID
	case types.KindOption:
		return TypeOption
	case types.KindResult:
		return TypeResult
	case types.KindErrorValue, types.KindError:
		return TypeError
	case types.KindArray:
		return TypeArray
	case types.KindList:
		return TypeList
	case types.KindMap, types.KindOrderedMap:
		return TypeMap
	case types.KindSet, types.KindOrderedSet:
		return TypeSet
	case types.KindStruct:
		return TypeStruct
	case types.KindEnum:
		return TypeEnum
	case types.KindTask, types.KindTaskGroup:
		return TypeTask
	case types.KindRef:
		if r, ok := t.(*types.RefType); ok && r.Mutable {
			return TypeMutRef
		}
		return TypeRef
	case types.KindFunc:
		return TypeClosure
	case types.KindArena:
		return TypeArena
	case types.KindChannel:
		return TypeChannel
	case types.KindHookContext, types.KindHookDecision, types.KindValidatedBody:
		return TypeProxy
	default:
		return TypeAny
	}
}

// ConstKind identifies a constant pool entry flavor.
type ConstKind uint8

const (
	ConstUnit ConstKind = iota
	ConstBool
	ConstInt
	ConstUInt
	ConstFloat
	ConstString
	ConstBytes
	ConstDuration
	ConstNull
	ConstFunc
)

// ConstEntry holds one immutable constant pool value.
type ConstEntry struct {
	Kind     ConstKind
	Type     TypeTag
	BoolVal  bool
	IntVal   int64
	UIntVal  uint64
	FloatVal float64
	StrVal   string
	BytesVal []byte
	FuncID   uint32
}

// TypeEntry records a named or structural type in the artifact type table.
type TypeEntry struct {
	Tag  TypeTag
	Name string
}

// GlobalDef records one module-level global binding.
type GlobalDef struct {
	ID       uint32
	Module   string
	Name     string
	Pub      bool
	Mutable  bool
	Type     TypeTag
	ConstIdx int32 // -1 if zero-initialized / unit
}

// CapImport declares a stdlib host capability used by the module.
type CapImport struct {
	ID     uint32
	Module string
	Member string
	Full   string
}

// LineEntry maps a bytecode program counter offset back to a source span.
type LineEntry struct {
	PC   uint32
	File string
	Line uint32
	Col  uint32
}

// FuncChunk holds the verified bytecode, metadata, and debug map of one function.
type FuncChunk struct {
	ID           uint32
	Module       string
	Name         string
	Pub          bool
	Async        bool
	CaptureCount uint16
	ParamTypes   []TypeTag
	ReturnType   TypeTag
	LocalTypes   []TypeTag
	MaxStack     uint16
	Code         []byte
	SourceMap    []LineEntry
}

// Module is the compiled bytecode unit ready for verification and serialization.
type Module struct {
	BytecodeVersion uint16
	ModuleName      string
	EntryPoint      int32 // -1 if library/proxy without main()
	Types           []TypeEntry
	Constants       []ConstEntry
	Globals         []GlobalDef
	Capabilities    []CapImport
	Functions       []*FuncChunk
	ProxyManifest   []byte
}

// Disassemble renders a deterministic human-readable listing of mod.
func Disassemble(mod *Module) string {
	if mod == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "; Elenktis Bytecode v%d module=%s entry=%d\n", mod.BytecodeVersion, mod.ModuleName, mod.EntryPoint)
	for _, c := range mod.Capabilities {
		fmt.Fprintf(&b, ".cap #%d %s\n", c.ID, c.Full)
	}
	for _, fn := range mod.Functions {
		fmt.Fprintf(&b, "\nfn #%d %s.%s (async=%v, params=%d, locals=%d, max_stack=%d) -> %s:\n",
			fn.ID, fn.Module, fn.Name, fn.Async, len(fn.ParamTypes), len(fn.LocalTypes), fn.MaxStack, fn.ReturnType)
		pc := 0
		for pc < len(fn.Code) {
			inst, err := DecodeInstruction(fn.Code, pc)
			if err != nil {
				fmt.Fprintf(&b, "  %04d: <decode error: %v>\n", pc, err)
				break
			}
			fmt.Fprintf(&b, "  %04d: %-14s", pc, inst.Spec.Name)
			for i, op := range inst.Operands {
				if i > 0 {
					b.WriteString(",")
				}
				fmt.Fprintf(&b, " %d", op)
			}
			b.WriteByte('\n')
			pc += inst.Size
		}
	}
	return b.String()
}
