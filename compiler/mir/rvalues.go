package mir

import (
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
)

// Rvalue represents the right-hand computation assigned into a MIR Local.
type Rvalue interface {
	mirRvalue()
}

type UseRvalue struct{ Op Operand }

func (*UseRvalue) mirRvalue() {}

type UnaryRvalue struct {
	Op      token.Kind
	Operand Operand
	Type    types.Type
}

func (*UnaryRvalue) mirRvalue() {}

type BinaryRvalue struct {
	Op    token.Kind
	Left  Operand
	Right Operand
	Type  types.Type
}

func (*BinaryRvalue) mirRvalue() {}

type BorrowRvalue struct {
	Target  LocalID
	Mutable bool
}

func (*BorrowRvalue) mirRvalue() {}

type DerefRvalue struct{ Ref LocalID }

func (*DerefRvalue) mirRvalue() {}

type GetGlobalRvalue struct {
	GlobalID int
	Type     types.Type
}

func (*GetGlobalRvalue) mirRvalue() {}

type GetFieldRvalue struct {
	Object Operand
	Field  string
	Type   types.Type
}

func (*GetFieldRvalue) mirRvalue() {}

type GetIndexRvalue struct {
	Target Operand
	Index  Operand
	Type   types.Type
}

func (*GetIndexRvalue) mirRvalue() {}

type MakeArrayRvalue struct {
	Elements []Operand
	IsList   bool
	Type     types.Type
}

func (*MakeArrayRvalue) mirRvalue() {}

type MakeMapEntry struct {
	Key   Operand
	Value Operand
}

type MakeMapRvalue struct {
	Entries []MakeMapEntry
	Type    types.Type
}

func (*MakeMapRvalue) mirRvalue() {}

type MakeStructField struct {
	Name  string
	Value Operand
}

type MakeStructRvalue struct {
	TypeName string
	Fields   []MakeStructField
	Type     types.Type
}

func (*MakeStructRvalue) mirRvalue() {}

type MakeEnumRvalue struct {
	EnumName string
	Variant  string
	Tag      int
	Args     []Operand
	Type     types.Type
}

func (*MakeEnumRvalue) mirRvalue() {}

type WrapKind uint8

const (
	WrapSome WrapKind = iota
	WrapNone
	WrapOk
	WrapErr
)

type WrapRvalue struct {
	Kind  WrapKind
	Value *Operand
	Type  types.Type
}

func (*WrapRvalue) mirRvalue() {}

type UnwrapRvalue struct {
	Target Operand
	Type   types.Type
}

func (*UnwrapRvalue) mirRvalue() {}

type TestVariantRvalue struct {
	Target  Operand
	Variant string // "Some", "Ok", or enum variant name
}

func (*TestVariantRvalue) mirRvalue() {}

type LenRvalue struct{ Target Operand }

func (*LenRvalue) mirRvalue() {}

type CallRvalue struct {
	FuncID   int
	Callee   *Operand // non-nil for closure/indirect calls
	Args     []Operand
	IsMethod bool
	Method   string
	Type     types.Type
}

func (*CallRvalue) mirRvalue() {}

type HostCallRvalue struct {
	Module string
	Member string
	Args   []Operand
	Async  bool
	Type   types.Type
}

func (*HostCallRvalue) mirRvalue() {}

type MakeClosureRvalue struct {
	FuncID   int
	Captures []Operand
	Type     types.Type
}

func (*MakeClosureRvalue) mirRvalue() {}

type SpawnRvalue struct {
	TaskOperand Operand
	Type        types.Type
}

func (*SpawnRvalue) mirRvalue() {}

type AwaitRvalue struct {
	Task Operand
	Type types.Type
}

func (*AwaitRvalue) mirRvalue() {}

type YieldRvalue struct{}

func (*YieldRvalue) mirRvalue() {}

type ChanRecvRvalue struct {
	Channel Operand
	Type    types.Type
}

func (*ChanRecvRvalue) mirRvalue() {}

// Terminator ends every BasicBlock cleanly.
type Terminator interface {
	TermSpan() source.Span
	mirTerminator()
}

type TermGoto struct {
	Target BlockID
	Span   source.Span
}

func (t *TermGoto) TermSpan() source.Span { return t.Span }
func (*TermGoto) mirTerminator()          {}

type TermBranch struct {
	Cond      Operand
	ThenBlock BlockID
	ElseBlock BlockID
	Span      source.Span
}

func (t *TermBranch) TermSpan() source.Span { return t.Span }
func (*TermBranch) mirTerminator()          {}

type SwitchCase struct {
	Value  int64
	Target BlockID
}

type TermSwitch struct {
	Discr   Operand
	Cases   []SwitchCase
	Default BlockID
	Span    source.Span
}

func (t *TermSwitch) TermSpan() source.Span { return t.Span }
func (*TermSwitch) mirTerminator()          {}

type TermReturn struct {
	Value *Operand
	Span  source.Span
}

func (t *TermReturn) TermSpan() source.Span { return t.Span }
func (*TermReturn) mirTerminator()          {}

type TermTrap struct {
	Message string
	Span    source.Span
}

func (t *TermTrap) TermSpan() source.Span { return t.Span }
func (*TermTrap) mirTerminator()          {}

type TermUnreachable struct{ Span source.Span }

func (t *TermUnreachable) TermSpan() source.Span { return t.Span }
func (*TermUnreachable) mirTerminator()          {}
