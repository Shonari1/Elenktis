// Package mir implements Elenktis 1.0 Mid-Level Intermediate Representation (MIR),
// lowering structured HIR into an explicit Control-Flow Graph (CFG) with explicit
// moves, copies, borrows, arena scopes, task suspension points, and LIFO cleanups.
package mir

import (
	"elenktis/compiler/ast"
	"elenktis/compiler/hir"
	"elenktis/compiler/resolver"
	"elenktis/compiler/source"
	"elenktis/compiler/types"
)

// BlockID identifies a basic block within a MIR Function.
type BlockID int

// LocalID identifies a typed stack/register local slot within a MIR Function.
type LocalID int

// Program is the CFG-based MIR representation across all modules.
type Program struct {
	HIR       *hir.Program
	Functions []*Function
	FuncIndex map[*resolver.Symbol]*Function
	Globals   []*Global
	GlobalIdx map[*resolver.Symbol]int
	Proxies   []*ast.ProxyDecl
	Backends  []*ast.BackendDecl
}

// Global holds a module-level static/mutable binding lowered to MIR.
type Global struct {
	ID      int
	Symbol  *resolver.Symbol
	Module  string
	Name    string
	Pub     bool
	Mutable bool
	Type    types.Type
	Init    *ConstVal
	Span    source.Span
}

// Local describes one typed local slot or parameter inside a MIR function.
type Local struct {
	ID      LocalID
	Name    string
	Type    types.Type
	Mutable bool
	IsParam bool
	IsTemp  bool
	Span    source.Span
}

// Function represents one CFG-lowered Elenktis function or lifted closure.
type Function struct {
	ID           int
	Symbol       *resolver.Symbol
	Module       string
	Name         string
	Pub          bool
	Async        bool
	CaptureCount int
	Params       []LocalID
	ReturnType   types.Type
	Locals       []Local
	Blocks       []*BasicBlock
	Span         source.Span
}

// BasicBlock holds linear MIR statements ending in exactly one Terminator.
type BasicBlock struct {
	ID    BlockID
	Label string
	Stmts []Stmt
	Term  Terminator
}

// ConstKind distinguishes typed scalar/constant pool literals in MIR.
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

// ConstVal stores a compile-time constant literal in MIR.
type ConstVal struct {
	Kind     ConstKind
	Type     types.Type
	BoolVal  bool
	IntVal   int64
	UIntVal  uint64
	FloatVal float64
	StrVal   string
	BytesVal []byte
	FuncID   int
}

// OperandKind distinguishes copied, moved, and constant operands.
type OperandKind uint8

const (
	OpCopy OperandKind = iota
	OpMove
	OpConst
)

// Operand represents an evaluated argument/input to an MIR statement or rvalue.
type Operand struct {
	Kind  OperandKind
	Local LocalID
	Const ConstVal
}

// Stmt represents one non-terminating instruction inside a BasicBlock.
type Stmt interface {
	StmtSpan() source.Span
	mirStmt()
}

type AssignStmt struct {
	Dest  LocalID
	Value Rvalue
	Span  source.Span
}

func (s *AssignStmt) StmtSpan() source.Span { return s.Span }
func (*AssignStmt) mirStmt()                {}

type SetFieldStmt struct {
	Target LocalID
	Field  string
	Value  Operand
	Span   source.Span
}

func (s *SetFieldStmt) StmtSpan() source.Span { return s.Span }
func (*SetFieldStmt) mirStmt()                {}

type SetIndexStmt struct {
	Target LocalID
	Index  Operand
	Value  Operand
	Span   source.Span
}

func (s *SetIndexStmt) StmtSpan() source.Span { return s.Span }
func (*SetIndexStmt) mirStmt()                {}

type StoreDerefStmt struct {
	Ref   LocalID
	Value Operand
	Span  source.Span
}

func (s *StoreDerefStmt) StmtSpan() source.Span { return s.Span }
func (*StoreDerefStmt) mirStmt()                {}

type SetGlobalStmt struct {
	GlobalID int
	Value    Operand
	Span     source.Span
}

func (s *SetGlobalStmt) StmtSpan() source.Span { return s.Span }
func (*SetGlobalStmt) mirStmt()                {}

type DropStmt struct {
	Local LocalID
	Span  source.Span
}

func (s *DropStmt) StmtSpan() source.Span { return s.Span }
func (*DropStmt) mirStmt()                {}

type ArenaEnterStmt struct {
	Local LocalID
	Span  source.Span
}

func (s *ArenaEnterStmt) StmtSpan() source.Span { return s.Span }
func (*ArenaEnterStmt) mirStmt()                {}

type ArenaExitStmt struct {
	Local LocalID
	Span  source.Span
}

func (s *ArenaExitStmt) StmtSpan() source.Span { return s.Span }
func (*ArenaExitStmt) mirStmt()                {}

type LockReleaseStmt struct {
	LockLocal LocalID
	Span      source.Span
}

func (s *LockReleaseStmt) StmtSpan() source.Span { return s.Span }
func (*LockReleaseStmt) mirStmt()                {}

type NopStmt struct{ Span source.Span }

func (s *NopStmt) StmtSpan() source.Span { return s.Span }
func (*NopStmt) mirStmt()                {}
