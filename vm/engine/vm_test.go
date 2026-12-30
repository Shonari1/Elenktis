package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"elenktis/compiler/artifact"
	"elenktis/compiler/bytecode"
	"elenktis/compiler/hir"
	"elenktis/compiler/mir"
	"elenktis/compiler/optimize"
	"elenktis/compiler/ownership"
	"elenktis/compiler/resolver"
	"elenktis/compiler/semantic"
	"elenktis/compiler/source"
	"elenktis/compiler/token"
	"elenktis/compiler/types"
	"elenktis/compiler/verifier"
	"elenktis/internal/version"
	"elenktis/vm/frames"
	"elenktis/vm/memory"
)

func compileSourceArtifact(t *testing.T, src string) []byte {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "main.elen", Content: []byte(src)},
	}, token.DefaultSourceLimits(), bag)
	if err != nil {
		t.Fatalf("LoadInputs: %v", err)
	}
	res := resolver.Resolve(units, bag)
	semantic.Validate(res, bag)
	typed := types.Check(res, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	if bag.HasErrors() {
		t.Fatalf("compile diagnostics: %+v", bag.Diagnostics())
	}
	if !verifier.VerifyModule(mod, verifier.DefaultConfig(), bag) {
		t.Fatalf("verifier diagnostics: %+v", bag.Diagnostics())
	}
	raw, err := artifact.Encode(mod, artifact.DefaultEncodeConfig())
	if err != nil {
		t.Fatalf("artifact.Encode: %v", err)
	}
	return raw
}

func TestVMExecutionFeatures(t *testing.T) {
	src := `module main

import core.logging

type Box struct {
    pub x: Int
    pub y: Int
}

fn check_positive(n: Int) -> Result<Int, Error> {
    if n < 0 {
        return Err(Error("NEG", "negative input"))
    }
    return Ok(n * 2)
}

pub fn run_all(n: Int) -> Result<Int, Error> {
    let doubled = check_positive(n)?
    let b = Box { x: doubled, y: 5 }
    let offset = b.y
    let mul = |v: Int| -> Int { return v + offset }
    var sum = 0
    for item in [1, 2, 3] {
        sum += item
    }
    logging.info("computed")
    return Ok(mul(b.x) + sum)
}

pub fn div_zero() -> Int {
    return 10 / 0
}

pub fn infinite_loop() -> Int {
    var i = 0
    while true {
        i += 1
    }
    return i
}
`
	artBytes := compileSourceArtifact(t, src)
	cfg := DefaultConfig()
	cfg.DebugTrace = true
	prog, err := LoadArtifact(artBytes, cfg)
	if err != nil {
		t.Fatalf("LoadArtifact: %v", err)
	}

	vm, err := New(prog, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Happy path run_all(4) => check_positive(4)=8, b.y=5, mul(8)=13, sum=6 => Ok(19).
	res, err := vm.Call(context.Background(), "run_all", memory.IntVal(4))
	if err != nil {
		t.Fatalf("run_all(4) error: %v", err)
	}
	if res.Kind != memory.ValResult || !res.IsOk || res.Inner == nil || res.Inner.Int != 19 {
		t.Fatalf("expected Ok(19), got %+v", res)
	}
	if logs := vm.LogSink.Snapshot(); len(logs) != 1 || logs[0].Message != "computed" {
		t.Fatalf("expected captured log record, got %+v", logs)
	}
	if len(vm.Tracer().Events()) == 0 {
		t.Fatalf("expected trace events recorded when DebugTrace=true")
	}

	// Early error propagation via `?`: run_all(-1) -> Err(...)
	resErr, err := vm.Call(context.Background(), "run_all", memory.IntVal(-1))
	if err != nil {
		t.Fatalf("run_all(-1) unexpected VM fault: %v", err)
	}
	if resErr.Kind != memory.ValResult || resErr.IsOk {
		t.Fatalf("expected Ok=false Err variant, got %+v", resErr)
	}

	// Division by zero cleanly trapped.
	if _, err := vm.Call(context.Background(), "div_zero"); err == nil || !strings.Contains(err.Error(), "division") {
		t.Fatalf("expected division fault, got %v", err)
	}

	// Fuel exhaustion quota enforcement.
	cfgFuel := DefaultConfig()
	cfgFuel.Quotas.MaxFuel = 200
	vmFuel, err := New(prog, cfgFuel)
	if err != nil {
		t.Fatalf("New fuel VM: %v", err)
	}
	if _, err := vmFuel.Call(context.Background(), "infinite_loop"); err == nil || !strings.Contains(err.Error(), "fuel quota") {
		t.Fatalf("expected fuel quota exceeded error, got %v", err)
	}

	// Context cancellation enforcement.
	vmCancel, err := New(prog, DefaultConfig())
	if err != nil {
		t.Fatalf("New cancel VM: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	if _, err := vmCancel.Call(ctx, "infinite_loop"); err == nil {
		t.Fatalf("expected cancellation/timeout error")
	}
}

func TestVMQuotasDepthPanicIsolation(t *testing.T) {
	src := `module main

pub fn recurse(n: Int) -> Int {
    if n <= 0 {
        return 0
    }
    return recurse(n - 1) + 1
}

pub fn alloc_many() -> List<Int> {
    var i = 0
    var xs: List<Int> = [1, 2]
    while i < 10 {
        xs = [1, 2, 3]
        i += 1
    }
    return xs
}
`
	artBytes := compileSourceArtifact(t, src)
	cfgDepth := DefaultConfig()
	cfgDepth.Quotas.MaxCallDepth = 4
	prog, err := LoadArtifact(artBytes, cfgDepth)
	if err != nil {
		t.Fatalf("LoadArtifact: %v", err)
	}
	vmDepth, err := New(prog, cfgDepth)
	if err != nil {
		t.Fatalf("New depth VM: %v", err)
	}
	if _, err := vmDepth.Call(context.Background(), "recurse", memory.IntVal(10)); err == nil || !strings.Contains(err.Error(), "call depth") {
		t.Fatalf("expected call depth limit error, got %v", err)
	}

	cfgHeap := DefaultConfig()
	cfgHeap.Quotas.MaxHeapObjects = 3
	vmHeap, err := New(prog, cfgHeap)
	if err != nil {
		t.Fatalf("New heap VM: %v", err)
	}
	if _, err := vmHeap.Call(context.Background(), "alloc_many"); err == nil || !strings.Contains(err.Error(), "heap object quota") {
		t.Fatalf("expected heap object quota error, got %v", err)
	}

	// Verify panic inside host capability is isolated into a structured VM error.
	cfgPanic := DefaultConfig()
	_ = cfgPanic.Registry.Register("core.logging.info", func(ctx context.Context, args []memory.Value) (memory.Value, error) {
		panic("host crash")
	})
	srcLog := `module main
import core.logging
pub fn trig() {
    logging.info("boom")
}
`
	progLog, err := LoadArtifact(compileSourceArtifact(t, srcLog), cfgPanic)
	if err != nil {
		t.Fatalf("LoadArtifact panic test: %v", err)
	}
	vmPanic, err := New(progLog, cfgPanic)
	if err != nil {
		t.Fatalf("New panic VM: %v", err)
	}
	if _, err := vmPanic.Call(context.Background(), "trig"); err == nil || !strings.Contains(err.Error(), "panic") {
		t.Fatalf("expected isolated host panic error, got %v", err)
	}
}

func TestVMRejectsMalformedBytecodeAndCorruptArtifact(t *testing.T) {
	cases := []struct {
		name string
		mod  *bytecode.Module
	}{
		{
			name: "stack underflow",
			mod: &bytecode.Module{
				BytecodeVersion: version.BytecodeVersion,
				EntryPoint:      0,
				Functions: []*bytecode.FuncChunk{{
					ID:         0,
					Name:       "bad",
					ReturnType: bytecode.TypeInt,
					MaxStack:   4,
					Code:       []byte{byte(bytecode.OpReturn)},
				}},
			},
		},
		{
			name: "jump into middle of instruction",
			mod: &bytecode.Module{
				BytecodeVersion: version.BytecodeVersion,
				EntryPoint:      0,
				Constants:       []bytecode.ConstEntry{{Kind: bytecode.ConstInt, IntVal: 1}},
				Functions: []*bytecode.FuncChunk{{
					ID:         0,
					Name:       "midjump",
					ReturnType: bytecode.TypeUnit,
					MaxStack:   4,
					Code: []byte{
						byte(bytecode.OpLoadConst), 0, 0, 0, 0,
						byte(bytecode.OpPop),
						byte(bytecode.OpJump), 0, 0, 0, 2, // points inside OpLoadConst operand
					},
				}},
			},
		},
		{
			name: "out of range capability index",
			mod: &bytecode.Module{
				BytecodeVersion: version.BytecodeVersion,
				EntryPoint:      0,
				Functions: []*bytecode.FuncChunk{{
					ID:         0,
					Name:       "badcap",
					ReturnType: bytecode.TypeUnit,
					MaxStack:   4,
					Code: []byte{
						byte(bytecode.OpHostCall), 0, 0, 0, 99, 0,
						byte(bytecode.OpPop),
						byte(bytecode.OpReturnUnit),
					},
				}},
			},
		},
	}
	for _, tc := range cases {
		if _, err := LoadModule(tc.mod, DefaultConfig()); err == nil {
			t.Fatalf("%s: expected LoadModule to reject malformed bytecode", tc.name)
		}
	}
	if _, err := LoadArtifact([]byte("NOT_AN_ARTIFACT"), DefaultConfig()); err == nil {
		t.Fatalf("expected LoadArtifact to reject corrupt binary container")
	}
}

func TestVMClosureArityTypeAndUninitializedLocalTrap(t *testing.T) {
	callee := &bytecode.FuncChunk{
		ID:         0,
		Name:       "callee",
		ParamTypes: []bytecode.TypeTag{bytecode.TypeInt},
		LocalTypes: []bytecode.TypeTag{bytecode.TypeInt},
		ReturnType: bytecode.TypeInt,
		MaxStack:   4,
		Code:       []byte{byte(bytecode.OpLoadLocal), 0, 0, byte(bytecode.OpReturn)},
	}
	caller := &bytecode.FuncChunk{
		ID:         1,
		Name:       "caller",
		ReturnType: bytecode.TypeInt,
		MaxStack:   8,
		LocalTypes: []bytecode.TypeTag{bytecode.TypeInt},
		Code:       []byte{byte(bytecode.OpReturn)},
	}
	mod := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		EntryPoint:      1,
		Functions:       []*bytecode.FuncChunk{callee, caller},
	}
	vm, err := New(&LoadedProgram{Module: mod}, DefaultConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Runtime OpLoadLocal on uninitialized slot MUST trap.
	cs := frames.NewCallStack(vm.meter)
	fr, err := cs.PushFrame(caller, nil)
	if err != nil {
		t.Fatalf("PushFrame caller: %v", err)
	}
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpLoadLocal, Operands: []uint32{0}}); err == nil || !strings.Contains(err.Error(), "uninitialized") {
		t.Fatalf("expected uninitialized local trap, got %v", err)
	}

	// Runtime OpCallClosure missing arg MUST trap.
	_ = cs.Push(memory.ClosureVal(0, nil))
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpCallClosure, Operands: []uint32{0}}); err == nil || !strings.Contains(err.Error(), "arity") {
		t.Fatalf("expected closure arity error for missing arg, got %v", err)
	}

	// Runtime OpCallClosure excessive args MUST trap.
	_ = cs.Push(memory.ClosureVal(0, nil))
	_ = cs.Push(memory.IntVal(1))
	_ = cs.Push(memory.IntVal(2))
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpCallClosure, Operands: []uint32{2}}); err == nil || !strings.Contains(err.Error(), "arity") {
		t.Fatalf("expected closure arity error for excessive args, got %v", err)
	}

	// Runtime OpCallClosure wrong arg type MUST trap.
	_ = cs.Push(memory.ClosureVal(0, nil))
	_ = cs.Push(memory.StringVal("not-an-int"))
	if _, _, err := vm.step(context.Background(), cs, fr, bytecode.DecodedInst{Op: bytecode.OpCallClosure, Operands: []uint32{1}}); err == nil || !strings.Contains(err.Error(), "type") {
		t.Fatalf("expected closure type error for string passed as Int, got %v", err)
	}
}

func TestVerifyHookSignatureRejectsInvalidSignatures(t *testing.T) {
	cases := []struct {
		name        string
		fn          *bytecode.FuncChunk
		stage       string
		expectsBody bool
	}{
		{
			name:        "wrong param count",
			fn:          &bytecode.FuncChunk{ID: 0, Name: "bad_arity", ParamTypes: []bytecode.TypeTag{bytecode.TypeProxy}},
			stage:       "after_schema_validation",
			expectsBody: true,
		},
		{
			name:        "nonzero capture count",
			fn:          &bytecode.FuncChunk{ID: 0, Name: "capturing", CaptureCount: 1, ParamTypes: []bytecode.TypeTag{bytecode.TypeProxy}},
			stage:       "before_forward",
			expectsBody: false,
		},
		{
			name:        "wrong param type",
			fn:          &bytecode.FuncChunk{ID: 0, Name: "int_param", ParamTypes: []bytecode.TypeTag{bytecode.TypeInt}},
			stage:       "after_authentication",
			expectsBody: false,
		},
		{
			name:        "async hook",
			fn:          &bytecode.FuncChunk{ID: 0, Name: "async_hook", Async: true, ParamTypes: []bytecode.TypeTag{bytecode.TypeProxy}},
			stage:       "before_forward",
			expectsBody: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prog := &LoadedProgram{Module: &bytecode.Module{Functions: []*bytecode.FuncChunk{tc.fn}}}
			if err := prog.VerifyHookSignature(0, tc.stage, tc.expectsBody); err == nil {
				t.Fatalf("expected VerifyHookSignature to reject %s", tc.name)
			}
		})
	}
}
