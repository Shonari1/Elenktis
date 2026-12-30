package verifier

import (
	"testing"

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
	"elenktis/internal/version"
)

func compileVerified(t *testing.T, src string) *bytecode.Module {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "test.elen", Content: []byte(src)},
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
	return mod
}

func hasCode(bag *source.DiagnosticBag, code string) bool {
	for _, d := range bag.Diagnostics() {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestVerifyValidProgramPasses(t *testing.T) {
	src := `module main

pub fn calc(n: Int) -> Int {
    var total = 0
    var i = 0
    while i < n {
        if i % 2 == 0 {
            total += i
        }
        i += 1
    }
    return total
}
`
	mod := compileVerified(t, src)
	bag := source.NewDiagnosticBag(32)
	if !VerifyModule(mod, DefaultConfig(), bag) {
		t.Fatalf("expected valid module to pass verifier, got: %+v", bag.Diagnostics())
	}
}

func TestVerifierRejectsSection58Failures(t *testing.T) {
	baseFn := func(code []byte) *bytecode.Module {
		return &bytecode.Module{
			BytecodeVersion: version.BytecodeVersion,
			EntryPoint:      0,
			Constants: []bytecode.ConstEntry{
				{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "hi"},
				{Kind: bytecode.ConstInt, Type: bytecode.TypeInt, IntVal: 7},
			},
			Functions: []*bytecode.FuncChunk{
				{
					ID:         0,
					Name:       "f",
					ReturnType: bytecode.TypeInt,
					LocalTypes: []bytecode.TypeTag{bytecode.TypeInt},
					MaxStack:   8,
					Code:       code,
				},
			},
		}
	}

	cases := []struct {
		name string
		mod  *bytecode.Module
		code string
	}{
		{
			name: "nil module",
			mod:  nil,
			code: "ELEN-VER-0001",
		},
		{
			name: "wrong bytecode version",
			mod:  &bytecode.Module{BytecodeVersion: 99, EntryPoint: -1},
			code: "ELEN-VER-0002",
		},
		{
			name: "jump into middle of instruction",
			// OpLoadConst (5 bytes: pc 0..4), OpJump target=2 (middle of OpLoadConst)
			mod:  baseFn([]byte{byte(bytecode.OpLoadConst), 0, 0, 0, 1, byte(bytecode.OpJump), 0, 0, 0, 2}),
			code: "ELEN-VER-0015",
		},
		{
			name: "bad constant index",
			mod:  baseFn([]byte{byte(bytecode.OpLoadConst), 0, 0, 0, 99, byte(bytecode.OpReturn)}),
			code: "ELEN-VER-0010",
		},
		{
			name: "stack underflow",
			mod:  baseFn([]byte{byte(bytecode.OpReturn)}),
			code: "ELEN-VER-0019",
		},
		{
			name: "uninitialized local read",
			mod:  baseFn([]byte{byte(bytecode.OpLoadLocal), 0, 0, byte(bytecode.OpReturn)}),
			code: "ELEN-VER-0021",
		},
		{
			name: "return type mismatch",
			mod:  baseFn([]byte{byte(bytecode.OpLoadConst), 0, 0, 0, 0, byte(bytecode.OpReturn)}),
			code: "ELEN-VER-0024",
		},
		{
			name: "invalid capability index",
			mod:  baseFn([]byte{byte(bytecode.OpHostCall), 0, 0, 0, 3, 0, byte(bytecode.OpReturn)}),
			code: "ELEN-VER-0014",
		},
		{
			name: "await while holding lock",
			mod: &bytecode.Module{
				BytecodeVersion: version.BytecodeVersion,
				EntryPoint:      0,
				Functions: []*bytecode.FuncChunk{
					{
						ID:         0,
						Name:       "async_f",
						Async:      true,
						ReturnType: bytecode.TypeInt,
						MaxStack:   8,
						Code: []byte{
							byte(bytecode.OpLoadUnit),
							byte(bytecode.OpLock),
							byte(bytecode.OpLoadUnit),
							byte(bytecode.OpAwait),
							byte(bytecode.OpReturn),
						},
					},
				},
			},
			code: "ELEN-VER-0023",
		},
		{
			name: "unbalanced arena exit",
			mod:  baseFn([]byte{byte(bytecode.OpArenaExit), 0, 0, byte(bytecode.OpLoadConst), 0, 0, 0, 1, byte(bytecode.OpReturn)}),
			code: "ELEN-VER-0018",
		},
		{
			name: "stack height merge mismatch",
			mod: baseFn([]byte{
				byte(bytecode.OpLoadTrue),                 // pc 0
				byte(bytecode.OpJumpIfFalse), 0, 0, 0, 21, // pc 1..5 -> false at 21
				byte(bytecode.OpLoadConst), 0, 0, 0, 1, // pc 6..10 -> stack=1
				byte(bytecode.OpLoadConst), 0, 0, 0, 1, // pc 11..15 -> stack=2
				byte(bytecode.OpJump), 0, 0, 0, 26, // pc 16..20 -> join 26 with stack=2
				byte(bytecode.OpLoadConst), 0, 0, 0, 1, // pc 21..25 -> stack=1, falls to 26
				byte(bytecode.OpReturn), // pc 26: stack=1 vs stack=2 -> ELEN-VER-0017!
			}),
			code: "ELEN-VER-0017",
		},
		{
			name: "stack type merge mismatch",
			mod: baseFn([]byte{
				byte(bytecode.OpLoadTrue),                 // pc 0
				byte(bytecode.OpJumpIfFalse), 0, 0, 0, 16, // pc 1..5 -> false at 16
				byte(bytecode.OpLoadConst), 0, 0, 0, 1, // pc 6..10 -> TypeInt
				byte(bytecode.OpJump), 0, 0, 0, 21, // pc 11..15 -> join 21
				byte(bytecode.OpLoadConst), 0, 0, 0, 0, // pc 16..20 -> TypeString, falls to 21
				byte(bytecode.OpPop),                   // pc 21: TypeString vs TypeInt -> ELEN-VER-0017!
				byte(bytecode.OpLoadConst), 0, 0, 0, 1, // pc 22..26
				byte(bytecode.OpReturn), // pc 27
			}),
			code: "ELEN-VER-0017",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bag := source.NewDiagnosticBag(32)
			ok := VerifyModule(tc.mod, DefaultConfig(), bag)
			if ok {
				t.Fatalf("expected failure %s, got ok=true", tc.code)
			}
			if !hasCode(bag, tc.code) {
				t.Fatalf("expected diagnostic %s, got %+v", tc.code, bag.Diagnostics())
			}
		})
	}
}

func TestVerifierRejectsInvalidClosureCalls(t *testing.T) {
	makeMod := func(callerCode []byte) *bytecode.Module {
		return &bytecode.Module{
			BytecodeVersion: version.BytecodeVersion,
			EntryPoint:      0,
			Constants: []bytecode.ConstEntry{
				{Kind: bytecode.ConstInt, Type: bytecode.TypeInt, IntVal: 42},
				{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "oops"},
			},
			Functions: []*bytecode.FuncChunk{
				{
					ID:         0,
					Name:       "caller",
					ReturnType: bytecode.TypeInt,
					MaxStack:   8,
					Code:       callerCode,
				},
				{
					ID:         1,
					Name:       "callee",
					ParamTypes: []bytecode.TypeTag{bytecode.TypeInt},
					LocalTypes: []bytecode.TypeTag{bytecode.TypeInt},
					ReturnType: bytecode.TypeInt,
					MaxStack:   4,
					Code: []byte{
						byte(bytecode.OpLoadLocal), 0, 0,
						byte(bytecode.OpReturn),
					},
				},
			},
		}
	}

	cases := []struct {
		name string
		code []byte
		want string
	}{
		{
			name: "missing closure arg",
			code: []byte{
				byte(bytecode.OpMakeClosure), 0, 0, 0, 1, 0, 0,
				byte(bytecode.OpCallClosure), 0,
				byte(bytecode.OpReturn),
			},
			want: "ELEN-VER-0013",
		},
		{
			name: "excessive closure args",
			code: []byte{
				byte(bytecode.OpMakeClosure), 0, 0, 0, 1, 0, 0,
				byte(bytecode.OpLoadConst), 0, 0, 0, 0,
				byte(bytecode.OpLoadConst), 0, 0, 0, 0,
				byte(bytecode.OpCallClosure), 2,
				byte(bytecode.OpReturn),
			},
			want: "ELEN-VER-0013",
		},
		{
			name: "wrong closure arg type",
			code: []byte{
				byte(bytecode.OpMakeClosure), 0, 0, 0, 1, 0, 0,
				byte(bytecode.OpLoadConst), 0, 0, 0, 1,
				byte(bytecode.OpCallClosure), 1,
				byte(bytecode.OpReturn),
			},
			want: "ELEN-VER-0022",
		},
		{
			name: "non-closure call target",
			code: []byte{
				byte(bytecode.OpLoadConst), 0, 0, 0, 0,
				byte(bytecode.OpCallClosure), 0,
				byte(bytecode.OpReturn),
			},
			want: "ELEN-VER-0022",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bag := source.NewDiagnosticBag(32)
			if VerifyModule(makeMod(tc.code), DefaultConfig(), bag) {
				t.Fatalf("expected failure %s, got ok=true", tc.want)
			}
			if !hasCode(bag, tc.want) {
				t.Fatalf("expected %s, got %+v", tc.want, bag.Diagnostics())
			}
		})
	}
}
