package security

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"elenktis/compiler/artifact"
	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
	"elenktis/compiler/verifier"
	"elenktis/internal/version"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/hooks"
	"elenktis/vm/capabilities"
	"elenktis/vm/engine"
)

func emitInsts(t *testing.T, fn func(emit func(bytecode.Opcode, ...uint32))) []byte {
	t.Helper()
	var code []byte
	emit := func(op bytecode.Opcode, ops ...uint32) {
		code = append(code, byte(op))
		spec, ok := bytecode.LookupOpcode(op)
		if !ok {
			t.Fatalf("unknown opcode %v", op)
		}
		for i, w := range spec.OperandWidths {
			var b [4]byte
			switch w {
			case 1:
				code = append(code, byte(ops[i]))
			case 2:
				binary.BigEndian.PutUint16(b[:2], uint16(ops[i]))
				code = append(code, b[:2]...)
			case 4:
				binary.BigEndian.PutUint32(b[:4], ops[i])
				code = append(code, b[:4]...)
			}
		}
	}
	fn(emit)
	return code
}

func TestVerifierRejectsArenaEscapesAndNonLIFOExit(t *testing.T) {
	cases := []struct {
		name string
		code []byte
		want string
	}{
		{
			name: "non-LIFO arena exit",
			code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
				emit(bytecode.OpArenaEnter, 0)
				emit(bytecode.OpArenaEnter, 1)
				emit(bytecode.OpArenaExit, 0)
				emit(bytecode.OpArenaExit, 1)
				emit(bytecode.OpReturnUnit)
			}),
			want: "ELEN-VER-0018",
		},
		{
			name: "arena value stored to global",
			code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
				emit(bytecode.OpArenaEnter, 0)
				emit(bytecode.OpNewList, 0)
				emit(bytecode.OpStoreGlobal, 0)
				emit(bytecode.OpArenaExit, 0)
				emit(bytecode.OpReturnUnit)
			}),
			want: "ELEN-VER-0025",
		},
		{
			name: "arena value returned after promotion forbidden for ref",
			code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
				emit(bytecode.OpLoadConst, 0)
				emit(bytecode.OpStoreLocal, 0)
				emit(bytecode.OpArenaEnter, 0)
				emit(bytecode.OpBorrowShared, 0)
				emit(bytecode.OpArenaPromote, 0)
				emit(bytecode.OpArenaExit, 0)
				emit(bytecode.OpReturnUnit)
			}),
			want: "ELEN-VER-0025",
		},
		{
			name: "arena promote outside arena",
			code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
				emit(bytecode.OpLoadConst, 0)
				emit(bytecode.OpArenaPromote, 0)
				emit(bytecode.OpPop)
				emit(bytecode.OpReturnUnit)
			}),
			want: "ELEN-VER-0018",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mod := &bytecode.Module{
				BytecodeVersion: version.BytecodeVersion,
				EntryPoint:      0,
				Constants:       []bytecode.ConstEntry{{Kind: bytecode.ConstInt, Type: bytecode.TypeInt, IntVal: 1}},
				Globals:         []bytecode.GlobalDef{{Name: "g", Type: bytecode.TypeAny}},
				Functions: []*bytecode.FuncChunk{{
					ID:         0,
					Name:       "arena_bad",
					ReturnType: bytecode.TypeUnit,
					LocalTypes: []bytecode.TypeTag{bytecode.TypeAny, bytecode.TypeAny},
					MaxStack:   8,
					Code:       tc.code,
				}},
			}
			bag := source.NewDiagnosticBag(32)
			if verifier.VerifyModule(mod, verifier.DefaultConfig(), bag) {
				t.Fatalf("expected verifier to reject %s", tc.name)
			}
			found := false
			for _, d := range bag.Diagnostics() {
				if d.Code == tc.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected diagnostic %s, got %+v", tc.want, bag.Diagnostics())
			}
		})
	}
}

func TestVMSandboxAdversarialIsolationAndQuotas(t *testing.T) {
	// 1. Hook sandbox denies filesystem & unrestricted network capabilities explicitly.
	pol := capabilities.HookSandboxPolicy()
	for _, capName := range []string{"filesystem.read", "fs.write", "network.http.get", "network.tcp.connect", "core.concurrency.channel"} {
		if pol.Permitted(capName) {
			t.Fatalf("HookSandboxPolicy must deny %q", capName)
		}
	}

	// 2. Hook trap & timeout fail closed and cannot share global memory across requests.
	modTrap := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		EntryPoint:      -1,
		Constants:       []bytecode.ConstEntry{{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "boom"}},
		Globals:         []bytecode.GlobalDef{{Name: "req_mem", Type: bytecode.TypeInt}},
		Functions: []*bytecode.FuncChunk{
			{
				ID:         0,
				Name:       "trap_hook",
				Pub:        true,
				ParamTypes: []bytecode.TypeTag{bytecode.TypeProxy},
				LocalTypes: []bytecode.TypeTag{bytecode.TypeProxy},
				ReturnType: bytecode.TypeAny,
				MaxStack:   4,
				Code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
					emit(bytecode.OpTrap, 0)
				}),
			},
			{
				ID:         1,
				Name:       "timeout_hook",
				Pub:        true,
				ParamTypes: []bytecode.TypeTag{bytecode.TypeProxy},
				LocalTypes: []bytecode.TypeTag{bytecode.TypeProxy},
				ReturnType: bytecode.TypeAny,
				MaxStack:   4,
				Code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
					emit(bytecode.OpJump, 0)
				}),
			},
		},
	}
	raw, err := artifact.Encode(modTrap, artifact.DefaultEncodeConfig())
	if err != nil {
		t.Fatal(err)
	}
	runner, err := hooks.NewRunner(&artifacts.VerifiedBundle{RawBytes: raw}, blueprint.ProxySpec{
		Limits: blueprint.LimitsSpec{
			MaxHookFuel:      10_000,
			RequestTimeoutNs: int64(20 * time.Millisecond),
		},
		Hooks: []blueprint.HookBinding{
			{Stage: hooks.StageBeforeForward, FuncID: 0},
			{Stage: hooks.StageAfterAuthentication, FuncID: 1},
		},
	})
	if err != nil {
		t.Fatalf("NewRunner failed: %v", err)
	}
	if err := runner.RunHook(context.Background(), hooks.StageBeforeForward, blueprint.HookBinding{Stage: hooks.StageBeforeForward, FuncID: 0}, hooks.Input{}); err == nil {
		t.Fatal("expected trapping security hook to reject request")
	}
	if err := runner.RunHook(context.Background(), hooks.StageAfterAuthentication, blueprint.HookBinding{Stage: hooks.StageAfterAuthentication, FuncID: 1}, hooks.Input{}); err == nil {
		t.Fatal("expected timing-out/looping security hook to reject request")
	}

	// 3. Cross-request memory isolation: mutating a global in VM instance 1 never leaks to instance 2.
	modIso := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		EntryPoint:      -1,
		Constants:       []bytecode.ConstEntry{{Kind: bytecode.ConstInt, Type: bytecode.TypeInt, IntVal: 999}},
		Globals:         []bytecode.GlobalDef{{Name: "secret", Type: bytecode.TypeInt, ConstIdx: -1}},
		Functions: []*bytecode.FuncChunk{{
			ID:         0,
			Name:       "read_then_write",
			Pub:        true,
			ReturnType: bytecode.TypeAny,
			MaxStack:   4,
			Code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
				emit(bytecode.OpLoadGlobal, 0)
				emit(bytecode.OpLoadConst, 0)
				emit(bytecode.OpStoreGlobal, 0)
				emit(bytecode.OpReturn)
			}),
		}},
	}
	progIso, err := engine.LoadModule(modIso, engine.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	vm1, _ := engine.New(progIso, engine.DefaultConfig())
	vm2, _ := engine.New(progIso, engine.DefaultConfig())
	defer vm1.Close()
	defer vm2.Close()
	_, _ = vm1.CallFuncID(context.Background(), 0)
	v1Second, err := vm1.CallFuncID(context.Background(), 0)
	if err != nil || v1Second.Int != 999 {
		t.Fatalf("expected vm1 second call to observe its own write 999, got %+v err=%v", v1Second, err)
	}
	v2, err := vm2.CallFuncID(context.Background(), 0)
	if err != nil || v2.Int == 999 {
		t.Fatalf("expected isolated global in second request VM (not 999), got %+v err=%v", v2, err)
	}

	// 4. Excessive task spawning rejected cleanly at MaxTasks quota.
	modSpawn := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		EntryPoint:      -1,
		Functions: []*bytecode.FuncChunk{
			{
				ID:         0,
				Name:       "noop",
				ReturnType: bytecode.TypeUnit,
				MaxStack:   2,
				Code:       emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) { emit(bytecode.OpReturnUnit) }),
			},
			{
				ID:         1,
				Name:       "spam_spawn",
				Pub:        true,
				ReturnType: bytecode.TypeUnit,
				MaxStack:   4,
				Code: emitInsts(t, func(emit func(bytecode.Opcode, ...uint32)) {
					emit(bytecode.OpMakeClosure, 0, 0)
					emit(bytecode.OpSpawn)
					emit(bytecode.OpPop)
					emit(bytecode.OpJump, 0)
				}),
			},
		},
	}
	cfg := engine.DefaultConfig()
	cfg.Quotas.MaxTasks = 2
	cfg.Quotas.MaxFuel = 500
	progSpawn, err := engine.LoadModule(modSpawn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	vmSpawn, _ := engine.New(progSpawn, cfg)
	defer vmSpawn.Close()
	if _, err := vmSpawn.CallFuncID(context.Background(), 1); err == nil || (!strings.Contains(err.Error(), "task") && !strings.Contains(err.Error(), "quota") && !strings.Contains(err.Error(), "fuel")) {
		t.Fatalf("expected spawn loop rejected at quota, got %v", err)
	}
}
