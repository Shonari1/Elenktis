package engine

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"sync"

	"elenktis/compiler/bytecode"
	"elenktis/runtime/errors"
	"elenktis/vm/capabilities"
	"elenktis/vm/debug"
	"elenktis/vm/frames"
	"elenktis/vm/host"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
	"elenktis/vm/scheduler"
)

// VM executes verified Elenktis bytecode inside bounded memory, stack, fuel, and capability limits.
type VM struct {
	prog    *LoadedProgram
	cfg     Config
	meter   *limits.Meter
	heap    *memory.Tracker
	sched   *scheduler.Scheduler
	tracer  *debug.Tracer
	LogSink *host.LogSink
	gMu     sync.RWMutex
	globals []memory.Value
}

// New instantiates a bounded VM instance for a pre-verified LoadedProgram.
func New(prog *LoadedProgram, cfg Config) (*VM, error) {
	if prog == nil || prog.Module == nil {
		return nil, errors.New(errors.CodeArtifactCorrupted, http.StatusInternalServerError, "cannot initialize VM with nil program")
	}
	ensureRegistry(&cfg)
	meter := limits.NewMeter(cfg.Quotas)
	heap := memory.NewTracker(cfg.Quotas)
	sched := scheduler.New(cfg.Quotas)
	tracer := debug.NewTracer(cfg.DebugTrace, 4096)

	globals := make([]memory.Value, len(prog.Module.Globals))
	for i, g := range prog.Module.Globals {
		if g.ConstIdx >= 0 && int(g.ConstIdx) < len(prog.Module.Constants) {
			globals[i] = constToValue(prog.Module.Constants[g.ConstIdx])
		} else {
			globals[i] = memory.UnitVal()
		}
	}

	return &VM{
		prog:    prog,
		cfg:     cfg,
		meter:   meter,
		heap:    heap,
		sched:   sched,
		tracer:  tracer,
		LogSink: cfg.LogSink,
		globals: globals,
	}, nil
}

// Meter returns the live fuel/quota meter cleanly.
func (vm *VM) Meter() *limits.Meter { return vm.meter }

// Tracer returns the optional debug instruction tracer.
func (vm *VM) Tracer() *debug.Tracer { return vm.tracer }

// Capabilities returns the active capability registry cleanly.
func (vm *VM) Capabilities() *capabilities.Registry { return vm.cfg.Registry }

// Scheduler returns the bounded runtime concurrency/resource scheduler for this VM.
func (vm *VM) Scheduler() *scheduler.Scheduler { return vm.sched }

// Heap returns the bounded VM memory/arena quota tracker.
func (vm *VM) Heap() *memory.Tracker { return vm.heap }

// Close cancels remaining tasks and closes all open VM channels, groups, timers, and network handles.
func (vm *VM) Close() error {
	if vm == nil || vm.sched == nil {
		return nil
	}
	return vm.sched.Close()
}

// RunMain executes the module's entrypoint function and returns its result value.
func (vm *VM) RunMain(ctx context.Context) (memory.Value, error) {
	if vm.prog.Module.EntryPoint < 0 || int(vm.prog.Module.EntryPoint) >= len(vm.prog.Module.Functions) {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "module has no main entrypoint")
	}
	return vm.CallFuncID(ctx, uint32(vm.prog.Module.EntryPoint))
}

// Call invokes an exported or named function by exact name or module.name.
func (vm *VM) Call(ctx context.Context, fnName string, args ...memory.Value) (memory.Value, error) {
	for _, fn := range vm.prog.Module.Functions {
		if fn.Name == fnName || (fn.Module != "" && fn.Module+"."+fn.Name == fnName) {
			return vm.CallFuncID(ctx, fn.ID, args...)
		}
	}
	return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
		fmt.Sprintf("function %q not found in verified module", fnName))
}

// CallFuncID invokes function fnID inside a panic-isolated, bounded execution frame.
func (vm *VM) CallFuncID(ctx context.Context, fnID uint32, args ...memory.Value) (memory.Value, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if vm.cfg.Quotas.Deadline > 0 {
		if _, hasDead := ctx.Deadline(); !hasDead {
			ctx, cancel = context.WithTimeout(ctx, vm.cfg.Quotas.Deadline)
			defer cancel()
		}
	}
	cs := frames.NewCallStack(vm.meter)
	return vm.execWithStack(ctx, cs, fnID, args)
}

func (vm *VM) execWithStack(ctx context.Context, cs *frames.CallStack, fnID uint32, args []memory.Value) (res memory.Value, err error) {
	if int(fnID) >= len(vm.prog.Module.Functions) {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("function ID %d out of bounds", fnID))
	}
	ctx = scheduler.WithScheduler(ctx, vm.sched)
	targetDepth := cs.Depth()
	if _, err := cs.PushFrame(vm.prog.Module.Functions[fnID], args); err != nil {
		return memory.Value{}, err
	}

	defer func() {
		if rec := recover(); rec != nil {
			vm.sched.CancelAll()
			res = memory.Value{}
			err = vm.wrapLocation(cs, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("VM internal panic isolated cleanly: %v", rec)))
		}
		for cs.Depth() > targetDepth {
			if popped, popErr := cs.PopFrame(); popErr == nil {
				for i := len(popped.Arenas) - 1; i >= 0; i-- {
					_ = vm.heap.ExitArena(popped.Arenas[i])
				}
				for i := len(popped.Locks) - 1; i >= 0; i-- {
					vm.unlockHold(popped.Locks[i])
				}
			} else {
				break
			}
		}
	}()

	yieldInt := vm.meter.Quotas().YieldInterval
	for cs.Depth() > targetDepth {
		if err := vm.meter.CheckCancel(ctx); err != nil {
			return memory.Value{}, vm.wrapLocation(cs, err)
		}
		if err := vm.meter.ConsumeFuel(1); err != nil {
			return memory.Value{}, vm.wrapLocation(cs, err)
		}
		if yieldInt > 0 && vm.meter.FuelUsed()%yieldInt == 0 {
			runtime.Gosched()
		}

		fr := cs.Top()
		inst, decErr := bytecode.DecodeInstruction(fr.Func.Code, fr.PC)
		if decErr != nil {
			return memory.Value{}, vm.wrapLocation(cs, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, decErr.Error()))
		}
		execPC := fr.PC
		fr.PC += inst.Size
		vm.tracer.Record(fr.Func.Name, execPC, inst.Op, vm.meter.FuelUsed())

		retVal, returned, stepErr := vm.step(ctx, cs, fr, inst)
		if stepErr != nil {
			return memory.Value{}, vm.wrapLocation(cs, stepErr)
		}
		if returned {
			for i := len(fr.Defers) - 1; i >= 0; i-- {
				if _, dErr := vm.execWithStack(ctx, cs, fr.Defers[i], nil); dErr != nil {
					return memory.Value{}, dErr
				}
			}
			for i := len(fr.Arenas) - 1; i >= 0; i-- {
				_ = vm.heap.ExitArena(fr.Arenas[i])
			}
			for i := len(fr.Locks) - 1; i >= 0; i-- {
				vm.unlockHold(fr.Locks[i])
			}
			fr.Locks = nil
			if _, popErr := cs.PopFrame(); popErr != nil {
				return memory.Value{}, popErr
			}
			if cs.Depth() == targetDepth {
				return retVal, nil
			}
			if pushErr := cs.Push(retVal); pushErr != nil {
				return memory.Value{}, pushErr
			}
		}
	}
	return memory.UnitVal(), nil
}

func (vm *VM) unlockHold(h frames.LockHold) {
	switch h.Kind {
	case memory.ValLock:
		_ = vm.sched.UnlockMutex(h.HandleID)
	case memory.ValRwLock:
		if h.ReadOnly {
			_ = vm.sched.RUnlockRw(h.HandleID)
		} else {
			_ = vm.sched.UnlockRw(h.HandleID)
		}
	}
}
