package testrunner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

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
	"elenktis/vm/engine"
	"elenktis/vm/host"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

// DefaultTestTimeout bounds execution duration per individual Elenktis test case.
const DefaultTestTimeout = 5 * time.Second

// Config configures test discovery, filtering, and VM sandboxing.
type Config struct {
	Filter  string
	Timeout time.Duration
	Quotas  limits.Quotas
}

// DefaultConfig returns bounded defaults for running Elenktis tests.
func DefaultConfig() Config {
	return Config{
		Timeout: DefaultTestTimeout,
		Quotas:  limits.DefaultQuotas(),
	}
}

// TestCaseResult records execution outcomes and telemetry for one test_* function.
type TestCaseResult struct {
	Module     string           `json:"module"`
	Name       string           `json:"name"`
	FullName   string           `json:"full_name"`
	Passed     bool             `json:"passed"`
	Error      string           `json:"error,omitempty"`
	DurationMs int64            `json:"duration_ms"`
	FuelUsed   uint64           `json:"fuel_used"`
	Logs       []host.LogRecord `json:"logs,omitempty"`
}

// Report summarizes a complete Elenktis test run.
type Report struct {
	Total       int                 `json:"total"`
	Passed      int                 `json:"passed"`
	Failed      int                 `json:"failed"`
	DurationMs  int64               `json:"duration_ms"`
	Results     []TestCaseResult    `json:"results"`
	Diagnostics []source.Diagnostic `json:"diagnostics,omitempty"`
}

// RunDirectory compiles all .elen files (including *_test.elen) under rootDir and runs matching tests.
func RunDirectory(rootDir string, cfg Config) (*Report, error) {
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, err := resolver.LoadDirectory(rootDir, token.DefaultSourceLimits(), resolver.DefaultMaxProjectFiles, bag)
	if err != nil {
		return &Report{Diagnostics: bag.Diagnostics()}, err
	}
	if bag.HasErrors() {
		return &Report{Diagnostics: bag.Diagnostics()}, fmt.Errorf("failed to parse test sources")
	}
	return compileAndRun(units, bag, cfg)
}

// RunInputs compiles in-memory .elen sources and executes matching test_* functions.
func RunInputs(inputs []resolver.SourceInput, cfg Config) (*Report, error) {
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	units, err := resolver.LoadInputs(inputs, token.DefaultSourceLimits(), bag)
	if err != nil {
		return &Report{Diagnostics: bag.Diagnostics()}, err
	}
	if bag.HasErrors() {
		return &Report{Diagnostics: bag.Diagnostics()}, fmt.Errorf("failed to parse test inputs")
	}
	return compileAndRun(units, bag, cfg)
}

func compileAndRun(units []*resolver.ModuleUnit, bag *source.DiagnosticBag, cfg Config) (*Report, error) {
	resolved := resolver.Resolve(units, bag)
	semantic.Validate(resolved, bag)
	typed := types.Check(resolved, types.DefaultConfig(), bag)
	own := ownership.Check(typed, bag)
	hp := hir.Lower(own, bag)
	mp := mir.Lower(hp, bag)
	opt, _ := optimize.Optimize(mp, optimize.DefaultConfig(), bag)
	mod := bytecode.Generate(opt, bag)
	verified := verifier.VerifyModule(mod, verifier.DefaultConfig(), bag)
	if !verified || bag.HasErrors() {
		return &Report{Diagnostics: bag.Diagnostics()}, fmt.Errorf("test compilation failed (%d diagnostic(s))", len(bag.Diagnostics()))
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTestTimeout
	}
	if cfg.Quotas.MaxFuel == 0 {
		cfg.Quotas = limits.DefaultQuotas()
	}

	baseCfg := engine.DefaultConfig()
	baseCfg.Quotas = cfg.Quotas
	prog, err := engine.LoadModule(mod, baseCfg)
	if err != nil {
		return &Report{Diagnostics: bag.Diagnostics()}, err
	}

	tests := discoverTests(mod, cfg.Filter)
	startSuite := time.Now()
	report := &Report{
		Results:     make([]TestCaseResult, 0, len(tests)),
		Diagnostics: bag.Diagnostics(),
	}

	for _, fn := range tests {
		res := executeTestCase(prog, fn, cfg)
		report.Results = append(report.Results, res)
		report.Total++
		if res.Passed {
			report.Passed++
		} else {
			report.Failed++
		}
	}
	report.DurationMs = time.Since(startSuite).Milliseconds()
	return report, nil
}

func discoverTests(mod *bytecode.Module, filter string) []*bytecode.FuncChunk {
	var out []*bytecode.FuncChunk
	for _, fn := range mod.Functions {
		if !strings.HasPrefix(fn.Name, "test_") {
			continue
		}
		if len(fn.ParamTypes) != 0 {
			continue
		}
		fullName := fn.Name
		if fn.Module != "" {
			fullName = fn.Module + "." + fn.Name
		}
		if filter != "" && !strings.Contains(fullName, filter) && !strings.Contains(fn.Name, filter) {
			continue
		}
		out = append(out, fn)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func executeTestCase(prog *engine.LoadedProgram, fn *bytecode.FuncChunk, cfg Config) TestCaseResult {
	fullName := fn.Name
	if fn.Module != "" {
		fullName = fn.Module + "." + fn.Name
	}

	vmCfg := engine.DefaultConfig()
	vmCfg.Quotas = cfg.Quotas
	vm, err := engine.New(prog, vmCfg)
	if err != nil {
		return TestCaseResult{
			Module:   fn.Module,
			Name:     fn.Name,
			FullName: fullName,
			Passed:   false,
			Error:    err.Error(),
		}
	}
	defer func() { _ = vm.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	start := time.Now()
	val, callErr := vm.CallFuncID(ctx, fn.ID)
	durMs := time.Since(start).Milliseconds()

	tc := TestCaseResult{
		Module:     fn.Module,
		Name:       fn.Name,
		FullName:   fullName,
		Passed:     true,
		DurationMs: durMs,
		FuelUsed:   vm.Meter().FuelUsed(),
		Logs:       vm.LogSink.Snapshot(),
	}

	if callErr != nil {
		tc.Passed = false
		tc.Error = callErr.Error()
		return tc
	}
	if val.Kind == memory.ValResult && !val.IsOk {
		tc.Passed = false
		tc.Error = "test returned error result: " + memory.Format(val)
		return tc
	}
	return tc
}
