// Package verifier implements static pre-execution bytecode verification
// covering Section 5.8 invariants without ever panicking on malformed input.
package verifier

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
	"elenktis/internal/version"
)

// Config bounds verifier resource limits to prevent denial of service on malformed artifacts.
type Config struct {
	ExpectedBytecodeVersion uint16
	MaxFunctions            int
	MaxCodeBytes            int
	MaxStack                uint16
	MaxLocals               int
	MaxConstants            int
	MaxGlobals              int
	MaxCapabilities         int
}

// DefaultConfig returns standard Elenktis 1.0 verification limits.
func DefaultConfig() Config {
	return Config{
		ExpectedBytecodeVersion: version.BytecodeVersion,
		MaxFunctions:            65535,
		MaxCodeBytes:            1 << 20,
		MaxStack:                4096,
		MaxLocals:               4096,
		MaxConstants:            1 << 20,
		MaxGlobals:              65536,
		MaxCapabilities:         4096,
	}
}

// VerifyModule performs full structural, bounds, instruction boundary, and
// abstract stack/type/initialization verification on mod before execution.
func VerifyModule(mod *bytecode.Module, cfg Config, bag *source.DiagnosticBag) (ok bool) {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	defer func() {
		if r := recover(); r != nil {
			bag.Add(verDiag("ELEN-VER-0099", fmt.Sprintf("internal verifier panic prevented: %v", r), ""))
			ok = false
		}
	}()

	errCountBefore := countErrors(bag)
	if mod == nil {
		bag.Add(verDiag("ELEN-VER-0001", "bytecode module is nil", ""))
		return false
	}
	if mod.BytecodeVersion != cfg.ExpectedBytecodeVersion {
		bag.Add(verDiag("ELEN-VER-0002", fmt.Sprintf("unsupported bytecode version %d (expected %d)",
			mod.BytecodeVersion, cfg.ExpectedBytecodeVersion), ""))
	}

	verifyModuleTables(mod, cfg, bag)
	for _, fn := range mod.Functions {
		verifyFunctionMeta(fn, cfg, bag)
	}
	if countErrors(bag) > errCountBefore {
		return false
	}
	for _, fn := range mod.Functions {
		verifyFunctionCode(mod, fn, cfg, bag)
	}
	return countErrors(bag) == errCountBefore
}

func countErrors(bag *source.DiagnosticBag) int {
	n := 0
	for _, d := range bag.Diagnostics() {
		if d.Severity == source.SeverityError {
			n++
		}
	}
	return n
}

func verifyModuleTables(mod *bytecode.Module, cfg Config, bag *source.DiagnosticBag) {
	if len(mod.Functions) > cfg.MaxFunctions {
		bag.Add(verDiag("ELEN-VER-0003", fmt.Sprintf("function count %d exceeds limit %d", len(mod.Functions), cfg.MaxFunctions), ""))
	}
	if len(mod.Constants) > cfg.MaxConstants {
		bag.Add(verDiag("ELEN-VER-0003", fmt.Sprintf("constant count %d exceeds limit %d", len(mod.Constants), cfg.MaxConstants), ""))
	}
	if len(mod.Globals) > cfg.MaxGlobals {
		bag.Add(verDiag("ELEN-VER-0003", fmt.Sprintf("global count %d exceeds limit %d", len(mod.Globals), cfg.MaxGlobals), ""))
	}
	if len(mod.Capabilities) > cfg.MaxCapabilities {
		bag.Add(verDiag("ELEN-VER-0003", fmt.Sprintf("capability count %d exceeds limit %d", len(mod.Capabilities), cfg.MaxCapabilities), ""))
	}
	if mod.EntryPoint != -1 && (int(mod.EntryPoint) < 0 || int(mod.EntryPoint) >= len(mod.Functions)) {
		bag.Add(verDiag("ELEN-VER-0004", fmt.Sprintf("entry point %d out of range [0, %d)", mod.EntryPoint, len(mod.Functions)), ""))
	}
	for i, c := range mod.Constants {
		if c.Kind == bytecode.ConstFunc && int(c.FuncID) >= len(mod.Functions) {
			bag.Add(verDiag("ELEN-VER-0005", fmt.Sprintf("constant #%d references invalid function index %d", i, c.FuncID), ""))
		}
	}
	for i, g := range mod.Globals {
		if g.ConstIdx != -1 && (int(g.ConstIdx) < 0 || int(g.ConstIdx) >= len(mod.Constants)) {
			bag.Add(verDiag("ELEN-VER-0005", fmt.Sprintf("global #%d references invalid constant index %d", i, g.ConstIdx), g.Name))
		}
	}
	for i, capImp := range mod.Capabilities {
		if capImp.Module == "" || capImp.Member == "" {
			bag.Add(verDiag("ELEN-VER-0006", fmt.Sprintf("capability #%d missing module or member name", i), capImp.Full))
		}
	}
}

func verifyFunctionMeta(fn *bytecode.FuncChunk, cfg Config, bag *source.DiagnosticBag) {
	if fn == nil {
		bag.Add(verDiag("ELEN-VER-0007", "function chunk is nil", ""))
		return
	}
	if len(fn.Code) == 0 {
		bag.Add(verDiag("ELEN-VER-0007", fmt.Sprintf("function %q has empty bytecode", fn.Name), fn.Name))
	}
	if len(fn.Code) > cfg.MaxCodeBytes {
		bag.Add(verDiag("ELEN-VER-0007", fmt.Sprintf("function %q bytecode length %d exceeds limit %d", fn.Name, len(fn.Code), cfg.MaxCodeBytes), fn.Name))
	}
	if fn.MaxStack == 0 || fn.MaxStack > cfg.MaxStack {
		bag.Add(verDiag("ELEN-VER-0008", fmt.Sprintf("function %q max_stack %d invalid (limit %d)", fn.Name, fn.MaxStack, cfg.MaxStack), fn.Name))
	}
	if len(fn.LocalTypes) > cfg.MaxLocals {
		bag.Add(verDiag("ELEN-VER-0008", fmt.Sprintf("function %q local count %d exceeds limit %d", fn.Name, len(fn.LocalTypes), cfg.MaxLocals), fn.Name))
	}
	if len(fn.ParamTypes) > len(fn.LocalTypes) {
		bag.Add(verDiag("ELEN-VER-0008", fmt.Sprintf("function %q param count %d exceeds local slots %d", fn.Name, len(fn.ParamTypes), len(fn.LocalTypes)), fn.Name))
	}
	if int(fn.CaptureCount) > len(fn.ParamTypes) {
		bag.Add(verDiag("ELEN-VER-0008", fmt.Sprintf("function %q capture count %d exceeds param count %d", fn.Name, fn.CaptureCount, len(fn.ParamTypes)), fn.Name))
	}
}

func verDiag(code, msg, file string) source.Diagnostic {
	return source.NewDiagnostic(code, source.SeverityError, msg, source.Span{File: file})
}
