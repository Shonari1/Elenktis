package verifier

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
)

func verifyClosureCall(mod *bytecode.Module, fn *bytecode.FuncChunk, inst bytecode.DecodedInst, popped []bytecode.TypeTag, knownFuncID int, bag *source.DiagnosticBag) (bytecode.TypeTag, bool) {
	if len(popped) == 0 {
		bag.Add(verDiag("ELEN-VER-0019", fmt.Sprintf("pc %d closure call missing callee on stack", inst.PC), fn.Name))
		return bytecode.TypeAny, false
	}
	if !compatibleType(popped[0], bytecode.TypeClosure) {
		bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d closure call target must be Closure, got %s", inst.PC, popped[0]), fn.Name))
		return bytecode.TypeAny, false
	}
	if knownFuncID < 0 || knownFuncID >= len(mod.Functions) || mod.Functions[knownFuncID] == nil {
		return bytecode.TypeAny, true
	}
	callee := mod.Functions[knownFuncID]
	wantArgs := len(callee.ParamTypes) - int(callee.CaptureCount)
	gotArgs := len(popped) - 1
	if gotArgs != wantArgs {
		bag.Add(verDiag("ELEN-VER-0013", fmt.Sprintf("pc %d closure call argc %d does not match %q arity %d",
			inst.PC, gotArgs, callee.Name, wantArgs), fn.Name))
		return bytecode.TypeAny, false
	}
	for i := 0; i < gotArgs; i++ {
		wantType := callee.ParamTypes[int(callee.CaptureCount)+i]
		if !compatibleType(popped[1+i], wantType) {
			bag.Add(verDiag("ELEN-VER-0022", fmt.Sprintf("pc %d closure call arg %d type mismatch for %q: got %s, want %s",
				inst.PC, i, callee.Name, popped[1+i], wantType), fn.Name))
			return bytecode.TypeAny, false
		}
	}
	if callee.Async {
		return bytecode.TypeTask, true
	}
	return callee.ReturnType, true
}
