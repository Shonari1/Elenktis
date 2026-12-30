package verifier

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
)

func arenaStacksEqual(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func maxInt(a, b int) int {
	if b > a {
		return b
	}
	return a
}

func maxIntSlice(xs []int) int {
	m := 0
	for _, x := range xs {
		if x > m {
			m = x
		}
	}
	return m
}

func checkArenaExit(fn *bytecode.FuncChunk, inst bytecode.DecodedInst, st *absState, bag *source.DiagnosticBag) bool {
	lid := uint16(inst.Operands[0])
	depth := len(st.arenaStack)
	if depth == 0 {
		bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("pc %d unbalanced arena_exit", inst.PC), fn.Name))
		return false
	}
	if st.arenaStack[depth-1] != lid {
		bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("pc %d arena_exit local #%d does not match active arena #%d",
			inst.PC, lid, st.arenaStack[depth-1]), fn.Name))
		return false
	}
	for _, sa := range st.stackArena {
		if sa >= depth {
			bag.Add(verDiag("ELEN-VER-0025", fmt.Sprintf("pc %d arena-scoped value remains on stack across arena_exit", inst.PC), fn.Name))
			return false
		}
	}
	for i := range st.localArena {
		if st.localArena[i] >= depth {
			st.localArena[i] = 0
			st.init[i] = false
		}
	}
	st.arenaStack = st.arenaStack[:depth-1]
	return true
}

func checkArenaPromote(fn *bytecode.FuncChunk, inst bytecode.DecodedInst, st *absState, popped []bytecode.TypeTag, bag *source.DiagnosticBag) (int, bool) {
	lid := uint16(inst.Operands[0])
	depth := len(st.arenaStack)
	if depth == 0 {
		bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("pc %d arena_promote outside active arena", inst.PC), fn.Name))
		return 0, false
	}
	if st.arenaStack[depth-1] != lid {
		bag.Add(verDiag("ELEN-VER-0018", fmt.Sprintf("pc %d arena_promote local #%d does not match active arena #%d",
			inst.PC, lid, st.arenaStack[depth-1]), fn.Name))
		return 0, false
	}
	if len(popped) > 0 && (popped[0] == bytecode.TypeRef || popped[0] == bytecode.TypeMutRef) {
		bag.Add(verDiag("ELEN-VER-0025", fmt.Sprintf("pc %d cannot promote reference out of arena", inst.PC), fn.Name))
		return 0, false
	}
	return depth - 1, true
}

func rejectArenaEscape(fn *bytecode.FuncChunk, inst bytecode.DecodedInst, arenaLvl int, sink string, bag *source.DiagnosticBag) bool {
	if arenaLvl > 0 {
		bag.Add(verDiag("ELEN-VER-0025", fmt.Sprintf("pc %d arena-scoped value cannot escape via %s", inst.PC, sink), fn.Name))
		return false
	}
	return true
}
