package bytecode

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strconv"

	"elenktis/compiler/mir"
	"elenktis/compiler/source"
	"elenktis/compiler/types"
	"elenktis/internal/version"
)

type cgContext struct {
	mod      *Module
	diags    *source.DiagnosticBag
	constMap map[string]uint32
	capMap   map[string]uint32
	typeMap  map[string]uint32
}

type jumpPatch struct {
	offset int
	target mir.BlockID
}

type fnCodegen struct {
	cg           *cgContext
	mfn          *mir.Function
	chunk        *FuncChunk
	blockStartPC []int
	patches      []jumpPatch
	curStack     int
	maxStack     int
	lastLine     uint32
	lastCol      uint32
}

// Generate compiles verified/optimized MIR into typed versioned bytecode.
func Generate(mp *mir.Program, bag *source.DiagnosticBag) *Module {
	if bag == nil {
		bag = source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	}
	mod := &Module{
		BytecodeVersion: version.BytecodeVersion,
		EntryPoint:      -1,
	}
	if mp == nil {
		return mod
	}
	if mp.HIR != nil && len(mp.HIR.Modules) > 0 {
		mod.ModuleName = mp.HIR.Modules[0].Name
	}

	cg := &cgContext{
		mod:      mod,
		diags:    bag,
		constMap: make(map[string]uint32),
		capMap:   make(map[string]uint32),
		typeMap:  make(map[string]uint32),
	}

	for _, g := range mp.Globals {
		tag := TypeToTag(g.Type)
		cg.internType(tag, typeName(g.Type, tag))
		cIdx := int32(-1)
		if g.Init != nil {
			cIdx = int32(cg.internConstVal(*g.Init))
		}
		mod.Globals = append(mod.Globals, GlobalDef{
			ID:       uint32(g.ID),
			Module:   g.Module,
			Name:     g.Name,
			Pub:      g.Pub,
			Mutable:  g.Mutable,
			Type:     tag,
			ConstIdx: cIdx,
		})
	}

	for _, fn := range mp.Functions {
		if fn.Name == "main" && mod.EntryPoint < 0 {
			mod.EntryPoint = int32(fn.ID)
		}
		chunk := cg.generateFunction(fn)
		mod.Functions = append(mod.Functions, chunk)
	}

	if len(mp.Proxies) > 0 || len(mp.Backends) > 0 {
		mod.ProxyManifest = buildProxyManifest(mp, mod.ModuleName)
	}
	return mod
}

func typeName(t types.Type, tag TypeTag) string {
	if t != nil {
		return t.String()
	}
	return tag.String()
}

func (cg *cgContext) internType(tag TypeTag, name string) uint32 {
	key := fmt.Sprintf("%d:%s", uint8(tag), name)
	if id, ok := cg.typeMap[key]; ok {
		return id
	}
	id := uint32(len(cg.mod.Types))
	cg.mod.Types = append(cg.mod.Types, TypeEntry{Tag: tag, Name: name})
	cg.typeMap[key] = id
	return id
}

func (cg *cgContext) internCap(module, member string) uint32 {
	full := module + "." + member
	if id, ok := cg.capMap[full]; ok {
		return id
	}
	id := uint32(len(cg.mod.Capabilities))
	cg.mod.Capabilities = append(cg.mod.Capabilities, CapImport{
		ID:     id,
		Module: module,
		Member: member,
		Full:   full,
	})
	cg.capMap[full] = id
	return id
}

func (cg *cgContext) internString(s string) uint32 {
	return cg.internConst(ConstEntry{Kind: ConstString, Type: TypeString, StrVal: s})
}

func (cg *cgContext) internConstVal(cv mir.ConstVal) uint32 {
	tag := TypeToTag(cv.Type)
	var e ConstEntry
	e.Type = tag
	switch cv.Kind {
	case mir.ConstUnit:
		e.Kind = ConstUnit
	case mir.ConstBool:
		e.Kind = ConstBool
		e.BoolVal = cv.BoolVal
	case mir.ConstInt:
		e.Kind = ConstInt
		e.IntVal = cv.IntVal
	case mir.ConstUInt:
		e.Kind = ConstUInt
		e.UIntVal = cv.UIntVal
	case mir.ConstFloat:
		e.Kind = ConstFloat
		e.FloatVal = cv.FloatVal
	case mir.ConstString:
		e.Kind = ConstString
		e.StrVal = cv.StrVal
	case mir.ConstBytes:
		e.Kind = ConstBytes
		e.BytesVal = append([]byte(nil), cv.BytesVal...)
	case mir.ConstDuration:
		e.Kind = ConstDuration
		e.IntVal = cv.IntVal
	case mir.ConstNull:
		e.Kind = ConstNull
	case mir.ConstFunc:
		e.Kind = ConstFunc
		e.FuncID = uint32(cv.FuncID)
	}
	return cg.internConst(e)
}

func (cg *cgContext) internConst(e ConstEntry) uint32 {
	key := constKey(e)
	if id, ok := cg.constMap[key]; ok {
		return id
	}
	id := uint32(len(cg.mod.Constants))
	cg.mod.Constants = append(cg.mod.Constants, e)
	cg.constMap[key] = id
	return id
}

func constKey(e ConstEntry) string {
	switch e.Kind {
	case ConstUnit:
		return "U"
	case ConstNull:
		return "N:" + strconv.Itoa(int(e.Type))
	case ConstBool:
		if e.BoolVal {
			return "B:1"
		}
		return "B:0"
	case ConstInt:
		return "I:" + strconv.Itoa(int(e.Type)) + ":" + strconv.FormatInt(e.IntVal, 10)
	case ConstUInt:
		return "Q:" + strconv.Itoa(int(e.Type)) + ":" + strconv.FormatUint(e.UIntVal, 10)
	case ConstFloat:
		return "F:" + strconv.FormatUint(math.Float64bits(e.FloatVal), 16)
	case ConstDuration:
		return "D:" + strconv.FormatInt(e.IntVal, 10)
	case ConstString:
		return "S:" + e.StrVal
	case ConstBytes:
		return "BY:" + hex.EncodeToString(e.BytesVal)
	case ConstFunc:
		return "FN:" + strconv.FormatUint(uint64(e.FuncID), 10)
	default:
		return "UNK"
	}
}

func (cg *cgContext) generateFunction(fn *mir.Function) *FuncChunk {
	retTag := TypeToTag(fn.ReturnType)
	cg.internType(retTag, typeName(fn.ReturnType, retTag))

	paramTypes := make([]TypeTag, len(fn.Params))
	for i, pid := range fn.Params {
		if int(pid) < len(fn.Locals) {
			paramTypes[i] = TypeToTag(fn.Locals[pid].Type)
		}
	}
	localTypes := make([]TypeTag, len(fn.Locals))
	for i, l := range fn.Locals {
		tag := TypeToTag(l.Type)
		localTypes[i] = tag
		cg.internType(tag, typeName(l.Type, tag))
	}

	chunk := &FuncChunk{
		ID:           uint32(fn.ID),
		Module:       fn.Module,
		Name:         fn.Name,
		Pub:          fn.Pub,
		Async:        fn.Async,
		CaptureCount: uint16(fn.CaptureCount),
		ParamTypes:   paramTypes,
		ReturnType:   retTag,
		LocalTypes:   localTypes,
	}

	fg := &fnCodegen{
		cg:           cg,
		mfn:          fn,
		chunk:        chunk,
		blockStartPC: make([]int, len(fn.Blocks)),
	}
	for i, blk := range fn.Blocks {
		fg.curStack = 0
		fg.blockStartPC[i] = len(chunk.Code)
		for _, st := range blk.Stmts {
			fg.recordSpan(st.StmtSpan())
			fg.emitStmt(st, st.StmtSpan())
		}
		if blk.Term != nil {
			fg.recordSpan(blk.Term.TermSpan())
			fg.emitTerm(blk.Term)
		}
	}
	for _, p := range fg.patches {
		if int(p.target) >= 0 && int(p.target) < len(fg.blockStartPC) {
			binary.BigEndian.PutUint32(chunk.Code[p.offset:p.offset+4], uint32(fg.blockStartPC[p.target]))
		}
	}
	if fg.maxStack < 1 {
		fg.maxStack = 1
	}
	chunk.MaxStack = uint16(fg.maxStack)
	return chunk
}

func (fg *fnCodegen) recordSpan(sp source.Span) {
	if sp.Start.Line == 0 {
		return
	}
	line := uint32(sp.Start.Line)
	col := uint32(sp.Start.Column)
	if line == fg.lastLine && col == fg.lastCol && len(fg.chunk.SourceMap) > 0 {
		return
	}
	fg.lastLine = line
	fg.lastCol = col
	fg.chunk.SourceMap = append(fg.chunk.SourceMap, LineEntry{
		PC:   uint32(len(fg.chunk.Code)),
		File: sp.File,
		Line: line,
		Col:  col,
	})
}

func (fg *fnCodegen) emitInst(op Opcode, operands ...uint32) {
	fg.chunk.Code = append(fg.chunk.Code, byte(op))
	spec, ok := LookupOpcode(op)
	if !ok {
		return
	}
	for i, w := range spec.OperandWidths {
		var val uint32
		if i < len(operands) {
			val = operands[i]
		}
		switch w {
		case 1:
			fg.chunk.Code = append(fg.chunk.Code, byte(val))
		case 2:
			var b [2]byte
			binary.BigEndian.PutUint16(b[:], uint16(val))
			fg.chunk.Code = append(fg.chunk.Code, b[:]...)
		case 4:
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], val)
			fg.chunk.Code = append(fg.chunk.Code, b[:]...)
		}
	}
	pop, push := StackEffect(op, operands)
	fg.curStack -= pop
	if fg.curStack < 0 {
		fg.curStack = 0
	}
	fg.curStack += push
	if fg.curStack > fg.maxStack {
		fg.maxStack = fg.curStack
	}
}

func (fg *fnCodegen) emitJump(op Opcode, target mir.BlockID) {
	fg.emitInst(op, 0)
	fg.patches = append(fg.patches, jumpPatch{
		offset: len(fg.chunk.Code) - 4,
		target: target,
	})
}
