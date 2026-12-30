package artifact

import (
	"math"

	"elenktis/compiler/bytecode"
)

func reconstructModule(bcVer uint16, kind ArtifactKind, secs map[SectionKind][]byte, maxStr int) (*bytecode.Module, error) {
	required := []SectionKind{SecMetadata, SecTypes, SecConstants, SecGlobals, SecCapabilities, SecFunctions, SecBytecode}
	if kind == KindELRP {
		required = append(required, SecProxyManifest)
	}
	for _, rk := range required {
		if _, ok := secs[rk]; !ok {
			return nil, artErr("ELEN-ART-0006", "missing required artifact section")
		}
	}

	mod := &bytecode.Module{BytecodeVersion: bcVer}

	mr := &byteReader{data: secs[SecMetadata], maxStrLen: maxStr}
	modName, err := mr.readStr()
	if err != nil {
		return nil, err
	}
	ep, err := mr.readU32()
	if err != nil {
		return nil, err
	}
	if mr.rem() != 0 {
		return nil, artErr("ELEN-ART-0002", "trailing bytes in metadata section")
	}
	mod.ModuleName = modName
	mod.EntryPoint = int32(ep)

	if mod.Types, err = decodeTypes(secs[SecTypes], maxStr); err != nil {
		return nil, err
	}
	if mod.Constants, err = decodeConstants(secs[SecConstants], maxStr); err != nil {
		return nil, err
	}
	if mod.Globals, err = decodeGlobals(secs[SecGlobals], maxStr); err != nil {
		return nil, err
	}
	if mod.Capabilities, err = decodeCapabilities(secs[SecCapabilities], maxStr); err != nil {
		return nil, err
	}
	if mod.Functions, err = decodeFunctions(secs[SecFunctions], secs[SecBytecode], secs[SecDebugMap], maxStr); err != nil {
		return nil, err
	}
	if raw, ok := secs[SecProxyManifest]; ok {
		mod.ProxyManifest = append([]byte(nil), raw...)
	}
	return mod, nil
}

func decodeTypes(data []byte, maxStr int) ([]bytecode.TypeEntry, error) {
	r := &byteReader{data: data, maxStrLen: maxStr}
	n, err := r.readU32()
	if err != nil || uint64(n) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "invalid type table")
	}
	out := make([]bytecode.TypeEntry, int(n))
	for i := range out {
		tag, err := r.readU8()
		if err != nil {
			return nil, err
		}
		name, err := r.readStr()
		if err != nil {
			return nil, err
		}
		out[i] = bytecode.TypeEntry{Tag: bytecode.TypeTag(tag), Name: name}
	}
	return out, nil
}

func decodeConstants(data []byte, maxStr int) ([]bytecode.ConstEntry, error) {
	r := &byteReader{data: data, maxStrLen: maxStr}
	n, err := r.readU32()
	if err != nil || uint64(n) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "invalid constant pool")
	}
	out := make([]bytecode.ConstEntry, int(n))
	for i := range out {
		k, err := r.readU8()
		if err != nil {
			return nil, err
		}
		t, err := r.readU8()
		if err != nil {
			return nil, err
		}
		c := bytecode.ConstEntry{Kind: bytecode.ConstKind(k), Type: bytecode.TypeTag(t)}
		switch c.Kind {
		case bytecode.ConstUnit, bytecode.ConstNull:
		case bytecode.ConstBool:
			if c.BoolVal, err = r.readBool(); err != nil {
				return nil, err
			}
		case bytecode.ConstInt, bytecode.ConstDuration:
			v, err := r.readU64()
			if err != nil {
				return nil, err
			}
			c.IntVal = int64(v)
		case bytecode.ConstUInt:
			if c.UIntVal, err = r.readU64(); err != nil {
				return nil, err
			}
		case bytecode.ConstFloat:
			v, err := r.readU64()
			if err != nil {
				return nil, err
			}
			c.FloatVal = math.Float64frombits(v)
		case bytecode.ConstString:
			if c.StrVal, err = r.readStr(); err != nil {
				return nil, err
			}
		case bytecode.ConstBytes:
			ln, err := r.readU32()
			if err != nil || uint64(ln) > uint64(r.rem()) {
				return nil, err
			}
			if c.BytesVal, err = r.readBytes(int(ln)); err != nil {
				return nil, err
			}
		case bytecode.ConstFunc:
			if c.FuncID, err = r.readU32(); err != nil {
				return nil, err
			}
		default:
			return nil, artErr("ELEN-ART-0002", "unknown constant pool entry kind")
		}
		out[i] = c
	}
	return out, nil
}

func decodeGlobals(data []byte, maxStr int) ([]bytecode.GlobalDef, error) {
	r := &byteReader{data: data, maxStrLen: maxStr}
	n, err := r.readU32()
	if err != nil || uint64(n) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "invalid globals table")
	}
	out := make([]bytecode.GlobalDef, int(n))
	for i := range out {
		id, err := r.readU32()
		if err != nil {
			return nil, err
		}
		mod, err := r.readStr()
		if err != nil {
			return nil, err
		}
		name, err := r.readStr()
		if err != nil {
			return nil, err
		}
		pub, err := r.readBool()
		if err != nil {
			return nil, err
		}
		mut, err := r.readBool()
		if err != nil {
			return nil, err
		}
		tag, err := r.readU8()
		if err != nil {
			return nil, err
		}
		cIdx, err := r.readU32()
		if err != nil {
			return nil, err
		}
		out[i] = bytecode.GlobalDef{
			ID:       id,
			Module:   mod,
			Name:     name,
			Pub:      pub,
			Mutable:  mut,
			Type:     bytecode.TypeTag(tag),
			ConstIdx: int32(cIdx),
		}
	}
	return out, nil
}

func decodeCapabilities(data []byte, maxStr int) ([]bytecode.CapImport, error) {
	r := &byteReader{data: data, maxStrLen: maxStr}
	n, err := r.readU32()
	if err != nil || uint64(n) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "invalid capabilities table")
	}
	out := make([]bytecode.CapImport, int(n))
	for i := range out {
		id, err := r.readU32()
		if err != nil {
			return nil, err
		}
		mod, err := r.readStr()
		if err != nil {
			return nil, err
		}
		mem, err := r.readStr()
		if err != nil {
			return nil, err
		}
		full, err := r.readStr()
		if err != nil {
			return nil, err
		}
		out[i] = bytecode.CapImport{ID: id, Module: mod, Member: mem, Full: full}
	}
	return out, nil
}

func decodeFunctions(fnSec, codeSec, dbgSec []byte, maxStr int) ([]*bytecode.FuncChunk, error) {
	r := &byteReader{data: fnSec, maxStrLen: maxStr}
	n, err := r.readU32()
	if err != nil || uint64(n) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "invalid function table")
	}
	out := make([]*bytecode.FuncChunk, int(n))
	// Guard against overlapping span amplification across function headers and debug maps.
	var totalCodeBytes uint64
	var totalDebugEntries uint64
	maxTotalCode := uint64(len(codeSec))
	maxTotalDebug := uint64(len(dbgSec))
	for i := range out {
		id, err := r.readU32()
		if err != nil {
			return nil, err
		}
		mod, err := r.readStr()
		if err != nil {
			return nil, err
		}
		name, err := r.readStr()
		if err != nil {
			return nil, err
		}
		pub, err := r.readBool()
		if err != nil {
			return nil, err
		}
		async, err := r.readBool()
		if err != nil {
			return nil, err
		}
		capCnt, err := r.readU16()
		if err != nil {
			return nil, err
		}
		params, err := r.readTags()
		if err != nil {
			return nil, err
		}
		retTag, err := r.readU8()
		if err != nil {
			return nil, err
		}
		locals, err := r.readTags()
		if err != nil {
			return nil, err
		}
		maxStack, err := r.readU16()
		if err != nil {
			return nil, err
		}
		codeOff, err := r.readU32()
		if err != nil {
			return nil, err
		}
		codeLen, err := r.readU32()
		if err != nil {
			return nil, err
		}
		if uint64(codeOff)+uint64(codeLen) > uint64(len(codeSec)) {
			return nil, artErr("ELEN-ART-0007", "function code span out of bytecode section bounds")
		}
		if uint64(codeLen) > maxTotalCode-totalCodeBytes {
			return nil, artErr("ELEN-ART-0007", "overlapping function code spans exceed bytecode section size")
		}
		totalCodeBytes += uint64(codeLen)
		codeCopy := make([]byte, int(codeLen))
		copy(codeCopy, codeSec[int(codeOff):int(codeOff)+int(codeLen)])

		dbgOff, err := r.readU32()
		if err != nil {
			return nil, err
		}
		dbgCnt, err := r.readU32()
		if err != nil {
			return nil, err
		}
		if uint64(dbgCnt) > maxTotalDebug-totalDebugEntries {
			return nil, artErr("ELEN-ART-0007", "overlapping debug map spans exceed debug section size")
		}
		totalDebugEntries += uint64(dbgCnt)
		smap, err := decodeSourceMap(dbgSec, dbgOff, dbgCnt, maxStr)
		if err != nil {
			return nil, err
		}

		out[i] = &bytecode.FuncChunk{
			ID:           id,
			Module:       mod,
			Name:         name,
			Pub:          pub,
			Async:        async,
			CaptureCount: capCnt,
			ParamTypes:   params,
			ReturnType:   bytecode.TypeTag(retTag),
			LocalTypes:   locals,
			MaxStack:     maxStack,
			Code:         codeCopy,
			SourceMap:    smap,
		}
	}
	return out, nil
}

func decodeSourceMap(dbgSec []byte, off, count uint32, maxStr int) ([]bytecode.LineEntry, error) {
	if count == 0 {
		return nil, nil
	}
	if uint64(off) > uint64(len(dbgSec)) {
		return nil, artErr("ELEN-ART-0007", "debug map offset out of bounds")
	}
	r := &byteReader{data: dbgSec[int(off):], maxStrLen: maxStr}
	if uint64(count) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "debug map count out of bounds")
	}
	out := make([]bytecode.LineEntry, int(count))
	for i := range out {
		pc, err := r.readU32()
		if err != nil {
			return nil, err
		}
		file, err := r.readStr()
		if err != nil {
			return nil, err
		}
		line, err := r.readU32()
		if err != nil {
			return nil, err
		}
		col, err := r.readU32()
		if err != nil {
			return nil, err
		}
		out[i] = bytecode.LineEntry{PC: pc, File: file, Line: line, Col: col}
	}
	return out, nil
}
