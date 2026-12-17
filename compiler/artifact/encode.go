package artifact

import (
	"crypto/sha512"
	"encoding/binary"
	"math"
	"strings"

	"elenktis/compiler/bytecode"
	"elenktis/internal/version"
)

// Encode deterministically serializes a compiled bytecode.Module into a binary
// .elbc or .elrp artifact with section directory and trailing SHA-512 digest.
func Encode(mod *bytecode.Module, cfg EncodeConfig) ([]byte, error) {
	if mod == nil {
		return nil, artErr("ELEN-ART-0001", "cannot serialize nil bytecode module")
	}
	if err := checkNoPlaintextSecrets(mod); err != nil {
		return nil, err
	}

	kind := cfg.Kind
	if kind == KindUnknown {
		if len(mod.ProxyManifest) > 0 {
			kind = KindELRP
		} else {
			kind = KindELBC
		}
	}
	buildID := cfg.CompilerBuildID
	if buildID == "" {
		buildID = "elen-" + version.CLIVersion
	}

	type rawSec struct {
		kind  SectionKind
		flags SectionFlags
		data  []byte
	}
	var secs []rawSec
	secs = append(secs,
		rawSec{SecMetadata, FlagRequired, encodeMetadata(mod)},
		rawSec{SecTypes, FlagRequired, encodeTypes(mod.Types)},
		rawSec{SecConstants, FlagRequired, encodeConstants(mod.Constants)},
		rawSec{SecGlobals, FlagRequired, encodeGlobals(mod.Globals)},
		rawSec{SecCapabilities, FlagRequired, encodeCapabilities(mod.Capabilities)},
	)
	fnData, codeData, dbgData := encodeFunctions(mod.Functions)
	secs = append(secs,
		rawSec{SecFunctions, FlagRequired, fnData},
		rawSec{SecBytecode, FlagRequired, codeData},
		rawSec{SecDebugMap, 0, dbgData},
	)
	if kind == KindELRP && len(mod.ProxyManifest) == 0 {
		return nil, artErr("ELEN-ART-0001", "proxy artifact (.elrp) requires a non-empty proxy manifest")
	}
	if len(mod.ProxyManifest) > 0 || kind == KindELRP {
		manifest := append([]byte(nil), mod.ProxyManifest...)
		secs = append(secs, rawSec{SecProxyManifest, FlagRequired, manifest})
	}

	var hdr []byte
	hdr = append(hdr, version.ArtifactMagic[:]...)
	hdr = append(hdr, byte(kind))
	hdr = binary.BigEndian.AppendUint16(hdr, version.ArtifactFormatVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, mod.BytecodeVersion)
	hdr = appendStr(hdr, version.LanguageVersion)
	hdr = appendStr(hdr, buildID)
	hdr = appendStr(hdr, version.TargetVMVersion)
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(secs)))

	dirSize := len(secs) * 20
	curOffset := uint64(len(hdr) + dirSize)

	out := make([]byte, 0, int(curOffset)+256)
	out = append(out, hdr...)
	for _, s := range secs {
		out = binary.BigEndian.AppendUint16(out, uint16(s.kind))
		out = binary.BigEndian.AppendUint16(out, uint16(s.flags))
		out = binary.BigEndian.AppendUint64(out, curOffset)
		out = binary.BigEndian.AppendUint64(out, uint64(len(s.data)))
		curOffset += uint64(len(s.data))
	}
	for _, s := range secs {
		out = append(out, s.data...)
	}

	digest := sha512.Sum512(out)
	out = append(out, digest[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(cfg.Signature)))
	out = append(out, cfg.Signature...)
	return out, nil
}

func checkNoPlaintextSecrets(mod *bytecode.Module) error {
	for _, c := range mod.Constants {
		if c.Kind == bytecode.ConstString {
			for _, m := range forbiddenSecretMarkers {
				if strings.Contains(c.StrVal, m) {
					return artErr("ELEN-ART-0010", "artifact constant pool contains forbidden plaintext secret marker")
				}
			}
		}
	}
	man := string(mod.ProxyManifest)
	for _, m := range forbiddenSecretMarkers {
		if strings.Contains(man, m) {
			return artErr("ELEN-ART-0010", "artifact proxy manifest contains forbidden plaintext secret marker")
		}
	}
	return nil
}

func encodeMetadata(mod *bytecode.Module) []byte {
	var b []byte
	b = appendStr(b, mod.ModuleName)
	b = binary.BigEndian.AppendUint32(b, uint32(mod.EntryPoint))
	return b
}

func encodeTypes(ts []bytecode.TypeEntry) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(ts)))
	for _, t := range ts {
		b = append(b, byte(t.Tag))
		b = appendStr(b, t.Name)
	}
	return b
}

func encodeConstants(cs []bytecode.ConstEntry) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(cs)))
	for _, c := range cs {
		b = append(b, byte(c.Kind), byte(c.Type))
		switch c.Kind {
		case bytecode.ConstBool:
			if c.BoolVal {
				b = append(b, 1)
			} else {
				b = append(b, 0)
			}
		case bytecode.ConstInt, bytecode.ConstDuration:
			b = binary.BigEndian.AppendUint64(b, uint64(c.IntVal))
		case bytecode.ConstUInt:
			b = binary.BigEndian.AppendUint64(b, c.UIntVal)
		case bytecode.ConstFloat:
			b = binary.BigEndian.AppendUint64(b, math.Float64bits(c.FloatVal))
		case bytecode.ConstString:
			b = appendStr(b, c.StrVal)
		case bytecode.ConstBytes:
			b = binary.BigEndian.AppendUint32(b, uint32(len(c.BytesVal)))
			b = append(b, c.BytesVal...)
		case bytecode.ConstFunc:
			b = binary.BigEndian.AppendUint32(b, c.FuncID)
		}
	}
	return b
}

func encodeGlobals(gs []bytecode.GlobalDef) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(gs)))
	for _, g := range gs {
		b = binary.BigEndian.AppendUint32(b, g.ID)
		b = appendStr(b, g.Module)
		b = appendStr(b, g.Name)
		b = appendBool(b, g.Pub)
		b = appendBool(b, g.Mutable)
		b = append(b, byte(g.Type))
		b = binary.BigEndian.AppendUint32(b, uint32(g.ConstIdx))
	}
	return b
}

func encodeCapabilities(caps []bytecode.CapImport) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(caps)))
	for _, c := range caps {
		b = binary.BigEndian.AppendUint32(b, c.ID)
		b = appendStr(b, c.Module)
		b = appendStr(b, c.Member)
		b = appendStr(b, c.Full)
	}
	return b
}

func encodeFunctions(fns []*bytecode.FuncChunk) (fnTable []byte, codeBuf []byte, dbgBuf []byte) {
	fnTable = binary.BigEndian.AppendUint32(fnTable, uint32(len(fns)))
	for _, fn := range fns {
		fnTable = binary.BigEndian.AppendUint32(fnTable, fn.ID)
		fnTable = appendStr(fnTable, fn.Module)
		fnTable = appendStr(fnTable, fn.Name)
		fnTable = appendBool(fnTable, fn.Pub)
		fnTable = appendBool(fnTable, fn.Async)
		fnTable = binary.BigEndian.AppendUint16(fnTable, fn.CaptureCount)
		fnTable = appendTags(fnTable, fn.ParamTypes)
		fnTable = append(fnTable, byte(fn.ReturnType))
		fnTable = appendTags(fnTable, fn.LocalTypes)
		fnTable = binary.BigEndian.AppendUint16(fnTable, fn.MaxStack)

		codeOff := uint32(len(codeBuf))
		codeLen := uint32(len(fn.Code))
		codeBuf = append(codeBuf, fn.Code...)
		fnTable = binary.BigEndian.AppendUint32(fnTable, codeOff)
		fnTable = binary.BigEndian.AppendUint32(fnTable, codeLen)

		dbgOff := uint32(len(dbgBuf))
		dbgCount := uint32(len(fn.SourceMap))
		for _, le := range fn.SourceMap {
			dbgBuf = binary.BigEndian.AppendUint32(dbgBuf, le.PC)
			dbgBuf = appendStr(dbgBuf, le.File)
			dbgBuf = binary.BigEndian.AppendUint32(dbgBuf, le.Line)
			dbgBuf = binary.BigEndian.AppendUint32(dbgBuf, le.Col)
		}
		fnTable = binary.BigEndian.AppendUint32(fnTable, dbgOff)
		fnTable = binary.BigEndian.AppendUint32(fnTable, dbgCount)
	}
	return fnTable, codeBuf, dbgBuf
}

func appendStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func appendBool(b []byte, v bool) []byte {
	if v {
		return append(b, 1)
	}
	return append(b, 0)
}

func appendTags(b []byte, tags []bytecode.TypeTag) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(tags)))
	for _, t := range tags {
		b = append(b, byte(t))
	}
	return b
}
