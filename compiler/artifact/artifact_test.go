package artifact

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"math"
	"strings"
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
	"elenktis/compiler/verifier"
	"elenktis/internal/version"
)

func compileArtifact(t *testing.T, src string) ([]byte, *bytecode.Module) {
	t.Helper()
	bag := source.NewDiagnosticBag(64)
	units, err := resolver.LoadInputs([]resolver.SourceInput{
		{Path: "main.elen", Content: []byte(src)},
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
	data, err := Encode(mod, DefaultEncodeConfig())
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return data, mod
}

func resignArtifact(raw []byte) []byte {
	out := append([]byte(nil), raw...)
	trailerOff := len(out) - 68
	sum := sha512.Sum512(out[:trailerOff])
	copy(out[trailerOff:trailerOff+64], sum[:])
	return out
}

func TestArtifactRoundtripDeterminismAndVerification(t *testing.T) {
	src := `module main

pub fn main() -> Int {
    let x = 21 * 2
    return x
}
`
	b1, _ := compileArtifact(t, src)
	b2, _ := compileArtifact(t, src)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("artifact serialization is not deterministic")
	}

	bag := source.NewDiagnosticBag(32)
	art, err := DecodeAndVerify(b1, DefaultDecodeConfig(), verifier.DefaultConfig(), bag)
	if err != nil {
		t.Fatalf("DecodeAndVerify failed: %v (%+v)", err, bag.Diagnostics())
	}
	if art.Header.Kind != KindELBC || art.Header.FormatVersion != version.ArtifactFormatVersion {
		t.Fatalf("unexpected header: %+v", art.Header)
	}
	if len(art.Module.Functions) != 1 || art.Module.Functions[0].Name != "main" {
		t.Fatalf("unexpected decoded functions: %+v", art.Module.Functions)
	}
}

func TestArtifactRejectsMalformedContainers(t *testing.T) {
	valid, _ := compileArtifact(t, `module main
pub fn main() -> Int { return 7 }
`)

	t.Run("bad magic", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		bad[0] = 'X'
		if _, err := Decode(bad, DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0004") {
			t.Fatalf("expected ELEN-ART-0004, got %v", err)
		}
	})

	t.Run("bad format version", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		binary.BigEndian.PutUint16(bad[5:7], 99)
		if _, err := Decode(resignArtifact(bad), DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0005") {
			t.Fatalf("expected ELEN-ART-0005, got %v", err)
		}
	})

	t.Run("sha512 bit flip", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		bad[len(bad)-60] ^= 0xFF
		if _, err := Decode(bad, DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0009") {
			t.Fatalf("expected ELEN-ART-0009, got %v", err)
		}
	})

	t.Run("duplicate sections", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		// Jump past header strings to section directory start
		dirOff := findDirOffset(t, bad)
		// Overwrite section[1].Kind with section[0].Kind
		binary.BigEndian.PutUint16(bad[dirOff+20:dirOff+22], binary.BigEndian.Uint16(bad[dirOff:dirOff+2]))
		if _, err := Decode(resignArtifact(bad), DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0006") {
			t.Fatalf("expected ELEN-ART-0006, got %v", err)
		}
	})

	t.Run("overlapping sections", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		dirOff := findDirOffset(t, bad)
		s0Off := binary.BigEndian.Uint64(bad[dirOff+4 : dirOff+12])
		binary.BigEndian.PutUint64(bad[dirOff+24:dirOff+32], s0Off)
		if _, err := Decode(resignArtifact(bad), DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0007") {
			t.Fatalf("expected ELEN-ART-0007, got %v", err)
		}
	})

	t.Run("integer overflow section offset+length", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		dirOff := findDirOffset(t, bad)
		binary.BigEndian.PutUint64(bad[dirOff+12:dirOff+20], math.MaxUint64)
		if _, err := Decode(resignArtifact(bad), DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0007") {
			t.Fatalf("expected ELEN-ART-0007, got %v", err)
		}
	})

	t.Run("unknown required section", func(t *testing.T) {
		bad := append([]byte(nil), valid...)
		dirOff := findDirOffset(t, bad)
		// Replace DebugMap (kind 8) with unknown kind 999 marked FlagRequired (1)
		// SecDebugMap is index 7.
		off := dirOff + 7*20
		binary.BigEndian.PutUint16(bad[off:off+2], 999)
		binary.BigEndian.PutUint16(bad[off+2:off+4], uint16(FlagRequired))
		if _, err := Decode(resignArtifact(bad), DefaultDecodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0006") {
			t.Fatalf("expected ELEN-ART-0006, got %v", err)
		}
	})

	t.Run("plaintext secret rejection", func(t *testing.T) {
		mod := &bytecode.Module{
			BytecodeVersion: version.BytecodeVersion,
			EntryPoint:      -1,
			Constants:       []bytecode.ConstEntry{{Kind: bytecode.ConstString, Type: bytecode.TypeString, StrVal: "sk_live_secret123"}},
		}
		if _, err := Encode(mod, DefaultEncodeConfig()); err == nil || !strings.Contains(err.Error(), "ELEN-ART-0010") {
			t.Fatalf("expected ELEN-ART-0010 on secret constant, got %v", err)
		}
	})

	t.Run("valid container with invalid bytecode rejected by DecodeAndVerify", func(t *testing.T) {
		badMod := &bytecode.Module{
			BytecodeVersion: version.BytecodeVersion,
			EntryPoint:      0,
			Functions: []*bytecode.FuncChunk{{
				ID:         0,
				Name:       "bad",
				ReturnType: bytecode.TypeInt,
				MaxStack:   4,
				Code:       []byte{byte(bytecode.OpReturn)}, // underflow!
			}},
		}
		raw, err := Encode(badMod, DefaultEncodeConfig())
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		bag := source.NewDiagnosticBag(16)
		if _, err := DecodeAndVerify(raw, DefaultDecodeConfig(), verifier.DefaultConfig(), bag); err == nil {
			t.Fatalf("expected DecodeAndVerify to reject malformed bytecode")
		}
	})
}

func findDirOffset(t *testing.T, data []byte) int {
	t.Helper()
	r := &byteReader{data: data[9:], maxStrLen: 4096}
	for i := 0; i < 3; i++ {
		if _, err := r.readStr(); err != nil {
			t.Fatalf("findDirOffset string %d: %v", i, err)
		}
	}
	return 9 + r.pos + 2
}

func FuzzArtifactDecode(f *testing.F) {
	mod := &bytecode.Module{
		BytecodeVersion: version.BytecodeVersion,
		ModuleName:      "fuzz",
		EntryPoint:      0,
		Functions: []*bytecode.FuncChunk{{
			ID:         0,
			Name:       "main",
			ReturnType: bytecode.TypeUnit,
			MaxStack:   2,
			Code:       []byte{byte(bytecode.OpReturnUnit)},
		}},
	}
	seed, err := Encode(mod, DefaultEncodeConfig())
	if err == nil {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		bag := source.NewDiagnosticBag(8)
		_, _ = DecodeAndVerify(data, DefaultDecodeConfig(), verifier.DefaultConfig(), bag)
	})
}
