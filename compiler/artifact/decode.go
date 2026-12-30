package artifact

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math"
	"sort"

	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
	"elenktis/compiler/verifier"
	"elenktis/internal/version"
)

type byteReader struct {
	data      []byte
	pos       int
	maxStrLen int
}

func (r *byteReader) rem() int { return len(r.data) - r.pos }

func (r *byteReader) readU8() (uint8, error) {
	if r.rem() < 1 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := r.data[r.pos]
	r.pos++
	return v, nil
}

func (r *byteReader) readBool() (bool, error) {
	v, err := r.readU8()
	return v != 0, err
}

func (r *byteReader) readU16() (uint16, error) {
	if r.rem() < 2 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := binary.BigEndian.Uint16(r.data[r.pos : r.pos+2])
	r.pos += 2
	return v, nil
}

func (r *byteReader) readU32() (uint32, error) {
	if r.rem() < 4 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := binary.BigEndian.Uint32(r.data[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *byteReader) readU64() (uint64, error) {
	if r.rem() < 8 {
		return 0, artErr("ELEN-ART-0002", "unexpected end of artifact")
	}
	v := binary.BigEndian.Uint64(r.data[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

func (r *byteReader) readBytes(n int) ([]byte, error) {
	if n < 0 || n > r.rem() {
		return nil, artErr("ELEN-ART-0002", "truncated byte slice in artifact")
	}
	out := make([]byte, n)
	copy(out, r.data[r.pos:r.pos+n])
	r.pos += n
	return out, nil
}

func (r *byteReader) readStr() (string, error) {
	l, err := r.readU32()
	if err != nil {
		return "", err
	}
	if uint64(l) > uint64(r.maxStrLen) || uint64(l) > uint64(r.rem()) {
		return "", artErr("ELEN-ART-0002", "string length out of bounds")
	}
	n := int(l)
	s := string(r.data[r.pos : r.pos+n])
	r.pos += n
	return s, nil
}

func (r *byteReader) readTags() ([]bytecode.TypeTag, error) {
	n, err := r.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(r.rem()) {
		return nil, artErr("ELEN-ART-0002", "tag slice out of bounds")
	}
	out := make([]bytecode.TypeTag, int(n))
	for i := range out {
		b, err := r.readU8()
		if err != nil {
			return nil, err
		}
		out[i] = bytecode.TypeTag(b)
	}
	return out, nil
}

// Decode parses and validates the binary container structure, bounds, sections, and SHA-512 digest.
func Decode(data []byte, cfg DecodeConfig) (*DecodedArtifact, error) {
	if uint64(len(data)) > cfg.MaxArtifactSize && cfg.MaxArtifactSize > 0 {
		return nil, artErr("ELEN-ART-0003", "artifact size exceeds configured limit")
	}
	if len(data) < 72 {
		return nil, artErr("ELEN-ART-0002", "artifact too short")
	}

	maxStr := cfg.MaxStringLen
	if maxStr <= 0 {
		maxStr = 1 << 20
	}
	maxSecs := cfg.MaxSections
	if maxSecs <= 0 {
		maxSecs = 32
	}

	r := &byteReader{data: data, maxStrLen: maxStr}
	magic, err := r.readBytes(4)
	if err != nil || string(magic) != string(version.ArtifactMagic[:]) {
		return nil, artErr("ELEN-ART-0004", "invalid artifact magic header")
	}
	kindByte, err := r.readU8()
	if err != nil {
		return nil, err
	}
	kind := ArtifactKind(kindByte)
	if kind != KindELBC && kind != KindELRP {
		return nil, artErr("ELEN-ART-0004", fmt.Sprintf("unknown artifact kind %d", kindByte))
	}
	if cfg.ExpectedKind != KindUnknown && kind != cfg.ExpectedKind {
		return nil, artErr("ELEN-ART-0004", fmt.Sprintf("expected %s artifact, got %s", cfg.ExpectedKind, kind))
	}

	fmtVer, err := r.readU16()
	if err != nil {
		return nil, err
	}
	if fmtVer != version.ArtifactFormatVersion {
		return nil, artErr("ELEN-ART-0005", fmt.Sprintf("unsupported artifact format version %d", fmtVer))
	}
	bcVer, err := r.readU16()
	if err != nil {
		return nil, err
	}
	langVer, err := r.readStr()
	if err != nil {
		return nil, err
	}
	if langVer != version.LanguageVersion {
		return nil, artErr("ELEN-ART-0005", fmt.Sprintf("unsupported language version %q", langVer))
	}
	buildID, err := r.readStr()
	if err != nil {
		return nil, err
	}
	vmVer, err := r.readStr()
	if err != nil {
		return nil, err
	}
	if vmVer != version.TargetVMVersion {
		return nil, artErr("ELEN-ART-0005", fmt.Sprintf("unsupported target VM version %q", vmVer))
	}
	secCount, err := r.readU16()
	if err != nil {
		return nil, err
	}
	if int(secCount) > maxSecs {
		return nil, artErr("ELEN-ART-0006", "section count exceeds limit")
	}

	secs := make([]SectionEntry, int(secCount))
	seen := make(map[SectionKind]bool, int(secCount))
	for i := range secs {
		kU16, err := r.readU16()
		if err != nil {
			return nil, err
		}
		fl, err := r.readU16()
		if err != nil {
			return nil, err
		}
		off, err := r.readU64()
		if err != nil {
			return nil, err
		}
		ln, err := r.readU64()
		if err != nil {
			return nil, err
		}
		sk := SectionKind(kU16)
		if seen[sk] {
			return nil, artErr("ELEN-ART-0006", fmt.Sprintf("duplicate section kind %d", sk))
		}
		seen[sk] = true
		secs[i] = SectionEntry{Kind: sk, Flags: SectionFlags(fl), Offset: off, Length: ln}
	}

	payloadStart := uint64(r.pos)
	payloadEnd := payloadStart
	for _, s := range secs {
		if s.Offset < payloadStart {
			return nil, artErr("ELEN-ART-0007", "section overlaps header/directory")
		}
		if s.Length > math.MaxUint64-s.Offset {
			return nil, artErr("ELEN-ART-0007", "section offset+length integer overflow")
		}
		end := s.Offset + s.Length
		if end > uint64(len(data)) {
			return nil, artErr("ELEN-ART-0007", "section range exceeds artifact size")
		}
		if end > payloadEnd {
			payloadEnd = end
		}
	}

	if err := validateSectionRanges(secs); err != nil {
		return nil, err
	}

	trailerOff := int(payloadEnd)
	if trailerOff+68 > len(data) {
		return nil, artErr("ELEN-ART-0008", "missing integrity digest trailer")
	}
	var gotDigest [64]byte
	copy(gotDigest[:], data[trailerOff:trailerOff+64])
	sigLen := binary.BigEndian.Uint32(data[trailerOff+64 : trailerOff+68])
	if uint64(trailerOff)+68+uint64(sigLen) != uint64(len(data)) {
		return nil, artErr("ELEN-ART-0008", "trailing signature length mismatch")
	}
	sig := append([]byte(nil), data[trailerOff+68:]...)
	if cfg.RequireSignature && len(sig) == 0 {
		return nil, artErr("ELEN-ART-0008", "trusted publisher signature required")
	}

	calcDigest := sha512.Sum512(data[:trailerOff])
	if !hmac.Equal(gotDigest[:], calcDigest[:]) {
		return nil, artErr("ELEN-ART-0009", "artifact SHA-512 digest mismatch")
	}

	secSlices := make(map[SectionKind][]byte, len(secs))
	for _, s := range secs {
		if !isKnownSection(s.Kind) {
			if s.Flags&FlagRequired != 0 {
				return nil, artErr("ELEN-ART-0006", fmt.Sprintf("unknown required section kind %d", s.Kind))
			}
			continue
		}
		secSlices[s.Kind] = data[int(s.Offset):int(s.Offset+s.Length)]
	}

	mod, err := reconstructModule(bcVer, kind, secSlices, maxStr)
	if err != nil {
		return nil, err
	}
	if cfg.VerifyNoSecrets {
		if err := checkNoPlaintextSecrets(mod); err != nil {
			return nil, err
		}
	}

	return &DecodedArtifact{
		Header: Header{
			Magic:           version.ArtifactMagic,
			Kind:            kind,
			FormatVersion:   fmtVer,
			BytecodeVersion: bcVer,
			LanguageVersion: langVer,
			CompilerBuildID: buildID,
			TargetVMVersion: vmVer,
			Digest:          gotDigest,
			Signature:       sig,
		},
		Sections: secs,
		Module:   mod,
	}, nil
}

// DecodeAndVerify decodes the artifact container and runs full Section 5.8 bytecode verification.
func DecodeAndVerify(data []byte, cfg DecodeConfig, verCfg verifier.Config, bag *source.DiagnosticBag) (*DecodedArtifact, error) {
	art, err := Decode(data, cfg)
	if err != nil {
		return nil, err
	}
	if !verifier.VerifyModule(art.Module, verCfg, bag) {
		return nil, artErr("ELEN-ART-0011", "decoded bytecode failed pre-execution verification")
	}
	return art, nil
}

func validateSectionRanges(secs []SectionEntry) error {
	sorted := make([]SectionEntry, len(secs))
	copy(sorted, secs)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Offset != sorted[j].Offset {
			return sorted[i].Offset < sorted[j].Offset
		}
		return sorted[i].Length < sorted[j].Length
	})
	for i := 1; i < len(sorted); i++ {
		prevEnd := sorted[i-1].Offset + sorted[i-1].Length
		if sorted[i].Offset < prevEnd {
			return artErr("ELEN-ART-0007", fmt.Sprintf("overlapping section ranges (%d and %d)", sorted[i-1].Kind, sorted[i].Kind))
		}
	}
	return nil
}

func isKnownSection(k SectionKind) bool {
	return k >= SecMetadata && k <= SecProxyManifest
}
