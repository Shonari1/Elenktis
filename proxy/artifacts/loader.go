// Package artifacts implements hardened .elrp proxy bundle loading, SHA-512
// integrity verification, secret scanning, and blueprint extraction without
// depending on compiler internals.
package artifacts

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"

	"elenktis/internal/version"
	"elenktis/proxy/blueprint"
)

// ArtifactKind identifies .elbc vs .elrp container formats.
type ArtifactKind uint8

const (
	KindELBC ArtifactKind = 1
	KindELRP ArtifactKind = 2
)

// SectionKind identifies container directory sections matching compiler/artifact/format.go.
type SectionKind uint16

const (
	SecMetadata      SectionKind = 1
	SecTypes         SectionKind = 2
	SecConstants     SectionKind = 3
	SecGlobals       SectionKind = 4
	SecCapabilities  SectionKind = 5
	SecFunctions     SectionKind = 6
	SecBytecode      SectionKind = 7
	SecDebugMap      SectionKind = 8
	SecProxyManifest SectionKind = 9
)

const flagRequired uint16 = 1 << 0

// LoadConfig bounds .elrp container loading and security verification.
type LoadConfig struct {
	MaxArtifactSize  uint64
	MaxSections      int
	MaxStringLen     int
	RequireSignature bool
	AllowUnsigned    bool
	VerifyNoSecrets  bool
}

// DefaultLoadConfig returns hardened production defaults for .elrp bundle loading.
// Publisher signatures are required by default; use DevLoadConfig only for explicit dev/inspect flows.
func DefaultLoadConfig() LoadConfig {
	return LoadConfig{
		MaxArtifactSize:  64 << 20,
		MaxSections:      32,
		MaxStringLen:     1 << 20,
		RequireSignature: true,
		AllowUnsigned:    false,
		VerifyNoSecrets:  true,
	}
}

// DevLoadConfig returns relaxed loader settings permitting unsigned .elrp bundles for local dev or inspection.
func DevLoadConfig() LoadConfig {
	cfg := DefaultLoadConfig()
	cfg.RequireSignature = false
	cfg.AllowUnsigned = true
	return cfg
}

// BundleHeader captures verified artifact headers and integrity trailers.
type BundleHeader struct {
	Kind            string `json:"kind"`
	FormatVersion   uint16 `json:"format_version"`
	BytecodeVersion uint16 `json:"bytecode_version"`
	LanguageVersion string `json:"language_version"`
	CompilerBuildID string `json:"compiler_build_id"`
	TargetVMVersion string `json:"target_vm_version"`
	DigestHex       string `json:"digest_sha512"`
	Signed          bool   `json:"signed"`
	SignatureBytes  int    `json:"signature_bytes"`
}

// CapImport describes one VM capability declared in the .elrp bundle.
type CapImport struct {
	ID     uint32 `json:"id"`
	Module string `json:"module"`
	Member string `json:"member"`
	Full   string `json:"full"`
}

// FuncInfo describes one compiled function in the .elrp function table.
type FuncInfo struct {
	ID         uint32 `json:"id"`
	Module     string `json:"module"`
	Name       string `json:"name"`
	Pub        bool   `json:"pub"`
	Async      bool   `json:"async"`
	ParamCount int    `json:"param_count"`
}

// VerifiedBundle contains an integrity-verified .elrp bundle ready for runtime inspection or startup.
type VerifiedBundle struct {
	Header       BundleHeader        `json:"header"`
	ModuleName   string              `json:"module"`
	EntryPoint   int32               `json:"entry_point"`
	Capabilities []CapImport         `json:"capabilities,omitempty"`
	Functions    []FuncInfo          `json:"functions,omitempty"`
	Manifest     *blueprint.Manifest `json:"manifest"`
	Registry     *blueprint.Registry `json:"-"`
	RawBytes     []byte              `json:"-"`
}

// ArtifactError reports structured .elrp verification failures.
type ArtifactError struct {
	Code    string
	Message string
}

func (e *ArtifactError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func artErr(code, msg string) error {
	return &ArtifactError{Code: code, Message: msg}
}

type sectionEntry struct {
	kind   SectionKind
	flags  uint16
	offset uint64
	length uint64
}

// LoadFile opens and reads an .elrp artifact with strict regular-file and size bounds
// enforced before allocating memory for the full payload.
func LoadFile(path string, cfg LoadConfig) (*VerifiedBundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, artErr("ELEN-ART-0001", fmt.Sprintf("open .elrp artifact %q: %v", path, err))
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, artErr("ELEN-ART-0001", fmt.Sprintf("stat .elrp artifact %q: %v", path, err))
	}
	if !info.Mode().IsRegular() {
		return nil, artErr("ELEN-ART-0003", "artifact path must be a regular file")
	}
	maxSize := cfg.MaxArtifactSize
	if maxSize == 0 {
		maxSize = DefaultLoadConfig().MaxArtifactSize
	}
	if maxSize > uint64(math.MaxInt64-1) {
		return nil, artErr("ELEN-ART-0003", "configured MaxArtifactSize exceeds supported limit")
	}
	if info.Size() < 0 || uint64(info.Size()) > maxSize {
		return nil, artErr("ELEN-ART-0003", "artifact size exceeds configured limit")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maxSize)+1))
	if err != nil {
		return nil, artErr("ELEN-ART-0001", fmt.Sprintf("read .elrp artifact %q: %v", path, err))
	}
	if uint64(len(raw)) > maxSize {
		return nil, artErr("ELEN-ART-0003", "artifact size exceeds configured limit")
	}
	return LoadBytes(raw, cfg)
}

// LoadBytes verifies binary headers, section layout, SHA-512 integrity, secret hygiene,
// hook bindings, and proxy blueprint invariants on raw .elrp bytes.
func LoadBytes(data []byte, cfg LoadConfig) (*VerifiedBundle, error) {
	if cfg.MaxArtifactSize > 0 && uint64(len(data)) > cfg.MaxArtifactSize {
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

	r := &reader{data: data, maxStr: maxStr}
	magic, err := r.bytes(4)
	if err != nil || string(magic) != string(version.ArtifactMagic[:]) {
		return nil, artErr("ELEN-ART-0004", "invalid artifact magic header")
	}
	kindByte, err := r.u8()
	if err != nil {
		return nil, err
	}
	if ArtifactKind(kindByte) != KindELRP {
		return nil, artErr("ELEN-ART-0004", fmt.Sprintf("expected .elrp proxy artifact (kind 2), got kind %d", kindByte))
	}
	fmtVer, err := r.u16()
	if err != nil {
		return nil, err
	}
	if fmtVer != version.ArtifactFormatVersion {
		return nil, artErr("ELEN-ART-0005", fmt.Sprintf("unsupported artifact format version %d", fmtVer))
	}
	bcVer, err := r.u16()
	if err != nil {
		return nil, err
	}
	langVer, err := r.str()
	if err != nil {
		return nil, err
	}
	if langVer != version.LanguageVersion {
		return nil, artErr("ELEN-ART-0005", fmt.Sprintf("unsupported language version %q", langVer))
	}
	buildID, err := r.str()
	if err != nil {
		return nil, err
	}
	vmVer, err := r.str()
	if err != nil {
		return nil, err
	}
	if vmVer != version.TargetVMVersion {
		return nil, artErr("ELEN-ART-0005", fmt.Sprintf("unsupported target VM version %q", vmVer))
	}
	secCnt, err := r.u16()
	if err != nil {
		return nil, err
	}
	if int(secCnt) > maxSecs {
		return nil, artErr("ELEN-ART-0006", "section count exceeds limit")
	}

	secs := make([]sectionEntry, int(secCnt))
	seen := make(map[SectionKind]bool, int(secCnt))
	for i := range secs {
		k, err := r.u16()
		if err != nil {
			return nil, err
		}
		fl, err := r.u16()
		if err != nil {
			return nil, err
		}
		off, err := r.u64()
		if err != nil {
			return nil, err
		}
		ln, err := r.u64()
		if err != nil {
			return nil, err
		}
		sk := SectionKind(k)
		if seen[sk] {
			return nil, artErr("ELEN-ART-0006", fmt.Sprintf("duplicate section kind %d", sk))
		}
		seen[sk] = true
		secs[i] = sectionEntry{kind: sk, flags: fl, offset: off, length: ln}
	}

	payloadStart := uint64(r.pos)
	payloadEnd := payloadStart
	for _, s := range secs {
		if s.offset < payloadStart {
			return nil, artErr("ELEN-ART-0007", "section overlaps header/directory")
		}
		if s.length > math.MaxUint64-s.offset {
			return nil, artErr("ELEN-ART-0007", "section offset+length overflow")
		}
		end := s.offset + s.length
		if end > uint64(len(data)) {
			return nil, artErr("ELEN-ART-0007", "section range exceeds artifact size")
		}
		if end > payloadEnd {
			payloadEnd = end
		}
	}
	if err := checkNonOverlapping(secs); err != nil {
		return nil, err
	}

	trailerOff := int(payloadEnd)
	if trailerOff+68 > len(data) {
		return nil, artErr("ELEN-ART-0008", "missing integrity digest trailer")
	}
	gotDigest := data[trailerOff : trailerOff+64]
	sigLen := binary.BigEndian.Uint32(data[trailerOff+64 : trailerOff+68])
	if uint64(trailerOff)+68+uint64(sigLen) != uint64(len(data)) {
		return nil, artErr("ELEN-ART-0008", "trailing signature length mismatch")
	}
	if (cfg.RequireSignature || !cfg.AllowUnsigned) && sigLen == 0 {
		return nil, artErr("ELEN-ART-0008", "trusted publisher signature required")
	}
	calc := sha512.Sum512(data[:trailerOff])
	if !hmac.Equal(gotDigest, calc[:]) {
		return nil, artErr("ELEN-ART-0009", "artifact SHA-512 digest mismatch")
	}

	secMap := make(map[SectionKind][]byte, len(secs))
	for _, s := range secs {
		if s.kind < SecMetadata || s.kind > SecProxyManifest {
			if s.flags&flagRequired != 0 {
				return nil, artErr("ELEN-ART-0006", fmt.Sprintf("unknown required section kind %d", s.kind))
			}
			continue
		}
		secMap[s.kind] = data[int(s.offset):int(s.offset+s.length)]
	}
	for _, req := range []SectionKind{SecMetadata, SecTypes, SecConstants, SecGlobals, SecCapabilities, SecFunctions, SecBytecode, SecProxyManifest} {
		if _, ok := secMap[req]; !ok {
			return nil, artErr("ELEN-ART-0006", "missing required .elrp section")
		}
	}

	modName, entryPt, err := parseMetadata(secMap[SecMetadata], maxStr)
	if err != nil {
		return nil, err
	}
	caps, err := parseCapabilities(secMap[SecCapabilities], maxStr)
	if err != nil {
		return nil, err
	}
	funcs, err := parseFunctions(secMap[SecFunctions], len(secMap[SecBytecode]), maxStr)
	if err != nil {
		return nil, err
	}
	if cfg.VerifyNoSecrets {
		if err := scanConstantsForSecrets(secMap[SecConstants], maxStr); err != nil {
			return nil, err
		}
		if err := scanStringForSecrets(string(secMap[SecProxyManifest]), "proxy manifest"); err != nil {
			return nil, err
		}
	}

	man, err := blueprint.ParseManifest(secMap[SecProxyManifest])
	if err != nil {
		return nil, err
	}
	reg, err := blueprint.NewRegistry(man)
	if err != nil {
		return nil, err
	}
	if err := verifyHookFuncBindings(man, funcs); err != nil {
		return nil, err
	}

	return &VerifiedBundle{
		Header: BundleHeader{
			Kind:            ".elrp",
			FormatVersion:   fmtVer,
			BytecodeVersion: bcVer,
			LanguageVersion: langVer,
			CompilerBuildID: buildID,
			TargetVMVersion: vmVer,
			DigestHex:       hex.EncodeToString(gotDigest),
			Signed:          sigLen > 0,
			SignatureBytes:  int(sigLen),
		},
		ModuleName:   modName,
		EntryPoint:   entryPt,
		Capabilities: caps,
		Functions:    funcs,
		Manifest:     man,
		Registry:     reg,
		RawBytes:     append([]byte(nil), data...),
	}, nil
}
