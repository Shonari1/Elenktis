// Package artifact implements the versioned binary .elbc and .elrp
// container serializer, hardened decoder, and integrity/secret verifier.
package artifact

import (
	"fmt"

	"elenktis/compiler/bytecode"
	"elenktis/internal/version"
)

// ArtifactKind identifies executable/module bytecode (.elbc) vs proxy bundle (.elrp).
type ArtifactKind uint8

const (
	KindUnknown ArtifactKind = 0
	KindELBC    ArtifactKind = 1
	KindELRP    ArtifactKind = 2
)

func (k ArtifactKind) String() string {
	switch k {
	case KindELBC:
		return ".elbc"
	case KindELRP:
		return ".elrp"
	default:
		return "unknown"
	}
}

// SectionKind identifies a typed section inside the artifact section directory.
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

// SectionFlags marks structural section properties.
type SectionFlags uint16

const (
	// FlagRequired instructs decoders to reject unknown sections bearing this flag.
	FlagRequired SectionFlags = 1 << 0
)

// SectionEntry describes one section in the artifact directory.
type SectionEntry struct {
	Kind   SectionKind
	Flags  SectionFlags
	Offset uint64
	Length uint64
}

// Header captures versioned artifact metadata and cryptographic trailers.
type Header struct {
	Magic           [4]byte
	Kind            ArtifactKind
	FormatVersion   uint16
	BytecodeVersion uint16
	LanguageVersion string
	CompilerBuildID string
	TargetVMVersion string
	Digest          [64]byte
	Signature       []byte
}

// EncodeConfig parameterizes artifact serialization.
type EncodeConfig struct {
	Kind            ArtifactKind
	CompilerBuildID string
	Signature       []byte
}

// DefaultEncodeConfig returns deterministic Elenktis 1.0 serialization settings.
func DefaultEncodeConfig() EncodeConfig {
	return EncodeConfig{
		CompilerBuildID: "elen-" + version.CLIVersion,
	}
}

// DecodeConfig bounds artifact decoding and enforces policy checks.
type DecodeConfig struct {
	MaxArtifactSize  uint64
	MaxSections      int
	MaxStringLen     int
	ExpectedKind     ArtifactKind
	RequireSignature bool
	VerifyNoSecrets  bool
}

// DefaultDecodeConfig returns safe hardened limits for decoding .elbc / .elrp files.
func DefaultDecodeConfig() DecodeConfig {
	return DecodeConfig{
		MaxArtifactSize: 64 << 20, // 64 MiB
		MaxSections:     32,
		MaxStringLen:    1 << 20,
		VerifyNoSecrets: true,
	}
}

// DecodedArtifact holds validated container headers, sections, and reconstructed Module.
type DecodedArtifact struct {
	Header   Header
	Sections []SectionEntry
	Module   *bytecode.Module
}

// ArtifactError reports structured section/container corruption before execution.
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

var forbiddenSecretMarkers = []string{
	"-----BEGIN PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
	"AKIA",
	"sk_live_",
	"ghp_",
	"xoxb-",
}
