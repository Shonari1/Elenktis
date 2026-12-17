// Package version defines authoritative version constants for the Elenktis
// language, compiler, bytecode VM, artifact format, and CLI.
package version

import "runtime"

const (
	// SpecVersion is the normative Elenktis specification version.
	SpecVersion = "1.0.0"

	// LanguageVersion is the Elenktis source language version declared in elen.toml.
	LanguageVersion = "1.0"

	// CLIVersion is the version of the elen CLI binary.
	CLIVersion = "1.0.0"

	// BytecodeVersion is the frozen bytecode instruction set version.
	BytecodeVersion uint16 = 1

	// ArtifactFormatVersion is the binary container format version for .elbc and .elrp.
	ArtifactFormatVersion uint16 = 1

	// TargetVMVersion is the VM ABI version targeted by compiled artifacts.
	TargetVMVersion = "1.0"

	// SignatureProfileVersion is the versioned post-quantum Elenktis RFC 9421 signature profile.
	SignatureProfileVersion = "elenktis-rfc9421-pq-v1"
)

// ArtifactMagic identifies valid .elbc and .elrp binary artifacts.
var ArtifactMagic = [4]byte{'E', 'L', 'A', 'R'}

// Info holds structured version and build metadata.
type Info struct {
	SpecVersion             string `json:"spec_version"`
	LanguageVersion         string `json:"language_version"`
	CLIVersion              string `json:"cli_version"`
	BytecodeVersion         uint16 `json:"bytecode_version"`
	ArtifactFormatVersion   uint16 `json:"artifact_format_version"`
	TargetVMVersion         string `json:"target_vm_version"`
	SignatureProfileVersion string `json:"signature_profile_version"`
	GoVersion               string `json:"go_version"`
	OS                      string `json:"os"`
	Arch                    string `json:"arch"`
}

// Current returns the active Elenktis version metadata.
func Current() Info {
	return Info{
		SpecVersion:             SpecVersion,
		LanguageVersion:         LanguageVersion,
		CLIVersion:              CLIVersion,
		BytecodeVersion:         BytecodeVersion,
		ArtifactFormatVersion:   ArtifactFormatVersion,
		TargetVMVersion:         TargetVMVersion,
		SignatureProfileVersion: SignatureProfileVersion,
		GoVersion:               runtime.Version(),
		OS:                      runtime.GOOS,
		Arch:                    runtime.GOARCH,
	}
}
