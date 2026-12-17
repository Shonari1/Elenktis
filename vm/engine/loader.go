// Package engine implements verified Elenktis 1.0 artifact loading and
// stack-frame bytecode interpretation with fuel, quotas, cancellation, and panic isolation.
package engine

import (
	"io"
	"net/http"

	"elenktis/compiler/artifact"
	"elenktis/compiler/bytecode"
	"elenktis/compiler/source"
	"elenktis/compiler/verifier"
	"elenktis/runtime/errors"
	"elenktis/stdlib/network"
	"elenktis/vm/capabilities"
	"elenktis/vm/host"
	"elenktis/vm/limits"
)

// Config parameterizes VM verification, quotas, capabilities, networking, and logging.
type Config struct {
	Quotas      limits.Quotas
	ArtifactCfg artifact.DecodeConfig
	VerifierCfg verifier.Config
	Policy      *capabilities.Policy
	Registry    *capabilities.Registry
	Network     network.Config
	LogSink     *host.LogSink
	DebugTrace  bool
	LogWriter   io.Writer
}

// DefaultConfig creates a full standard VM configuration with standard safe capabilities.
func DefaultConfig() Config {
	sink := &host.LogSink{}
	reg := capabilities.NewRegistry()
	host.RegisterStandard(reg, sink)
	return Config{
		Quotas:      limits.DefaultQuotas(),
		ArtifactCfg: artifact.DefaultDecodeConfig(),
		VerifierCfg: verifier.DefaultConfig(),
		Policy:      capabilities.StandardPolicy(),
		Registry:    reg,
		Network:     network.DefaultConfig(),
		LogSink:     sink,
	}
}

// WithNetwork configures custom network bounds/SSRF rules and updates the host capability bindings.
func (c Config) WithNetwork(netCfg network.Config) Config {
	c.Network = netCfg
	if c.LogSink == nil {
		c.LogSink = &host.LogSink{Writer: c.LogWriter}
	}
	c.Registry = capabilities.NewRegistry()
	host.RegisterStandardWithNetwork(c.Registry, c.LogSink, netCfg)
	return c
}

// HookSandboxConfig creates a tightly bounded VM configuration for proxy hook execution.
func HookSandboxConfig() Config {
	sink := &host.LogSink{}
	reg := capabilities.NewRegistry()
	host.RegisterStandard(reg, sink)
	return Config{
		Quotas:      limits.HookSandboxQuotas(),
		ArtifactCfg: artifact.DefaultDecodeConfig(),
		VerifierCfg: verifier.DefaultConfig(),
		Policy:      capabilities.HookSandboxPolicy(),
		Registry:    reg,
		Network:     network.DefaultConfig(),
		LogSink:     sink,
	}
}

// LoadedProgram represents a cryptographically, structurally, and statically verified module ready for VM execution.
type LoadedProgram struct {
	Artifact *artifact.DecodedArtifact
	Module   *bytecode.Module
}

// LoadArtifact decodes, verifies digest/sections, runs Section 5.8 bytecode verification,
// and validates host capabilities against cfg.Policy before execution.
func LoadArtifact(data []byte, cfg Config) (*LoadedProgram, error) {
	ensureRegistry(&cfg)
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	art, err := artifact.DecodeAndVerify(data, cfg.ArtifactCfg, cfg.VerifierCfg, bag)
	if err != nil {
		return nil, errors.New(errors.CodeArtifactCorrupted, http.StatusInternalServerError,
			"failed to load or verify compiled artifact").WithCause(err)
	}
	if err := cfg.Registry.VerifyModuleCapabilities(art.Module, cfg.Policy); err != nil {
		return nil, err
	}
	return &LoadedProgram{
		Artifact: art,
		Module:   art.Module,
	}, nil
}

// LoadModule runs full Section 5.8 bytecode verification and capability checks on an in-memory Module.
func LoadModule(mod *bytecode.Module, cfg Config) (*LoadedProgram, error) {
	ensureRegistry(&cfg)
	bag := source.NewDiagnosticBag(source.DefaultMaxDiagnostics)
	if !verifier.VerifyModule(mod, cfg.VerifierCfg, bag) {
		return nil, errors.New(errors.CodeArtifactCorrupted, http.StatusInternalServerError,
			"bytecode failed pre-execution verification")
	}
	if err := cfg.Registry.VerifyModuleCapabilities(mod, cfg.Policy); err != nil {
		return nil, err
	}
	return &LoadedProgram{
		Module: mod,
	}, nil
}

func ensureRegistry(cfg *Config) {
	if cfg.Policy == nil {
		cfg.Policy = capabilities.NewPolicy() // default-deny when unset
	}
	if cfg.LogSink == nil {
		cfg.LogSink = &host.LogSink{Writer: cfg.LogWriter}
	} else if cfg.LogWriter != nil && cfg.LogSink.Writer == nil {
		cfg.LogSink.Writer = cfg.LogWriter
	}
	if cfg.Registry == nil {
		cfg.Registry = capabilities.NewRegistry()
		host.RegisterStandardWithNetwork(cfg.Registry, cfg.LogSink, cfg.Network)
	}
}
