// Package capabilities implements default-deny host capability registration
// and permission enforcement for Elenktis VM and hook sandboxes.
package capabilities

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"elenktis/compiler/bytecode"
	"elenktis/runtime/errors"
	"elenktis/vm/memory"
)

// HostFunc is the typed, sandboxed boundary for invoking Go-backed stdlib capabilities.
type HostFunc func(ctx context.Context, args []memory.Value) (memory.Value, error)

// Policy defines explicit allowed capabilities or module prefixes (default-deny).
type Policy struct {
	AllowedExact  map[string]bool
	AllowedPrefix map[string]bool
	DeniedExact   map[string]bool
}

// NewPolicy constructs an empty default-deny capability policy.
func NewPolicy() *Policy {
	return &Policy{
		AllowedExact:  make(map[string]bool),
		AllowedPrefix: make(map[string]bool),
		DeniedExact:   make(map[string]bool),
	}
}

// StandardPolicy returns the default safe CLI/application capability policy.
func StandardPolicy() *Policy {
	p := NewPolicy()
	for _, prefix := range []string{
		"core.logging",
		"core.result",
		"core.collections",
		"core.string",
		"core.bytes",
		"core.math",
		"core.time",
		"core.uuid",
		"core.encoding",
		"core.testing",
		"core.concurrency",
		"network.url",
		"network.dns",
		"network.tls",
		"network.tcp",
		"network.http",
		"network.websocket",
		"security.hash",
		"security.signature",
		"security.kem",
		"security.random",
		"security.message",
		"proxy",
	} {
		p.AllowModule(prefix)
	}
	return p
}

// HookSandboxPolicy returns the strict, explicit exact-name capability allowlist for proxy hooks.
// No namespace prefixes are granted so newly registered capabilities under core.* or proxy.*
// cannot become implicitly accessible to hooks.
func HookSandboxPolicy() *Policy {
	p := NewPolicy()
	for _, exact := range []string{
		"core.logging.debug",
		"core.logging.info",
		"core.logging.warn",
		"core.logging.error",
		"core.result.ok",
		"core.result.err",
		"core.result.error",
		"core.collections.set_new",
		"core.collections.ordered_set_new",
		"core.collections.set_from",
		"core.collections.ordered_set_from",
		"core.collections.map_new",
		"core.collections.ordered_map_new",
		"core.string.len",
		"core.string.length",
		"core.string.rune_count",
		"core.string.contains",
		"core.string.starts_with",
		"core.string.ends_with",
		"core.string.trim",
		"core.string.to_upper",
		"core.string.to_lower",
		"core.string.split",
		"core.string.substring",
		"core.string.chars",
		"core.string.format",
		"core.string.validate_utf8",
		"core.bytes.len",
		"core.bytes.length",
		"core.bytes.to_string",
		"core.bytes.slice",
		"core.bytes.concat",
		"core.math.abs",
		"core.math.min",
		"core.math.max",
		"core.math.clamp",
		"core.time.now",
		"core.time.from_millis",
		"core.time.from_seconds",
		"core.time.duration_millis",
		"core.time.parse_rfc3339",
		"core.uuid.new_v4",
		"core.uuid.parse",
		"core.encoding.hex_encode",
		"core.encoding.hex_decode",
		"core.encoding.base64_encode",
		"core.encoding.base64_decode",
		"core.encoding.json_encode",
		"core.encoding.json_decode",
		"proxy.allow",
		"proxy.deny",
	} {
		p.Allow(exact)
	}
	return p
}

// Allow grants a single exact capability (e.g. "core.logging.info").
func (p *Policy) Allow(full string) {
	p.AllowedExact[full] = true
}

// AllowModule grants all capabilities under a module namespace (e.g. "core.math").
func (p *Policy) AllowModule(module string) {
	p.AllowedPrefix[module+"."] = true
}

// Deny explicitly blocks a capability even if its module prefix is allowed.
func (p *Policy) Deny(full string) {
	p.DeniedExact[full] = true
}

// Permitted reports whether fullCapability passes the default-deny policy.
func (p *Policy) Permitted(fullCapability string) bool {
	if p == nil {
		return false
	}
	if p.DeniedExact[fullCapability] {
		return false
	}
	if p.AllowedExact[fullCapability] {
		return true
	}
	for prefix := range p.AllowedPrefix {
		if strings.HasPrefix(fullCapability, prefix) {
			return true
		}
	}
	return false
}

// Registry maps named capabilities onto sandboxed HostFunc handlers.
type Registry struct {
	mu    sync.RWMutex
	funcs map[string]HostFunc
	async map[string]bool
}

// NewRegistry returns an empty capability registry.
func NewRegistry() *Registry {
	return &Registry{
		funcs: make(map[string]HostFunc),
		async: make(map[string]bool),
	}
}

// Register binds a synchronous capability name (e.g. "core.logging.info") to fn.
func (r *Registry) Register(full string, fn HostFunc) error {
	return r.register(full, fn, false)
}

// RegisterAsync binds an asynchronous capability returning a Task<T> when called via OpHostCall.
func (r *Registry) RegisterAsync(full string, fn HostFunc) error {
	return r.register(full, fn, true)
}

func (r *Registry) register(full string, fn HostFunc, isAsync bool) error {
	if full == "" || fn == nil {
		return fmt.Errorf("invalid capability registration %q", full)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.funcs[full] = fn
	if isAsync {
		r.async[full] = true
	} else {
		delete(r.async, full)
	}
	return nil
}

// IsAsync reports whether the capability is registered as an async host operation.
func (r *Registry) IsAsync(full string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.async[full]
}

// VerifyModuleCapabilities validates all module capability imports upfront before execution.
func (r *Registry) VerifyModuleCapabilities(mod *bytecode.Module, policy *Policy) error {
	if mod == nil {
		return errors.New(errors.CodeArtifactCorrupted, http.StatusInternalServerError, "cannot verify capabilities on nil module")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, capImp := range mod.Capabilities {
		if !policy.Permitted(capImp.Full) {
			return errors.New(errors.CodeForbidden, http.StatusForbidden,
				fmt.Sprintf("capability %q denied by VM policy", capImp.Full))
		}
		if _, ok := r.funcs[capImp.Full]; !ok {
			return errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("capability %q has no registered host handler", capImp.Full))
		}
	}
	return nil
}

// Invoke enforces policy and panic isolation before invoking a host capability handler.
func (r *Registry) Invoke(ctx context.Context, policy *Policy, full string, args []memory.Value) (res memory.Value, err error) {
	if !policy.Permitted(full) {
		return memory.Value{}, errors.New(errors.CodeForbidden, http.StatusForbidden,
			fmt.Sprintf("capability %q denied by VM policy", full))
	}
	r.mu.RLock()
	fn, ok := r.funcs[full]
	r.mu.RUnlock()
	if !ok {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("capability %q is not registered", full))
	}

	defer func() {
		if rec := recover(); rec != nil {
			res = memory.Value{}
			err = errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("host capability %q panicked safely: %v", full, rec))
		}
	}()
	return fn(ctx, args)
}
