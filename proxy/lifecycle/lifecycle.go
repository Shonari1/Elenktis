package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/proxy/admission"
	"elenktis/proxy/artifacts"
	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/hooks"
	"elenktis/proxy/observability"
	"elenktis/proxy/router"
	elcrypto "elenktis/stdlib/crypto"
)

// Snapshot is an immutable, pre-verified proxy configuration ready for atomic request dispatch.
type Snapshot struct {
	Generation   uint64
	LoadedAt     time.Time
	Version      string
	Bundle       *artifacts.VerifiedBundle
	Proxy        blueprint.ProxySpec
	Destinations map[string]*backend.Destination
	HooksByStage map[string]blueprint.HookBinding
	HookRunner   *hooks.Runner
	Admission    *admission.Controller
}

// SnapshotOptions configures runtime construction when instantiating a Snapshot from a bundle.
type SnapshotOptions struct {
	ProxyName             string
	AllowPrivateBackend   bool
	NonSecurityHookStages map[string]bool
	OnHookStats           func(hooks.ExecutionStats)
	SelfTest              func(context.Context, *Snapshot) error
}

// BuildSnapshot constructs and self-tests an immutable policy Snapshot from a VerifiedBundle.
func BuildSnapshot(ctx context.Context, gen uint64, bundle *artifacts.VerifiedBundle, opts SnapshotOptions) (*Snapshot, error) {
	if bundle == nil || bundle.Registry == nil || bundle.Manifest == nil {
		return nil, fmt.Errorf("verified .elrp bundle required")
	}
	spec, err := router.SelectProxy(bundle.Registry, opts.ProxyName)
	if err != nil {
		return nil, err
	}

	dests := make(map[string]*backend.Destination, len(bundle.Manifest.Backends)*2)
	for _, b := range bundle.Manifest.Backends {
		d, err := backend.ResolveDestination(b, opts.AllowPrivateBackend)
		if err != nil {
			return nil, fmt.Errorf("resolve backend %q: %w", b.Name, err)
		}
		dests[b.Name] = d
		if b.Module != "" {
			dests[b.Module+"."+b.Name] = d
		}
	}

	hookMap := make(map[string]blueprint.HookBinding, len(spec.Hooks))
	for _, h := range spec.Hooks {
		hookMap[h.Stage] = h
	}
	var runner *hooks.Runner
	if len(spec.Hooks) > 0 {
		runner, err = hooks.NewRunner(bundle, spec, hooks.Options{
			NonSecurityStages: opts.NonSecurityHookStages,
			OnStats:           opts.OnHookStats,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize hook sandbox: %w", err)
		}
	}

	ver := bundle.Header.DigestHex
	if len(ver) > 16 {
		ver = ver[:16]
	}
	snap := &Snapshot{
		Generation:   gen,
		LoadedAt:     time.Now().UTC(),
		Version:      ver,
		Bundle:       bundle,
		Proxy:        spec,
		Destinations: dests,
		HooksByStage: hookMap,
		HookRunner:   runner,
		Admission:    admission.New(spec.Limits.MaxConcurrentRequests, spec.Limits.QueueCapacity),
	}
	if err := snap.SelfTest(ctx); err != nil {
		return nil, err
	}
	if opts.SelfTest != nil {
		if err := opts.SelfTest(ctx, snap); err != nil {
			return nil, fmt.Errorf("custom snapshot self-test failed: %w", err)
		}
	}
	return snap, nil
}

// SelfTest verifies route backends, hook bindings, and pinned destination integrity before swap.
func (s *Snapshot) SelfTest(ctx context.Context) error {
	if s == nil || s.Bundle == nil || s.Bundle.Registry == nil {
		return fmt.Errorf("snapshot missing verified bundle")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	for _, r := range s.Bundle.Registry.RoutesByProxy[s.Proxy.Name] {
		if r == nil {
			return fmt.Errorf("nil compiled route in proxy %q", s.Proxy.Name)
		}
		key := r.Backend.Module + "." + r.Backend.Name
		if _, ok := s.Destinations[key]; !ok {
			if _, ok := s.Destinations[r.Backend.Name]; !ok {
				return fmt.Errorf("route %q references unresolved backend %q", r.Request.ID, r.Backend.Name)
			}
		}
	}
	if len(s.Proxy.Hooks) > 0 && s.HookRunner == nil {
		return fmt.Errorf("snapshot has hooks without initialized sandbox runner")
	}
	return nil
}

// ManagerConfig configures atomic policy verification, post-quantum publisher signature trust, and auditing.
type ManagerConfig struct {
	LoadConfig             artifacts.LoadConfig
	PublisherPubKey        []byte
	AllowUnsignedArtifacts bool
	SnapshotOptions        SnapshotOptions
	Observability          *observability.Recorder
}

// PolicyEvent describes an audited activation or rollback action.
type PolicyEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor"`
	ProxyID    string    `json:"proxy_id"`
	Generation uint64    `json:"generation"`
	Version    string    `json:"version"`
	Success    bool      `json:"success"`
	Reason     string    `json:"reason,omitempty"`
}

// Manager coordinates atomic live policy swaps and instant rollback to the last-known-good Snapshot.
type Manager struct {
	cfg              ManagerConfig
	active           atomic.Pointer[Snapshot]
	shadow           atomic.Pointer[Snapshot]
	shadowEvaluated  uint64
	shadowWouldBlock uint64
	shadowMatched    uint64
	mu               sync.Mutex
	previous         *Snapshot
	nextGen          uint64
	events           []PolicyEvent
}

// NewManager initializes a lifecycle Manager with an optional pre-verified initial Snapshot.
func NewManager(initial *Snapshot, cfg ManagerConfig) *Manager {
	reqSig := cfg.LoadConfig.RequireSignature
	if cfg.LoadConfig.MaxArtifactSize == 0 {
		if cfg.AllowUnsignedArtifacts && len(cfg.PublisherPubKey) == 0 && !reqSig {
			cfg.LoadConfig = artifacts.DevLoadConfig()
		} else {
			cfg.LoadConfig = artifacts.DefaultLoadConfig()
		}
	}
	if reqSig || len(cfg.PublisherPubKey) > 0 || !cfg.AllowUnsignedArtifacts {
		cfg.LoadConfig.RequireSignature = true
		cfg.LoadConfig.AllowUnsigned = false
	}
	m := &Manager{cfg: cfg, nextGen: 1}
	if initial != nil {
		if initial.Generation == 0 {
			initial.Generation = 1
		}
		m.nextGen = initial.Generation
		m.active.Store(initial)
		if cfg.Observability != nil {
			cfg.Observability.SetSnapshotReady(true)
		}
	}
	return m
}

// ValidateManagerConfig rejects configurations that require signatures without a valid trusted
// publisher public key or omit publisher trust without an explicit dev-only override.
func ValidateManagerConfig(cfg ManagerConfig) error {
	if len(cfg.PublisherPubKey) > 0 {
		if len(cfg.PublisherPubKey) != elcrypto.MLDSA65PublicKeySize {
			return fmt.Errorf("invalid ML-DSA-65 publisher public key length %d", len(cfg.PublisherPubKey))
		}
		return nil
	}
	if cfg.LoadConfig.RequireSignature {
		return fmt.Errorf("RequireSignature requires a trusted ML-DSA-65 PublisherPubKey; signature presence alone is not authenticity")
	}
	if !cfg.AllowUnsignedArtifacts {
		return fmt.Errorf("trusted ML-DSA-65 publisher public key required")
	}
	return nil
}

// Active returns the currently live immutable policy Snapshot safely for concurrent readers.
func (m *Manager) Active() *Snapshot {
	if m == nil {
		return nil
	}
	return m.active.Load()
}

// CanRollback reports whether a previous verified Snapshot is retained for instant rollback.
func (m *Manager) CanRollback() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.previous != nil
}

// HasPublisherTrust reports whether a trusted publisher public key is configured.
func (m *Manager) HasPublisherTrust() bool {
	if m == nil {
		return false
	}
	return len(m.cfg.PublisherPubKey) > 0
}

// AllowsUnsigned reports whether explicit dev-only unsigned artifact loading is enabled.
func (m *Manager) AllowsUnsigned() bool {
	if m == nil {
		return false
	}
	return m.cfg.AllowUnsignedArtifacts
}

// Events returns a chronological copy of policy lifecycle audit records.
func (m *Manager) Events() []PolicyEvent {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]PolicyEvent, len(m.events))
	copy(cp, m.events)
	return cp
}

// ActivateBytes verifies raw .elrp bytes, runs pre-flight self-tests, and atomically swaps active policy.
// On any verification/self-test error, the active snapshot remains completely unchanged.
func (m *Manager) ActivateBytes(ctx context.Context, raw []byte, actor string) (*Snapshot, error) {
	if m == nil {
		return nil, fmt.Errorf("lifecycle manager nil")
	}
	if actor == "" {
		actor = "unknown"
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.active.Load()
	proxyID := m.cfg.SnapshotOptions.ProxyName
	if proxyID == "" && cur != nil {
		proxyID = cur.Proxy.Name
	}
	recordFail := func(ver string, err error) (*Snapshot, error) {
		m.recordEventLocked("activate", actor, proxyID, 0, ver, false, err.Error())
		return nil, err
	}

	if err := ValidateManagerConfig(m.cfg); err != nil {
		return recordFail("", err)
	}
	bundle, err := artifacts.LoadBytes(raw, m.cfg.LoadConfig)
	if err != nil {
		return recordFail("", fmt.Errorf("verify candidate .elrp artifact: %w", err))
	}
	if len(m.cfg.PublisherPubKey) > 0 {
		if err := VerifyPublisherSignature(raw, bundle.Header.DigestHex, m.cfg.PublisherPubKey); err != nil {
			return recordFail(bundle.Header.DigestHex, err)
		}
	}

	gen := m.nextGen + 1
	opts := m.cfg.SnapshotOptions
	if opts.ProxyName == "" && cur != nil {
		opts.ProxyName = cur.Proxy.Name
	}
	cand, err := BuildSnapshot(ctx, gen, bundle, opts)
	if err != nil {
		return recordFail(bundle.Header.DigestHex, err)
	}

	m.nextGen = gen
	m.previous = cur
	m.active.Store(cand)
	if m.cfg.Observability != nil {
		m.cfg.Observability.SetSnapshotReady(true)
	}
	m.recordEventLocked("activate", actor, cand.Proxy.Name, cand.Generation, cand.Version, true, "snapshot activated")
	return cand, nil
}

// Rollback atomically restores the last-known-good retained Snapshot and records an audit event.
func (m *Manager) Rollback(actor string) (*Snapshot, error) {
	if m == nil {
		return nil, fmt.Errorf("lifecycle manager nil")
	}
	if actor == "" {
		actor = "unknown"
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.active.Load()
	if m.previous == nil {
		proxyID := m.cfg.SnapshotOptions.ProxyName
		if cur != nil {
			proxyID = cur.Proxy.Name
		}
		err := fmt.Errorf("no previous snapshot available for rollback")
		m.recordEventLocked("rollback", actor, proxyID, 0, "", false, err.Error())
		return nil, err
	}

	target := m.previous
	m.previous = cur
	m.active.Store(target)
	if m.cfg.Observability != nil {
		m.cfg.Observability.SetSnapshotReady(true)
	}
	m.recordEventLocked("rollback", actor, target.Proxy.Name, target.Generation, target.Version, true, "rolled back to previous snapshot")
	return target, nil
}

const maxLifecycleEvents = 1000

func (m *Manager) recordEventLocked(action, actor, proxyID string, gen uint64, ver string, success bool, reason string) {
	if len(m.events) >= maxLifecycleEvents {
		copy(m.events, m.events[len(m.events)-maxLifecycleEvents+1:])
		m.events = m.events[:maxLifecycleEvents-1]
	}
	m.events = append(m.events, PolicyEvent{
		Timestamp:  time.Now().UTC(),
		Action:     action,
		Actor:      actor,
		ProxyID:    proxyID,
		Generation: gen,
		Version:    ver,
		Success:    success,
		Reason:     reason,
	})
	if m.cfg.Observability != nil {
		m.cfg.Observability.RecordPolicyReload(actor, action, proxyID, ver, success, reason)
	}
}

// VerifyPublisherSignature verifies an ML-DSA-65 signature stored in the .elrp artifact signature trailer
// against the 64-byte payload SHA-512 digest.
func VerifyPublisherSignature(raw []byte, digestHex string, pub []byte) error {
	if len(pub) != elcrypto.MLDSA65PublicKeySize {
		return fmt.Errorf("invalid ML-DSA-65 publisher public key")
	}
	if len(raw) < 68+elcrypto.MLDSA65SignatureSize {
		return fmt.Errorf("artifact missing publisher signature trailer")
	}
	// Trailer ends with [sigBytes]; preceding 4 bytes encode sigLen in big-endian matching compiler/artifact/encode.go.
	sigStart := len(raw) - elcrypto.MLDSA65SignatureSize
	if sigStart < 68 {
		return fmt.Errorf("invalid publisher signature layout")
	}
	sigLen := binary.BigEndian.Uint32(raw[sigStart-4 : sigStart])
	if int(sigLen) != elcrypto.MLDSA65SignatureSize {
		return fmt.Errorf("unexpected publisher signature length %d", sigLen)
	}
	digestBytes := raw[sigStart-68 : sigStart-4]
	sum := sha512.Sum512(raw[:sigStart-68])
	if !bytes.Equal(sum[:], digestBytes) {
		return fmt.Errorf("publisher artifact digest mismatch")
	}
	if digestHex != "" && digestHex != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("publisher artifact header digest mismatch")
	}
	if !elcrypto.MLDSA65Verify(pub, sum[:], raw[sigStart:]) {
		return fmt.Errorf("publisher ML-DSA-65 signature verification failed")
	}
	return nil
}
