package lifecycle

import (
	"context"
	"fmt"
	"sync/atomic"

	"elenktis/proxy/artifacts"
)

// ShadowStats summarizes non-blocking dry-run evaluations against a candidate Snapshot.
type ShadowStats struct {
	Active     bool   `json:"active"`
	Version    string `json:"version,omitempty"`
	Generation uint64 `json:"generation,omitempty"`
	Evaluated  uint64 `json:"evaluated"`
	WouldBlock uint64 `json:"would_block"`
	Matched    uint64 `json:"matched"`
}

// SetShadow verifies a candidate .elrp bundle and installs it as a non-blocking shadow Snapshot.
func (m *Manager) SetShadow(ctx context.Context, raw []byte, actor string) (*Snapshot, error) {
	if m == nil {
		return nil, fmt.Errorf("lifecycle manager nil")
	}
	if actor == "" {
		actor = "unknown"
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	cur := m.active.Load()
	if err := ValidateManagerConfig(m.cfg); err != nil {
		m.recordEventLocked("shadow", actor, "", 0, "", false, err.Error())
		return nil, err
	}
	bundle, err := artifacts.LoadBytes(raw, m.cfg.LoadConfig)
	if err != nil {
		m.recordEventLocked("shadow", actor, "", 0, "", false, err.Error())
		return nil, fmt.Errorf("verify shadow .elrp artifact: %w", err)
	}
	if len(m.cfg.PublisherPubKey) > 0 {
		if err := VerifyPublisherSignature(raw, bundle.Header.DigestHex, m.cfg.PublisherPubKey); err != nil {
			m.recordEventLocked("shadow", actor, "", 0, bundle.Header.DigestHex, false, err.Error())
			return nil, err
		}
	}
	opts := m.cfg.SnapshotOptions
	if opts.ProxyName == "" && cur != nil {
		opts.ProxyName = cur.Proxy.Name
	}
	snap, err := BuildSnapshot(ctx, m.nextGen+1, bundle, opts)
	if err != nil {
		m.recordEventLocked("shadow", actor, opts.ProxyName, 0, bundle.Header.DigestHex, false, err.Error())
		return nil, err
	}
	m.shadow.Store(snap)
	atomic.StoreUint64(&m.shadowEvaluated, 0)
	atomic.StoreUint64(&m.shadowWouldBlock, 0)
	atomic.StoreUint64(&m.shadowMatched, 0)
	m.recordEventLocked("shadow", actor, snap.Proxy.Name, snap.Generation, snap.Version, true, "shadow snapshot installed")
	return snap, nil
}

// ClearShadow removes any active shadow Snapshot.
func (m *Manager) ClearShadow(actor string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.shadow.Store(nil)
	m.recordEventLocked("shadow_clear", actor, "", 0, "", true, "shadow snapshot cleared")
	m.mu.Unlock()
}

// Shadow returns the current shadow Snapshot when dry-run mode is active.
func (m *Manager) Shadow() *Snapshot {
	if m == nil {
		return nil
	}
	return m.shadow.Load()
}

// RecordShadowOutcome updates dry-run comparison counters safely across concurrent requests.
func (m *Manager) RecordShadowOutcome(routeMatched, wouldBlock bool) {
	if m == nil {
		return
	}
	atomic.AddUint64(&m.shadowEvaluated, 1)
	if routeMatched {
		atomic.AddUint64(&m.shadowMatched, 1)
	}
	if wouldBlock {
		atomic.AddUint64(&m.shadowWouldBlock, 1)
	}
}

// ShadowStatus returns a point-in-time summary of shadow policy evaluation.
func (m *Manager) ShadowStatus() ShadowStats {
	if m == nil {
		return ShadowStats{}
	}
	s := m.shadow.Load()
	if s == nil {
		return ShadowStats{}
	}
	return ShadowStats{
		Active:     true,
		Version:    s.Version,
		Generation: s.Generation,
		Evaluated:  atomic.LoadUint64(&m.shadowEvaluated),
		WouldBlock: atomic.LoadUint64(&m.shadowWouldBlock),
		Matched:    atomic.LoadUint64(&m.shadowMatched),
	}
}
