package security

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"elenktis/proxy/blueprint"
)

const threatShards = 32

// ThreatAction represents the adaptive mitigation chosen for a client IP/subnet.
type ThreatAction int

const (
	ThreatAllow ThreatAction = iota
	ThreatTarpit
	ThreatBlock
)

// SignalWeights defines anomaly score increments by security event kind.
var SignalWeights = map[string]int{
	"auth_fail":       2,
	"sig_fail":        3,
	"replay":          4,
	"schema_probe":    1,
	"tls_mismatch":    3,
	"upload_rejected": 2,
}

type threatEntry struct {
	score    int
	lastSeen time.Time
	blocked  time.Time
}

type threatShard struct {
	mu      sync.Mutex
	entries map[string]*threatEntry
}

// ThreatScorer tracks decaying anomaly scores per IP and /24 (IPv4) or /48 (IPv6) subnet.
// Tarpit sleeps happen outside locks so healthy traffic is never stalled.
type ThreatScorer struct {
	policy      blueprint.ThreatPolicySpec
	shards      [threatShards]threatShard
	maxPerShard int
	nowFunc     func() time.Time
	backendMu   sync.RWMutex
	backend     ThreatBackend
}

// NewThreatScorer creates a bounded sharded adaptive threat scorer.
func NewThreatScorer(policy blueprint.ThreatPolicySpec, nowFunc func() time.Time) *ThreatScorer {
	if policy.BlockThreshold <= 0 {
		policy.BlockThreshold = 10
	}
	if policy.TarpitThreshold <= 0 {
		policy.TarpitThreshold = 5
	}
	if policy.TarpitDelayNs <= 0 {
		policy.TarpitDelayNs = int64(250 * time.Millisecond)
	}
	if policy.CooldownNs <= 0 {
		policy.CooldownNs = int64(2 * time.Minute)
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	ts := &ThreatScorer{policy: policy, maxPerShard: 2048, nowFunc: nowFunc}
	for i := range ts.shards {
		ts.shards[i].entries = make(map[string]*threatEntry)
	}
	return ts
}

// Record adds a weighted anomaly signal for ip and its containing subnet prefix.
func (t *ThreatScorer) Record(ip, signal string) int {
	if t == nil || !t.policy.Enabled || ip == "" {
		return 0
	}
	w := SignalWeights[signal]
	if w <= 0 {
		w = 1
	}
	now := t.nowFunc()
	ipScore := t.addKey("ip:"+ip, w, now)
	if pref := subnetKey(ip); pref != "" {
		_ = t.addKey("sub:"+pref, w, now)
	}
	return ipScore
}

// Evaluate checks whether clientIP should be allowed, tarpitted, or temporarily blocked.
func (t *ThreatScorer) Evaluate(ip string) (ThreatAction, time.Duration) {
	if t == nil || !t.policy.Enabled || ip == "" {
		return ThreatAllow, 0
	}
	now := t.nowFunc()
	s := t.scoreKey("ip:"+ip, now)
	if s < 0 {
		return ThreatBlock, 0
	}
	if pref := subnetKey(ip); pref != "" {
		subScore := t.scoreKey("sub:"+pref, now)
		if subScore < 0 {
			return ThreatTarpit, time.Duration(t.policy.TarpitDelayNs)
		}
		if subScore > s*2 {
			s = subScore / 2
		}
	}
	if s >= t.policy.TarpitThreshold {
		return ThreatTarpit, time.Duration(t.policy.TarpitDelayNs)
	}
	return ThreatAllow, 0
}

// SleepTarpit applies a bounded, context-cancelable delay without holding any mutex.
func SleepTarpit(ctx context.Context, delay time.Duration) {
	if delay <= 0 {
		return
	}
	if delay > 2*time.Second {
		delay = 2 * time.Second
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return
	}
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (t *ThreatScorer) addKey(key string, delta int, now time.Time) int {
	sh := t.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.entries[key]
	if !ok {
		if len(sh.entries) >= t.maxPerShard {
			t.evictOneLocked(sh, now)
		}
		e = &threatEntry{lastSeen: now}
		sh.entries[key] = e
	} else {
		t.decayLocked(e, now)
	}
	e.score += delta
	e.lastSeen = now
	if e.score >= t.policy.BlockThreshold {
		e.blocked = now.Add(time.Duration(t.policy.CooldownNs))
	}
	return e.score
}

func (t *ThreatScorer) evictOneLocked(sh *threatShard, now time.Time) {
	var bestKey string
	var bestScore int
	var bestLast time.Time
	var bestBlocked time.Time
	foundUnblocked := false
	for k, e := range sh.entries {
		isBlocked := !e.blocked.IsZero() && now.Before(e.blocked)
		if !isBlocked {
			t.decayLocked(e, now)
			if e.score == 0 {
				delete(sh.entries, k)
				return
			}
			if !foundUnblocked || e.score < bestScore || (e.score == bestScore && e.lastSeen.Before(bestLast)) {
				foundUnblocked = true
				bestKey = k
				bestScore = e.score
				bestLast = e.lastSeen
			}
			continue
		}
		if !foundUnblocked && (bestKey == "" || e.blocked.Before(bestBlocked)) {
			bestKey = k
			bestBlocked = e.blocked
		}
	}
	if bestKey != "" {
		delete(sh.entries, bestKey)
	}
}

func (t *ThreatScorer) scoreKey(key string, now time.Time) int {
	sh := t.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.entries[key]
	if !ok {
		return 0
	}
	if !e.blocked.IsZero() && now.Before(e.blocked) {
		return -1
	}
	t.decayLocked(e, now)
	if e.score == 0 {
		delete(sh.entries, key)
		return 0
	}
	return e.score
}

func (t *ThreatScorer) decayLocked(e *threatEntry, now time.Time) {
	if !e.blocked.IsZero() && !now.Before(e.blocked) {
		e.blocked = time.Time{}
		e.score = 0
		e.lastSeen = now
		return
	}
	mins := int(now.Sub(e.lastSeen).Minutes())
	if mins > 0 {
		e.score -= mins
		if e.score < 0 {
			e.score = 0
		}
		e.lastSeen = now
	}
}

func (t *ThreatScorer) shardFor(key string) *threatShard {
	const (
		offset32 uint32 = 2166136261
		prime32  uint32 = 16777619
	)
	h := offset32
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= prime32
	}
	return &t.shards[h%threatShards]
}

func subnetKey(rawIP string) string {
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}
