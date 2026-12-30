package ratelimit

import (
	"context"
	"hash/fnv"
	"strconv"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

func scopedRateKey(routeID, kind, val string) string {
	return strconv.Itoa(len(routeID)) + ":" + routeID + "|" + kind + "|" + strconv.Itoa(len(val)) + ":" + val
}

const (
	numShards  = 64
	evictProbe = 64
)

type bucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

type rlShard struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

// Limiter implements bounded, lock-sharded multi-dimensional token-bucket rate limiting (IP + Subject per route),
// with optional shared distributed backend enforcement across replicas.
type Limiter struct {
	shards      [numShards]rlShard
	maxPerShard int
	nowFunc     func() time.Time
	backend     Backend
	failOpen    bool
}

// New creates a bounded sharded multi-dimensional token-bucket rate limiter.
func New(maxBuckets int, nowFunc func() time.Time) *Limiter {
	return NewDistributed(maxBuckets, nil, false, nowFunc)
}

// NewDistributed creates a rate limiter backed by a shared cluster Backend (falling back to local shards if failOpen is true).
func NewDistributed(maxBuckets int, backend Backend, failOpen bool, nowFunc func() time.Time) *Limiter {
	if maxBuckets <= 0 {
		maxBuckets = 65536
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	perShard := (maxBuckets + numShards - 1) / numShards
	if perShard < 1 {
		perShard = 1
	}
	l := &Limiter{
		maxPerShard: perShard,
		nowFunc:     nowFunc,
		backend:     backend,
		failOpen:    failOpen,
	}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*bucket)
	}
	return l
}

// Ping verifies underlying distributed rate-limit backend health when configured.
func (l *Limiter) Ping(ctx context.Context) error {
	if l == nil || l.backend == nil {
		return nil
	}
	if p, ok := l.backend.(interface{ Ping(context.Context) error }); ok {
		return p.Ping(ctx)
	}
	return nil
}

// HasDistributedBackend reports whether this limiter is backed by a shared cluster store.
func (l *Limiter) HasDistributedBackend() bool {
	return l != nil && l.backend != nil
}

// Allow checks rate limits in RPM for both clientIP and optional subjectID on a route.
// Zero or negative rpm disables limiting for that route.
func (l *Limiter) Allow(routeID, clientIP, subjectID string, rpm int64) error {
	return l.AllowContext(context.Background(), routeID, clientIP, subjectID, rpm)
}

// AllowContext checks rate limits in RPM for both clientIP and optional subjectID with request context.
func (l *Limiter) AllowContext(ctx context.Context, routeID, clientIP, subjectID string, rpm int64) error {
	if err := l.AllowIPContext(ctx, routeID, clientIP, rpm); err != nil {
		return err
	}
	return l.AllowSubjectContext(ctx, routeID, subjectID, rpm)
}

// AllowIP enforces per-route IP token-bucket rate limits before heavy auth/crypto work.
func (l *Limiter) AllowIP(routeID, clientIP string, rpm int64) error {
	return l.AllowIPContext(context.Background(), routeID, clientIP, rpm)
}

// AllowIPContext enforces per-route IP token-bucket rate limits with request context.
func (l *Limiter) AllowIPContext(ctx context.Context, routeID, clientIP string, rpm int64) error {
	if l == nil || rpm <= 0 || clientIP == "" {
		return nil
	}
	key := scopedRateKey(routeID, "ip", clientIP)
	return l.allowKey(ctx, key, rpm, "rate limit exceeded for client address")
}

// AllowSubject enforces per-route authenticated subject token-bucket rate limits.
func (l *Limiter) AllowSubject(routeID, subjectID string, rpm int64) error {
	return l.AllowSubjectContext(context.Background(), routeID, subjectID, rpm)
}

// AllowSubjectContext enforces per-route authenticated subject token-bucket rate limits with request context.
func (l *Limiter) AllowSubjectContext(ctx context.Context, routeID, subjectID string, rpm int64) error {
	if l == nil || rpm <= 0 || subjectID == "" {
		return nil
	}
	key := scopedRateKey(routeID, "sub", subjectID)
	return l.allowKey(ctx, key, rpm, "rate limit exceeded for authenticated subject")
}

// AllowKey satisfies Backend so an in-memory Limiter can back NewSharedHTTPHandler in state servers/tests.
func (l *Limiter) AllowKey(_ context.Context, key string, rpm int64, now time.Time) (bool, error) {
	if l == nil || rpm <= 0 {
		return true, nil
	}
	ratePerSec := float64(rpm) / 60.0
	burst := float64(rpm)
	sh := l.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.takeLocked(key, burst, ratePerSec, now, l.maxPerShard), nil
}

func (l *Limiter) allowKey(ctx context.Context, key string, rpm int64, rejectMsg string) error {
	now := l.nowFunc()
	if l.backend != nil {
		allowed, err := l.backend.Allow(ctx, key, rpm, now)
		if err == nil {
			if !allowed {
				return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, rejectMsg)
			}
			return nil
		}
		if !l.failOpen {
			return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed rate limiter unavailable").WithCause(err)
		}
	}
	ok, _ := l.AllowKey(ctx, key, rpm, now)
	if !ok {
		return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, rejectMsg)
	}
	return nil
}

func (l *Limiter) shardFor(key string) *rlShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &l.shards[h.Sum32()%numShards]
}

func (s *rlShard) takeLocked(key string, burst, ratePerSec float64, now time.Time, maxEntries int) bool {
	b, ok := s.buckets[key]
	if !ok {
		if len(s.buckets) >= maxEntries {
			s.evictLocked(now)
		}
		s.buckets[key] = &bucket{
			tokens:     burst - 1.0,
			lastRefill: now,
			lastSeen:   now,
		}
		return true
	}
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * ratePerSec
		if b.tokens > burst {
			b.tokens = burst
		}
		b.lastRefill = now
	}
	b.lastSeen = now
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// evictLocked bounds eviction work to O(evictProbe) so locks never stall under high bucket cardinality.
func (s *rlShard) evictLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	first := true
	checked := 0
	for k, b := range s.buckets {
		if now.Sub(b.lastSeen) > 2*time.Minute {
			delete(s.buckets, k)
			return
		}
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
		checked++
		if checked >= evictProbe {
			break
		}
	}
	if oldestKey != "" {
		delete(s.buckets, oldestKey)
	}
}
