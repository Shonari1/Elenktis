package ratelimit

import (
	"hash/fnv"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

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

// Limiter implements bounded, lock-sharded multi-dimensional token-bucket rate limiting (IP + Subject per route).
type Limiter struct {
	shards          [numShards]rlShard
	maxPerShard     int
	nowFunc         func() time.Time
}

// New creates a bounded sharded multi-dimensional token-bucket rate limiter.
func New(maxBuckets int, nowFunc func() time.Time) *Limiter {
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
	}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*bucket)
	}
	return l
}

// Allow checks rate limits in RPM for both clientIP and optional subjectID on a route.
// Zero or negative rpm disables limiting for that route.
func (l *Limiter) Allow(routeID, clientIP, subjectID string, rpm int64) error {
	if err := l.AllowIP(routeID, clientIP, rpm); err != nil {
		return err
	}
	return l.AllowSubject(routeID, subjectID, rpm)
}

// AllowIP enforces per-route IP token-bucket rate limits before heavy auth/crypto work.
func (l *Limiter) AllowIP(routeID, clientIP string, rpm int64) error {
	if l == nil || rpm <= 0 || clientIP == "" {
		return nil
	}
	now := l.nowFunc()
	ratePerSec := float64(rpm) / 60.0
	burst := float64(rpm)
	key := routeID + ":ip:" + clientIP

	sh := l.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if !sh.takeLocked(key, burst, ratePerSec, now, l.maxPerShard) {
		return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, "rate limit exceeded for client address")
	}
	return nil
}

// AllowSubject enforces per-route authenticated subject token-bucket rate limits.
func (l *Limiter) AllowSubject(routeID, subjectID string, rpm int64) error {
	if l == nil || rpm <= 0 || subjectID == "" {
		return nil
	}
	now := l.nowFunc()
	ratePerSec := float64(rpm) / 60.0
	burst := float64(rpm)
	key := routeID + ":sub:" + subjectID

	sh := l.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if !sh.takeLocked(key, burst, ratePerSec, now, l.maxPerShard) {
		return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, "rate limit exceeded for authenticated subject")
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
