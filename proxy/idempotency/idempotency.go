// Package idempotency enforces safe mutation replay and payload-mismatch
// rejection backed by bounded memory or a shared Redis/Valkey cluster.
package idempotency

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/runtime/errors"
	elcrypto "elenktis/stdlib/crypto"
)

// DefaultHeader is the standard mutation idempotency request header.
const DefaultHeader = "Idempotency-Key"

// MaxCachedResponseBytes bounds response bodies persisted in idempotency stores.
const MaxCachedResponseBytes = 1 << 20

// Record stores the canonical fingerprint and cached response for an idempotent mutation.
type Record struct {
	Fingerprint string            `json:"fingerprint"`
	InFlight    bool              `json:"in_flight"`
	StatusCode  int               `json:"status_code,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        []byte            `json:"body,omitempty"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// Store persists idempotency records across replicas or within a bounded local cache.
type Store interface {
	Reserve(ctx context.Context, key, fingerprint string, ttl time.Duration) (existing *Record, created bool, err error)
	Complete(ctx context.Context, key string, rec Record, ttl time.Duration) error
	Release(ctx context.Context, key string) error
}

// Fingerprint computes a SHA-512 hash over HTTP method, path, and canonical body bytes.
func Fingerprint(method, canonicalPath string, body []byte) string {
	h := sha512.New()
	_, _ = h.Write([]byte(method))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(canonicalPath))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// CheckReservation validates an existing record against the incoming request fingerprint.
func CheckReservation(existing *Record, fingerprint string) (replay bool, err error) {
	if existing == nil {
		return false, nil
	}
	if !elcrypto.ConstantTimeEqual([]byte(existing.Fingerprint), []byte(fingerprint)) {
		return false, errors.New(errors.CodeSchemaInvalid, http.StatusUnprocessableEntity, "idempotency key reused with different payload")
	}
	if existing.InFlight {
		return false, errors.New(errors.CodeReplayDetected, http.StatusConflict, "idempotent request already in progress")
	}
	return true, nil
}

// MaxTotalCachedBytes caps total response body bytes held in a local MemoryStore.
const MaxTotalCachedBytes = 64 << 20

// MemoryStore is a bounded, thread-safe in-memory idempotency store.
type MemoryStore struct {
	mu       sync.Mutex
	max      int
	maxBytes int64
	curBytes int64
	entries  map[string]Record
	nowFunc  func() time.Time
}

// NewMemoryStore creates a bounded in-memory idempotency store.
func NewMemoryStore(maxEntries int, nowFunc func() time.Time) *MemoryStore {
	if maxEntries <= 0 {
		maxEntries = 16384
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &MemoryStore{
		max:      maxEntries,
		maxBytes: MaxTotalCachedBytes,
		entries:  make(map[string]Record),
		nowFunc:  nowFunc,
	}
}

func (m *MemoryStore) evictLocked(now time.Time, needBytes int64) bool {
	for k, v := range m.entries {
		if now.After(v.ExpiresAt) {
			m.curBytes -= int64(len(v.Body))
			delete(m.entries, k)
		}
		if len(m.entries) < m.max && (m.maxBytes <= 0 || m.curBytes+needBytes <= m.maxBytes) {
			return true
		}
	}
	if len(m.entries) >= m.max || (m.maxBytes > 0 && m.curBytes+needBytes > m.maxBytes) {
		// Evict only completed (non-in-flight) entries to prevent duplicate execution of active mutations.
		for k, v := range m.entries {
			if !v.InFlight {
				m.curBytes -= int64(len(v.Body))
				delete(m.entries, k)
				if len(m.entries) < m.max && (m.maxBytes <= 0 || m.curBytes+needBytes <= m.maxBytes) {
					return true
				}
			}
		}
	}
	return len(m.entries) < m.max && (m.maxBytes <= 0 || m.curBytes+needBytes <= m.maxBytes)
}

func (m *MemoryStore) Reserve(_ context.Context, key, fingerprint string, ttl time.Duration) (*Record, bool, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := m.nowFunc()
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.entries[key]; ok && now.Before(cur.ExpiresAt) {
		cp := cur
		return &cp, false, nil
	}
	if len(m.entries) >= m.max && !m.evictLocked(now, 0) {
		return nil, false, errors.New(errors.CodeServiceUnavail, http.StatusServiceUnavailable, "idempotency store saturated")
	}
	m.entries[key] = Record{
		Fingerprint: fingerprint,
		InFlight:    true,
		ExpiresAt:   now.Add(ttl),
	}
	return nil, true, nil
}

func (m *MemoryStore) Complete(_ context.Context, key string, rec Record, ttl time.Duration) error {
	if len(rec.Body) > MaxCachedResponseBytes {
		return m.Release(context.Background(), key)
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := m.nowFunc()
	rec.InFlight = false
	rec.ExpiresAt = now.Add(ttl)
	bodyLen := int64(len(rec.Body))
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, exists := m.entries[key]; exists {
		m.curBytes -= int64(len(prev.Body))
	}
	if _, exists := m.entries[key]; (!exists && len(m.entries) >= m.max) || (m.maxBytes > 0 && m.curBytes+bodyLen > m.maxBytes) {
		if !m.evictLocked(now, bodyLen) {
			delete(m.entries, key)
			return nil
		}
	}
	m.entries[key] = rec
	m.curBytes += bodyLen
	return nil
}

func (m *MemoryStore) Release(_ context.Context, key string) error {
	m.mu.Lock()
	if prev, ok := m.entries[key]; ok {
		m.curBytes -= int64(len(prev.Body))
		if m.curBytes < 0 {
			m.curBytes = 0
		}
		delete(m.entries, key)
	}
	m.mu.Unlock()
	return nil
}

const redisCompleteScript = `
local cur = redis.call('GET', KEYS[1])
if not cur then return 0 end
local ok, decoded = pcall(cjson.decode, cur)
if not ok or not decoded or decoded['fingerprint'] ~= ARGV[1] or decoded['in_flight'] ~= true then
  return 0
end
redis.call('PSETEX', KEYS[1], tonumber(ARGV[3]), ARGV[2])
return 1
`

// RedisStore shares idempotency keys across replicas via internal/redisclient.
type RedisStore struct {
	Client *redisclient.Client
	Prefix string
}

func (r *RedisStore) fullKey(k string) string {
	p := r.Prefix
	if p == "" {
		p = "elenktis:idem:"
	}
	return p + k
}

func (r *RedisStore) Reserve(ctx context.Context, key, fingerprint string, ttl time.Duration) (*Record, bool, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	rec := Record{Fingerprint: fingerprint, InFlight: true, ExpiresAt: time.Now().Add(ttl)}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, false, err
	}
	fk := r.fullKey(key)
	for attempt := 0; attempt < 2; attempt++ {
		ok, err := r.Client.SetNXMillis(ctx, fk, string(raw), ttl)
		if err != nil {
			return nil, false, err
		}
		if ok {
			return nil, true, nil
		}
		got, err := r.Client.Get(ctx, fk)
		if stderrors.Is(err, redisclient.ErrNil) {
			// Key expired between SET NX and GET; retry SET NX to acquire ownership atomically.
			continue
		}
		if err != nil {
			return nil, false, err
		}
		var existing Record
		if err := json.Unmarshal([]byte(got), &existing); err != nil {
			return nil, false, err
		}
		return &existing, false, nil
	}
	return nil, false, errors.New(errors.CodeReplayDetected, http.StatusConflict, "idempotency key contention; please retry")
}

func (r *RedisStore) Complete(ctx context.Context, key string, rec Record, ttl time.Duration) error {
	if len(rec.Body) > MaxCachedResponseBytes {
		return r.Release(ctx, key)
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	rec.InFlight = false
	rec.ExpiresAt = time.Now().Add(ttl)
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// Atomically complete only if the existing reservation matches this fingerprint and is still in-flight.
	_, err = r.Client.Eval(ctx, redisCompleteScript, []string{r.fullKey(key)}, rec.Fingerprint, string(raw), strconv.FormatInt(ttl.Milliseconds(), 10))
	return err
}

func (r *RedisStore) Release(ctx context.Context, key string) error {
	const releaseIfInFlightScript = `
local cur = redis.call('GET', KEYS[1])
if not cur then return 0 end
local ok, decoded = pcall(cjson.decode, cur)
if ok and decoded and decoded['in_flight'] == true then
  return redis.call('DEL', KEYS[1])
end
return 0
`
	_, err := r.Client.Eval(ctx, releaseIfInFlightScript, []string{r.fullKey(key)})
	return err
}
