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

// MemoryStore is a bounded, thread-safe in-memory idempotency store.
type MemoryStore struct {
	mu      sync.Mutex
	max     int
	entries map[string]Record
	nowFunc func() time.Time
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
		max:     maxEntries,
		entries: make(map[string]Record),
		nowFunc: nowFunc,
	}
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
	if len(m.entries) >= m.max {
		for k, v := range m.entries {
			if now.After(v.ExpiresAt) {
				delete(m.entries, k)
			}
			if len(m.entries) < m.max {
				break
			}
		}
		if len(m.entries) >= m.max {
			for k := range m.entries {
				delete(m.entries, k)
				break
			}
		}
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
	m.mu.Lock()
	if _, exists := m.entries[key]; !exists && len(m.entries) >= m.max {
		for k, v := range m.entries {
			if now.After(v.ExpiresAt) {
				delete(m.entries, k)
			}
			if len(m.entries) < m.max {
				break
			}
		}
		if len(m.entries) >= m.max {
			for k := range m.entries {
				delete(m.entries, k)
				break
			}
		}
	}
	m.entries[key] = rec
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) Release(_ context.Context, key string) error {
	m.mu.Lock()
	delete(m.entries, key)
	m.mu.Unlock()
	return nil
}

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
	return r.Client.SetMillis(ctx, r.fullKey(key), string(raw), ttl)
}

func (r *RedisStore) Release(ctx context.Context, key string) error {
	return r.Client.Del(ctx, r.fullKey(key))
}
