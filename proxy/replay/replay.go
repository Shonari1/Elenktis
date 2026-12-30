package replay

import (
	"context"
	"hash/fnv"
	"strconv"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

func replayKey(scope, nonce string) string {
	return strconv.Itoa(len(scope)) + ":" + scope + "|" + strconv.Itoa(len(nonce)) + ":" + nonce
}

const replayShards = 64

// Store provides atomic nonce consumption to guarantee single-use within a bounded TTL window.
type Store interface {
	Consume(ctx context.Context, scope, nonce string, ttl time.Duration) error
}

type replayShard struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

// MemoryStore is a lock-sharded in-memory bounded atomic nonce cache for single-node/dev deployments.
type MemoryStore struct {
	shards      [replayShards]replayShard
	maxPerShard int
	nowFunc     func() time.Time
}

// NewMemoryStore creates an atomic bounded sharded replay store.
func NewMemoryStore(maxEntries int, nowFunc func() time.Time) *MemoryStore {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	perShard := (maxEntries + replayShards - 1) / replayShards
	if perShard < 1 {
		perShard = 1
	}
	s := &MemoryStore{
		maxPerShard: perShard,
		nowFunc:     nowFunc,
	}
	for i := range s.shards {
		s.shards[i].entries = make(map[string]time.Time)
	}
	return s
}

// Consume atomically records scope+nonce if unused, returning 409 on replay or 503 if saturated.
func (s *MemoryStore) Consume(ctx context.Context, scope, nonce string, ttl time.Duration) error {
	if nonce == "" {
		return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing required replay nonce")
	}
	existed, err := s.PutIfAbsent(ctx, replayKey(scope, nonce), ttl)
	if err != nil {
		return err
	}
	if existed {
		return errors.New(errors.CodeReplayDetected, errors.StatusReplayOrIdempotency, "replayed request nonce rejected")
	}
	return nil
}

// PutIfAbsent atomically claims key in memory if absent or expired, returning existed=true if already active.
func (s *MemoryStore) PutIfAbsent(_ context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	now := s.nowFunc()

	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	sh := &s.shards[h.Sum32()%replayShards]

	sh.mu.Lock()
	defer sh.mu.Unlock()

	if exp, exists := sh.entries[key]; exists && now.Before(exp) {
		return true, nil
	}
	if len(sh.entries) >= s.maxPerShard {
		for k, exp := range sh.entries {
			if !now.Before(exp) {
				delete(sh.entries, k)
			}
		}
		if len(sh.entries) >= s.maxPerShard {
			return false, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "replay protection store saturated")
		}
	}
	sh.entries[key] = now.Add(ttl)
	return false, nil
}

// DistributedBackend models an atomic shared put_if_absent KV backend.
type DistributedBackend interface {
	PutIfAbsent(ctx context.Context, key string, ttl time.Duration) (existed bool, err error)
}

// DistributedStore enforces fail-closed distributed replay prevention (503 on outage).
type DistributedStore struct {
	Backend DistributedBackend
}

// Consume delegates atomically to Backend and fails closed with 503 on backend error.
func (d *DistributedStore) Consume(ctx context.Context, scope, nonce string, ttl time.Duration) error {
	if nonce == "" {
		return errors.New(errors.CodeSignatureInvalid, errors.StatusAuthOrSigFailure, "missing required replay nonce")
	}
	if d == nil || d.Backend == nil {
		return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed replay store unavailable")
	}
	existed, err := d.Backend.PutIfAbsent(ctx, replayKey(scope, nonce), ttl)
	if err != nil {
		return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed replay store outage").WithCause(err)
	}
	if existed {
		return errors.New(errors.CodeReplayDetected, errors.StatusReplayOrIdempotency, "replayed request nonce rejected")
	}
	return nil
}

// Ping verifies underlying distributed replay backend connectivity when supported.
func (d *DistributedStore) Ping(ctx context.Context) error {
	if d == nil || d.Backend == nil {
		return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed replay store unavailable")
	}
	if p, ok := d.Backend.(interface{ Ping(context.Context) error }); ok {
		return p.Ping(ctx)
	}
	return nil
}
