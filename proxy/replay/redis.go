package replay

import (
	"context"
	"fmt"
	"time"

	"elenktis/internal/redisclient"
)

// RedisBackend delegates atomic single-use nonce consumption to Redis/Valkey via SET NX PX.
type RedisBackend struct {
	Client    *redisclient.Client
	KeyPrefix string
}

// NewRedisBackend wraps a pooled Redis/Valkey client for distributed replay protection.
func NewRedisBackend(client *redisclient.Client, keyPrefix string) *RedisBackend {
	if keyPrefix == "" {
		keyPrefix = "elenktis:replay:"
	}
	return &RedisBackend{
		Client:    client,
		KeyPrefix: keyPrefix,
	}
}

// PutIfAbsent atomically claims key in Redis/Valkey for ttl. Returns existed=true if already present.
func (r *RedisBackend) PutIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if r == nil || r.Client == nil {
		return false, fmt.Errorf("redis replay backend uninitialized")
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	prefix := r.KeyPrefix
	if prefix == "" {
		prefix = "elenktis:replay:"
	}
	set, err := r.Client.SetNXMillis(ctx, prefix+key, "1", ttl)
	if err != nil {
		return false, err
	}
	return !set, nil
}

// Ping verifies Redis/Valkey connectivity and authentication for readiness probes.
func (r *RedisBackend) Ping(ctx context.Context) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis replay backend uninitialized")
	}
	return r.Client.Ping(ctx)
}
