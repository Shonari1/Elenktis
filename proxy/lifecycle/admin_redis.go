package lifecycle

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"elenktis/internal/redisclient"
)

// AdminFailureBackend shares admin authentication brute-force counters across proxy replicas.
type AdminFailureBackend interface {
	IsBlocked(ctx context.Context, ip string, maxFailures int, window time.Duration, now time.Time) (bool, error)
	RecordFailure(ctx context.Context, ip string, window time.Duration, now time.Time) error
	Reset(ctx context.Context, ip string) error
}

const redisAdminFailIncrScript = `
local key = KEYS[1]
local ttl_ms = tonumber(ARGV[1])
local n = redis.call('INCR', key)
if n == 1 then
  redis.call('PEXPIRE', key, ttl_ms)
end
return n
`

// RedisAdminFailureBackend stores per-IP admin auth failure counters in Redis/Valkey with bounded TTL.
type RedisAdminFailureBackend struct {
	Client    *redisclient.Client
	KeyPrefix string
}

// NewRedisAdminFailureBackend wraps a pooled Redis/Valkey client for cluster-wide admin brute-force protection.
func NewRedisAdminFailureBackend(client *redisclient.Client, keyPrefix string) *RedisAdminFailureBackend {
	if keyPrefix == "" {
		keyPrefix = "elenktis:adminfail:"
	}
	return &RedisAdminFailureBackend{Client: client, KeyPrefix: keyPrefix}
}

func (r *RedisAdminFailureBackend) prefix() string {
	if r != nil && r.KeyPrefix != "" {
		return r.KeyPrefix
	}
	return "elenktis:adminfail:"
}

// IsBlocked returns true when ip has reached maxFailures inside the current window.
func (r *RedisAdminFailureBackend) IsBlocked(ctx context.Context, ip string, maxFailures int, _ time.Duration, _ time.Time) (bool, error) {
	if r == nil || r.Client == nil {
		return false, fmt.Errorf("redis admin failure backend uninitialized")
	}
	raw, err := r.Client.Get(ctx, r.prefix()+ip)
	if err != nil {
		if err == redisclient.ErrNil {
			return false, nil
		}
		return false, err
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return false, err
	}
	return n >= maxFailures, nil
}

// RecordFailure increments the per-IP failure counter with a bounded sliding-window TTL.
func (r *RedisAdminFailureBackend) RecordFailure(ctx context.Context, ip string, window time.Duration, _ time.Time) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis admin failure backend uninitialized")
	}
	if window <= 0 {
		window = time.Minute
	}
	_, err := r.Client.Eval(ctx, redisAdminFailIncrScript, []string{r.prefix() + ip}, strconv.FormatInt(window.Milliseconds(), 10))
	return err
}

// Reset clears the failure counter for ip after a successful admin authentication.
func (r *RedisAdminFailureBackend) Reset(ctx context.Context, ip string) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis admin failure backend uninitialized")
	}
	return r.Client.Del(ctx, r.prefix()+ip)
}
