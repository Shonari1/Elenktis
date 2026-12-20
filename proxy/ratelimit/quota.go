package ratelimit

import (
	"context"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
)

// CostBackend is implemented by distributed backends supporting atomic weighted cost buckets.
type CostBackend interface {
	AllowCost(ctx context.Context, key string, burst, ratePerSec, cost float64, ttl time.Duration, now time.Time) (bool, error)
}

// AllowQuotaContext enforces weighted route cost plus burst/RPM/daily tier quotas,
// reusing Limiter's sharded token bucket and optional distributed RedisBackend.
func (l *Limiter) AllowQuotaContext(ctx context.Context, routeID, tenantKey string, quota *blueprint.RateQuotaSpec) error {
	if l == nil || quota == nil {
		return nil
	}
	cost := quota.Cost
	if cost <= 0 {
		cost = 1
	}
	rpm := quota.WindowRPM
	if rpm <= 0 {
		return nil
	}
	burst := quota.Burst
	if burst < cost {
		burst = rpm
		if burst < cost {
			burst = cost
		}
	}
	tier := quota.Tier
	if tier == "" {
		tier = "default"
	}
	key := routeID + ":q:" + tier + ":" + tenantKey
	now := l.nowFunc()
	if err := l.takeCost(ctx, key, float64(burst), float64(rpm)/60.0, float64(cost), 120*time.Second, now, "route quota exceeded"); err != nil {
		return err
	}
	if quota.DailyLimit > 0 {
		dayKey := key + ":d:" + now.UTC().Format("20060102")
		if err := l.takeCost(ctx, dayKey, float64(quota.DailyLimit), 0, float64(cost), 25*time.Hour, now, "daily tenant quota exceeded"); err != nil {
			return err
		}
	}
	return nil
}

func (l *Limiter) takeCost(ctx context.Context, key string, burst, ratePerSec, cost float64, ttl time.Duration, now time.Time, rejectMsg string) error {
	if l.backend != nil {
		if cb, ok := l.backend.(CostBackend); ok {
			allowed, err := cb.AllowCost(ctx, key, burst, ratePerSec, cost, ttl, now)
			if err == nil {
				if !allowed {
					return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, rejectMsg)
				}
				return nil
			}
			if !l.failOpen {
				return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed quota limiter unavailable").WithCause(err)
			}
		} else if !l.failOpen {
			allowed, err := l.backend.Allow(ctx, key, int64(burst), now)
			if err != nil {
				return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed quota limiter unavailable").WithCause(err)
			}
			if !allowed {
				return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, rejectMsg)
			}
			return nil
		}
	}
	if !l.takeCostLocal(key, burst, ratePerSec, cost, now) {
		return errors.New(errors.CodeRateLimited, errors.StatusRateLimited, rejectMsg)
	}
	return nil
}

func (l *Limiter) takeCostLocal(key string, burst, ratePerSec, cost float64, now time.Time) bool {
	sh := l.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	b, ok := sh.buckets[key]
	if !ok {
		if len(sh.buckets) >= l.maxPerShard {
			sh.evictLocked(now)
		}
		if burst < cost {
			return false
		}
		sh.buckets[key] = &bucket{tokens: burst - cost, lastRefill: now, lastSeen: now}
		return true
	}
	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 && ratePerSec > 0 {
		b.tokens += elapsed * ratePerSec
		if b.tokens > burst {
			b.tokens = burst
		}
		b.lastRefill = now
	}
	b.lastSeen = now
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}
