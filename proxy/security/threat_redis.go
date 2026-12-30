package security

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/proxy/blueprint"
)

// ThreatBackend persists decaying IP and subnet anomaly scores across proxy replicas.
type ThreatBackend interface {
	Record(ctx context.Context, key string, delta int, policy blueprint.ThreatPolicySpec, now time.Time) (int, error)
	Score(ctx context.Context, key string, now time.Time) (int, error)
}

const redisThreatRecordScript = `
local key = KEYS[1]
local delta = tonumber(ARGV[1])
local block_threshold = tonumber(ARGV[2])
local cooldown_ms = tonumber(ARGV[3])
local now_ms = tonumber(ARGV[4])
local ttl_ms = tonumber(ARGV[5])
local vals = redis.call('HMGET', key, 'score', 'ts', 'blocked')
local score = tonumber(vals[1]) or 0
local ts = tonumber(vals[2]) or now_ms
local blocked = tonumber(vals[3]) or 0
if blocked > 0 and now_ms >= blocked then
  blocked = 0
  score = 0
  ts = now_ms
else
  local mins = math.floor((now_ms - ts) / 60000)
  if mins > 0 then
    score = score - mins
    if score < 0 then score = 0 end
    ts = now_ms
  end
end
score = score + delta
ts = now_ms
if score >= block_threshold then
  blocked = now_ms + cooldown_ms
end
redis.call('HSET', key, 'score', tostring(score), 'ts', tostring(ts), 'blocked', tostring(blocked))
redis.call('PEXPIRE', key, ttl_ms)
return score
`

const redisThreatScoreScript = `
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local vals = redis.call('HMGET', key, 'score', 'ts', 'blocked')
local score = tonumber(vals[1])
if score == nil then return 0 end
local ts = tonumber(vals[2]) or now_ms
local blocked = tonumber(vals[3]) or 0
if blocked > 0 and now_ms < blocked then
  return -1
end
if blocked > 0 and now_ms >= blocked then
  redis.call('DEL', key)
  return 0
end
local mins = math.floor((now_ms - ts) / 60000)
if mins > 0 then
  score = score - mins
  if score <= 0 then
    redis.call('DEL', key)
    return 0
  end
  redis.call('HSET', key, 'score', tostring(score), 'ts', tostring(now_ms))
end
return score
`

// RedisThreatBackend shares ThreatScorer state atomically across replicas using Redis/Valkey Lua EVAL.
type RedisThreatBackend struct {
	Client    *redisclient.Client
	KeyPrefix string
}

// NewRedisThreatBackend wraps a pooled Redis/Valkey client for cluster-wide threat scoring.
func NewRedisThreatBackend(client *redisclient.Client, keyPrefix string) *RedisThreatBackend {
	if keyPrefix == "" {
		keyPrefix = "elenktis:threat:"
	}
	return &RedisThreatBackend{Client: client, KeyPrefix: keyPrefix}
}

func (r *RedisThreatBackend) prefix() string {
	if r != nil && r.KeyPrefix != "" {
		return r.KeyPrefix
	}
	return "elenktis:threat:"
}

// Record increments the anomaly score for key and applies cooldown blocking atomically.
func (r *RedisThreatBackend) Record(ctx context.Context, key string, delta int, policy blueprint.ThreatPolicySpec, now time.Time) (int, error) {
	if r == nil || r.Client == nil {
		return 0, fmt.Errorf("redis threat backend uninitialized")
	}
	cooldown := time.Duration(policy.CooldownNs)
	if cooldown <= 0 {
		cooldown = 2 * time.Minute
	}
	ttl := cooldown * 2
	if ttl < 10*time.Minute {
		ttl = 10 * time.Minute
	}
	res, err := r.Client.Eval(
		ctx,
		redisThreatRecordScript,
		[]string{r.prefix() + key},
		strconv.Itoa(delta),
		strconv.Itoa(policy.BlockThreshold),
		strconv.FormatInt(cooldown.Milliseconds(), 10),
		strconv.FormatInt(now.UTC().UnixMilli(), 10),
		strconv.FormatInt(ttl.Milliseconds(), 10),
	)
	if err != nil {
		return 0, err
	}
	n, ok := res.(int64)
	if !ok {
		return 0, fmt.Errorf("unexpected redis EVAL result %T", res)
	}
	return int(n), nil
}

// Score fetches the decayed anomaly score for key, returning -1 when actively blocked.
func (r *RedisThreatBackend) Score(ctx context.Context, key string, now time.Time) (int, error) {
	if r == nil || r.Client == nil {
		return 0, fmt.Errorf("redis threat backend uninitialized")
	}
	res, err := r.Client.Eval(
		ctx,
		redisThreatScoreScript,
		[]string{r.prefix() + key},
		strconv.FormatInt(now.UTC().UnixMilli(), 10),
	)
	if err != nil {
		return 0, err
	}
	n, ok := res.(int64)
	if !ok {
		return 0, fmt.Errorf("unexpected redis EVAL result %T", res)
	}
	return int(n), nil
}

// Ping verifies Redis/Valkey connectivity for readiness checks.
func (r *RedisThreatBackend) Ping(ctx context.Context) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis threat backend uninitialized")
	}
	return r.Client.Ping(ctx)
}

// SetBackend attaches an optional distributed ThreatBackend for multi-replica deployments.
func (t *ThreatScorer) SetBackend(b ThreatBackend) {
	if t == nil {
		return
	}
	t.backendMu.Lock()
	t.backend = b
	t.backendMu.Unlock()
}

func (t *ThreatScorer) getBackend() ThreatBackend {
	t.backendMu.RLock()
	b := t.backend
	t.backendMu.RUnlock()
	return b
}

// RecordContext records a weighted anomaly signal using the shared backend when configured,
// falling back to local sharded scoring if the remote store is unavailable or unconfigured.
func (t *ThreatScorer) RecordContext(ctx context.Context, ip, signal string) int {
	if t == nil || !t.policy.Enabled || ip == "" {
		return 0
	}
	b := t.getBackend()
	if b == nil {
		return t.Record(ip, signal)
	}
	w := SignalWeights[signal]
	if w <= 0 {
		w = 1
	}
	now := t.nowFunc()
	ipScore, err := b.Record(ctx, "ip:"+ip, w, t.policy, now)
	if err != nil {
		return t.Record(ip, signal)
	}
	if pref := subnetKey(ip); pref != "" {
		_, _ = b.Record(ctx, "sub:"+pref, w, t.policy, now)
	}
	return ipScore
}

// EvaluateContext evaluates clientIP using the shared backend when configured,
// falling back to local sharded state if the remote store is unreachable.
func (t *ThreatScorer) EvaluateContext(ctx context.Context, ip string) (ThreatAction, time.Duration) {
	if t == nil || !t.policy.Enabled || ip == "" {
		return ThreatAllow, 0
	}
	b := t.getBackend()
	if b == nil {
		return t.Evaluate(ip)
	}
	now := t.nowFunc()
	s, err := b.Score(ctx, "ip:"+ip, now)
	if err != nil {
		return t.Evaluate(ip)
	}
	if s < 0 {
		return ThreatBlock, 0
	}
	if pref := subnetKey(ip); pref != "" {
		subScore, sErr := b.Score(ctx, "sub:"+pref, now)
		if sErr == nil {
			if subScore < 0 {
				return ThreatTarpit, time.Duration(t.policy.TarpitDelayNs)
			}
			if subScore > s*2 {
				s = subScore / 2
			}
		}
	}
	if s >= t.policy.TarpitThreshold {
		return ThreatTarpit, time.Duration(t.policy.TarpitDelayNs)
	}
	return ThreatAllow, 0
}
