package ratelimit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"elenktis/internal/httputil"
	"elenktis/internal/redisclient"
)

// Backend enforces shared multi-replica rate limits atomically.
type Backend interface {
	Allow(ctx context.Context, key string, rpm int64, now time.Time) (bool, error)
}

const redisTokenBucketScript = `
local key = KEYS[1]
local burst = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local ttl_ms = tonumber(ARGV[4])
local cost = tonumber(ARGV[5]) or 1.0
local vals = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(vals[1])
local ts = tonumber(vals[2])
if tokens == nil or ts == nil then
  tokens = burst - cost
  if tokens < 0 then return 0 end
  redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now_ms))
  redis.call('PEXPIRE', key, ttl_ms)
  return 1
end
local elapsed = (now_ms - ts) / 1000.0
if elapsed > 0 and rate > 0 then
  tokens = tokens + elapsed * rate
  if tokens > burst then tokens = burst end
  ts = now_ms
end
if tokens < cost then
  redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(ts))
  redis.call('PEXPIRE', key, ttl_ms)
  return 0
end
tokens = tokens - cost
redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(ts))
redis.call('PEXPIRE', key, ttl_ms)
return 1
`

// RedisBackend implements atomic multi-replica token-bucket rate limiting via Redis/Valkey Lua EVAL.
type RedisBackend struct {
	Client    *redisclient.Client
	KeyPrefix string
}

// NewRedisBackend wraps a pooled Redis/Valkey client for cluster-wide rate limiting.
func NewRedisBackend(client *redisclient.Client, keyPrefix string) *RedisBackend {
	if keyPrefix == "" {
		keyPrefix = "elenktis:rl:"
	}
	return &RedisBackend{Client: client, KeyPrefix: keyPrefix}
}

// Allow executes an atomic token-bucket check in Redis/Valkey.
func (r *RedisBackend) Allow(ctx context.Context, key string, rpm int64, now time.Time) (bool, error) {
	if r == nil || r.Client == nil {
		return false, fmt.Errorf("redis rate limit backend uninitialized")
	}
	if rpm <= 0 {
		return true, nil
	}
	return r.AllowCost(ctx, key, float64(rpm), float64(rpm)/60.0, 1.0, 120*time.Second, now)
}

// AllowCost executes an atomic weighted token-bucket check in Redis/Valkey.
func (r *RedisBackend) AllowCost(ctx context.Context, key string, burst, ratePerSec, cost float64, ttl time.Duration, now time.Time) (bool, error) {
	if r == nil || r.Client == nil {
		return false, fmt.Errorf("redis rate limit backend uninitialized")
	}
	if cost <= 0 {
		cost = 1
	}
	if ttl <= 0 {
		ttl = 120 * time.Second
	}
	prefix := r.KeyPrefix
	if prefix == "" {
		prefix = "elenktis:rl:"
	}
	res, err := r.Client.Eval(
		ctx,
		redisTokenBucketScript,
		[]string{prefix + key},
		strconv.FormatFloat(burst, 'f', 6, 64),
		strconv.FormatFloat(ratePerSec, 'f', 6, 64),
		strconv.FormatInt(now.UTC().UnixMilli(), 10),
		strconv.FormatInt(ttl.Milliseconds(), 10),
		strconv.FormatFloat(cost, 'f', 6, 64),
	)
	if err != nil {
		return false, err
	}
	n, ok := res.(int64)
	if !ok {
		return false, fmt.Errorf("unexpected redis EVAL result %T", res)
	}
	return n == 1, nil
}

// Ping verifies Redis/Valkey connectivity for readiness checks.
func (r *RedisBackend) Ping(ctx context.Context) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis rate limit backend uninitialized")
	}
	return r.Client.Ping(ctx)
}

// HTTPBackend delegates rate-limit checks to a central shared state service.
type HTTPBackend struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

func (h *HTTPBackend) httpClient() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	return httputil.DefaultPooledClient()
}

type allowRequest struct {
	Key       string `json:"key"`
	RPM       int64  `json:"rpm"`
	NowUnixNs int64  `json:"now_unix_ns"`
}

type allowResponse struct {
	Allowed bool `json:"allowed"`
}

// Allow sends an atomic token check over POST /allow.
func (h *HTTPBackend) Allow(ctx context.Context, key string, rpm int64, now time.Time) (bool, error) {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return false, fmt.Errorf("shared HTTP rate-limit endpoint missing")
	}
	body, _ := json.Marshal(allowRequest{Key: key, RPM: rpm, NowUnixNs: now.UTC().UnixNano()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.Endpoint, "/")+"/allow", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return false, fmt.Errorf("read remote rate-limit response: %w", err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("remote rate-limit service returned %d", resp.StatusCode)
	}
	var out allowResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return false, err
	}
	return out.Allowed, nil
}

// Ping checks remote rate-limit service health via GET /healthz.
func (h *HTTPBackend) Ping(ctx context.Context) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP rate-limit endpoint missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Endpoint, "/")+"/healthz", nil)
	if err != nil {
		return err
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("remote rate-limit service unhealthy (%d)", resp.StatusCode)
	}
	return nil
}

// NewSharedHTTPHandler serves distributed rate-limit checks over /allow and /healthz.
func NewSharedHTTPHandler(backend Backend, authToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if p, ok := backend.(interface{ Ping(context.Context) error }); ok {
			if err := p.Ping(r.Context()); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":"unavailable"}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/allow", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !httputil.VerifyBearerAuth(w, r, authToken) {
			return
		}
		var req allowRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Key == "" || req.RPM <= 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad request"}`))
			return
		}
		// Always use the server's authoritative clock; never trust caller-supplied timestamps.
		allowed, err := backend.Allow(r.Context(), req.Key, req.RPM, time.Now())
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"unavailable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if !allowed {
			w.WriteHeader(http.StatusTooManyRequests)
		}
		_ = json.NewEncoder(w).Encode(allowResponse{Allowed: allowed})
	})
	return mux
}
