package ratelimit

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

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
local vals = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(vals[1])
local ts = tonumber(vals[2])
if tokens == nil or ts == nil then
  tokens = burst - 1.0
  if tokens < 0 then return 0 end
  redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(now_ms))
  redis.call('PEXPIRE', key, ttl_ms)
  return 1
end
local elapsed = (now_ms - ts) / 1000.0
if elapsed > 0 then
  tokens = tokens + elapsed * rate
  if tokens > burst then tokens = burst end
  ts = now_ms
end
if tokens < 1.0 then
  redis.call('HSET', key, 'tokens', tostring(tokens), 'ts', tostring(ts))
  redis.call('PEXPIRE', key, ttl_ms)
  return 0
end
tokens = tokens - 1.0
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
	prefix := r.KeyPrefix
	if prefix == "" {
		prefix = "elenktis:rl:"
	}
	rate := float64(rpm) / 60.0
	ttlMs := int64(120000)
	res, err := r.Client.Eval(
		ctx,
		redisTokenBucketScript,
		[]string{prefix + key},
		strconv.FormatInt(rpm, 10),
		strconv.FormatFloat(rate, 'f', 6, 64),
		strconv.FormatInt(now.UTC().UnixMilli(), 10),
		strconv.FormatInt(ttlMs, 10),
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

	clientOnce    sync.Once
	defaultClient *http.Client
}

func (h *HTTPBackend) httpClient() *http.Client {
	if h.Client != nil {
		return h.Client
	}
	h.clientOnce.Do(func() {
		h.defaultClient = &http.Client{
			Timeout: 2 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     60 * time.Second,
			},
		}
	})
	return h.defaultClient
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
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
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
		if p, ok := backend.(interface{ Ping(context.Context) error }); ok {
			if err := p.Ping(r.Context()); err != nil {
				http.Error(w, `{"status":"unavailable"}`, http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/allow", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if authToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(authToken)) != 1 {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
		}
		var req allowRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Key == "" || req.RPM <= 0 {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		now := time.Now()
		if req.NowUnixNs > 0 {
			now = time.Unix(0, req.NowUnixNs)
		}
		allowed, err := backend.Allow(r.Context(), req.Key, req.RPM, now)
		if err != nil {
			http.Error(w, `{"error":"unavailable"}`, http.StatusServiceUnavailable)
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
