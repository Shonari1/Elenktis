package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/listener"
	"elenktis/proxy/ratelimit"
	"elenktis/proxy/replay"
	"elenktis/runtime/errors"
	"elenktis/stdlib/network"
)

func buildSafeHTTPClient(allowPriv bool) *http.Client {
	netCfg := network.DefaultConfig()
	netCfg.AllowPrivateIPs = allowPriv
	netCfg.DialTimeout = 2 * time.Second
	netCfg.RequestTimeout = 3 * time.Second
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				return network.SafeDialContext(ctx, netw, addr, netCfg)
			},
			TLSClientConfig:     network.NewTLSConfig().GoTLSConfig(),
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 64,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type adapterCircuitBreaker struct {
	mu          sync.Mutex
	maxFailures int
	cooldown    time.Duration
	failures    int
	openUntil   time.Time
}

func newAdapterBreaker(maxFailures int, cooldown time.Duration) *adapterCircuitBreaker {
	if maxFailures <= 0 {
		maxFailures = 5
	}
	if cooldown <= 0 {
		cooldown = 10 * time.Second
	}
	return &adapterCircuitBreaker{maxFailures: maxFailures, cooldown: cooldown}
}

func (b *adapterCircuitBreaker) allow(now time.Time) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openUntil.IsZero() {
		return true
	}
	return !now.Before(b.openUntil)
}

func (b *adapterCircuitBreaker) recordSuccess() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.failures = 0
	b.openUntil = time.Time{}
	b.mu.Unlock()
}

func (b *adapterCircuitBreaker) recordFailure(now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.failures++
	if b.failures >= b.maxFailures {
		b.openUntil = now.Add(b.cooldown)
	}
	b.mu.Unlock()
}

type cachedIntrospection struct {
	identity  *authentication.Identity
	expiresAt time.Time
}

func newRemoteIntrospector(endpoint, token string, allowPriv bool) authentication.IntrospectorFunc {
	return newRemoteIntrospectorWithOptions(endpoint, token, allowPriv, 5, 10*time.Second, 5*time.Second)
}

func newRemoteIntrospectorWithOptions(endpoint, token string, allowPriv bool, maxFailures int, cooldown, cacheTTL time.Duration) authentication.IntrospectorFunc {
	cli := buildSafeHTTPClient(allowPriv)
	ep := strings.TrimRight(endpoint, "/")
	breaker := newAdapterBreaker(maxFailures, cooldown)
	var mu sync.RWMutex
	cache := make(map[string]cachedIntrospection)

	return func(ctx context.Context, tok string) (*authentication.Identity, error) {
		now := time.Now()
		sum := sha512.Sum512([]byte(tok))
		cacheKey := hex.EncodeToString(sum[:])

		if cacheTTL > 0 {
			mu.RLock()
			if ent, ok := cache[cacheKey]; ok && now.Before(ent.expiresAt) {
				cp := *ent.identity
				mu.RUnlock()
				return &cp, nil
			}
			mu.RUnlock()
		}

		if !breaker.allow(now) {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection circuit breaker open")
		}

		payload, _ := json.Marshal(map[string]string{"token": tok})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(payload))
		if err != nil {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection request error")
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cli.Do(req)
		if err != nil {
			breaker.recordFailure(now)
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection backend unavailable").WithCause(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 500 {
			breaker.recordFailure(now)
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection backend error")
		}
		breaker.recordSuccess()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "token introspection denied")
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
		if err != nil {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection response read error")
		}
		var out struct {
			Active  bool           `json:"active"`
			Subject string         `json:"sub"`
			Role    string         `json:"role"`
			Tenant  string         `json:"tenant"`
			Scopes  []string       `json:"scopes"`
			Exp     int64          `json:"exp"`
			Claims  map[string]any `json:"claims"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || !out.Active || out.Subject == "" {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "inactive or malformed introspection response")
		}
		id := &authentication.Identity{
			ID:            out.Subject,
			Subject:       out.Subject,
			Role:          out.Role,
			Tenant:        out.Tenant,
			Authenticated: true,
			Scopes:        out.Scopes,
			Claims:        out.Claims,
		}
		if cacheTTL > 0 {
			exp := now.Add(cacheTTL)
			if out.Exp > 0 {
				if tokExp := time.Unix(out.Exp, 0); tokExp.Before(exp) {
					exp = tokExp
				}
			}
			if exp.After(now) {
				mu.Lock()
				if len(cache) >= 8192 {
					for k, v := range cache {
						if !now.Before(v.expiresAt) || len(cache) >= 8192 {
							delete(cache, k)
							if len(cache) < 4096 {
								break
							}
						}
					}
				}
				cp := *id
				cache[cacheKey] = cachedIntrospection{identity: &cp, expiresAt: exp}
				mu.Unlock()
			}
		}
		return id, nil
	}
}

type httpResourceLoader struct {
	endpoint string
	token    string
	client   *http.Client
	breaker  *adapterCircuitBreaker
}

func (l *httpResourceLoader) LoadResource(ctx context.Context, route *blueprint.CompiledRoute, id *authentication.Identity, params map[string]string) (map[string]any, error) {
	now := time.Now()
	if !l.breaker.allow(now) {
		return nil, fmt.Errorf("resource loader circuit breaker open")
	}
	bodyMap := map[string]any{
		"route_id": route.Request.ID,
		"params":   params,
	}
	if id != nil {
		bodyMap["subject"] = id.Subject
		bodyMap["tenant"] = id.Tenant
	}
	rawReq, _ := json.Marshal(bodyMap)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(l.endpoint, "/"), bytes.NewReader(rawReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if l.token != "" {
		req.Header.Set("Authorization", "Bearer "+l.token)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		l.breaker.recordFailure(now)
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		l.breaker.recordFailure(now)
		return nil, fmt.Errorf("resource loader returned %d", resp.StatusCode)
	}
	l.breaker.recordSuccess()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resource loader returned %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
	if err != nil {
		return nil, err
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return nil, err
	}
	return attrs, nil
}

var _ listener.ResourceLoader = (*httpResourceLoader)(nil)

type clusterBackendOpts struct {
	RedisURL          string
	ReplayDir         string
	ReplayURL         string
	ReplayToken       string
	RateLimitURL      string
	RateLimitToken    string
	RateLimitFailOpen bool
	SessionURL        string
	SessionToken      string
	DevHTTP           bool
	AllowPrivate      bool
}

type clusterBackends struct {
	ReplayStore  replay.Store
	RateLimiter  *ratelimit.Limiter
	SessionStore *authentication.SessionStore
	closeFns     []func()
}

func (c *clusterBackends) Close() {
	if c == nil {
		return
	}
	for _, fn := range c.closeFns {
		fn()
	}
}

func buildClusterBackends(opts clusterBackendOpts) (*clusterBackends, error) {
	out := &clusterBackends{}
	var rClient *redisclient.Client
	if strings.TrimSpace(opts.RedisURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(opts.RedisURL)); err == nil && strings.EqualFold(u.Scheme, "redis") && !opts.DevHTTP {
			return nil, fmt.Errorf("redis:// requires --dev-http; use rediss:// in production")
		}
		cli, err := redisclient.New(redisclient.Config{
			URL:             opts.RedisURL,
			AllowPrivateIPs: opts.AllowPrivate || opts.DevHTTP,
		})
		if err != nil {
			return nil, err
		}
		rClient = cli
		out.closeFns = append(out.closeFns, func() { _ = cli.Close() })
	}

	httpCli := buildSafeHTTPClient(opts.AllowPrivate)

	switch {
	case opts.ReplayURL != "":
		if err := validateEndpointURL(opts.ReplayURL, opts.DevHTTP, "replay"); err != nil {
			out.Close()
			return nil, err
		}
		out.ReplayStore = &replay.DistributedStore{
			Backend: &replay.HTTPBackend{Endpoint: opts.ReplayURL, Token: opts.ReplayToken, Client: httpCli},
		}
	case opts.ReplayDir != "":
		kv, err := replay.NewFileKVBackend(opts.ReplayDir, 100000, nil)
		if err != nil {
			out.Close()
			return nil, err
		}
		out.closeFns = append(out.closeFns, kv.Close)
		out.ReplayStore = &replay.DistributedStore{Backend: kv}
	case rClient != nil:
		out.ReplayStore = &replay.DistributedStore{Backend: replay.NewRedisBackend(rClient, "")}
	}

	switch {
	case opts.RateLimitURL != "":
		if err := validateEndpointURL(opts.RateLimitURL, opts.DevHTTP, "ratelimit"); err != nil {
			out.Close()
			return nil, err
		}
		out.RateLimiter = ratelimit.NewDistributed(65536, &ratelimit.HTTPBackend{
			Endpoint: opts.RateLimitURL, Token: opts.RateLimitToken, Client: httpCli,
		}, opts.RateLimitFailOpen, nil)
	case rClient != nil:
		out.RateLimiter = ratelimit.NewDistributed(65536, ratelimit.NewRedisBackend(rClient, ""), opts.RateLimitFailOpen, nil)
	}

	switch {
	case opts.SessionURL != "":
		if err := validateEndpointURL(opts.SessionURL, opts.DevHTTP, "session"); err != nil {
			out.Close()
			return nil, err
		}
		out.SessionStore = authentication.NewDistributedSessionStore(100000, &authentication.HTTPSessionBackend{
			Endpoint: opts.SessionURL, Token: opts.SessionToken, Client: httpCli,
		})
	case rClient != nil:
		out.SessionStore = authentication.NewDistributedSessionStore(100000, authentication.NewRedisSessionBackend(rClient, ""))
	}
	return out, nil
}
