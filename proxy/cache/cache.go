// Package cache implements an opt-in, bounded response cache strictly limited
// to unauthenticated GET routes, with ETag/If-None-Match (304) and Cache-Control awareness.
package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/proxy/blueprint"
)

const (
	defaultMaxEntries     = 2048
	defaultMaxObjectBytes = uint64(256 * 1024)
	defaultTTL            = 30 * time.Second
)

// Entry represents one cached public GET response.
type Entry struct {
	StatusCode  int               `json:"status_code"`
	ContentType string            `json:"content_type,omitempty"`
	ETag        string            `json:"etag,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        []byte            `json:"body,omitempty"`
	ExpiresAt   time.Time         `json:"expires_at"`
}

// Store provides bounded in-memory caching with optional Redis persistence.
type Store struct {
	mu      sync.RWMutex
	entries map[string]Entry
	maxEnt  int
	redis   *redisclient.Client
	nowFn   func() time.Time
}

// New constructs a bounded response cache store. redis may be nil for local-only caching.
func New(maxEntries int, redis *redisclient.Client, nowFn func() time.Time) *Store {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Store{
		entries: make(map[string]Entry),
		maxEnt:  maxEntries,
		redis:   redis,
		nowFn:   nowFn,
	}
}

// IsCacheableRequest reports whether a request qualifies for response caching.
// Only unauthenticated GET requests without credential headers may use the cache.
func IsCacheableRequest(spec *blueprint.CachePolicySpec, method, authMode string, reqHeaders http.Header) bool {
	if spec == nil || !spec.Enabled {
		return false
	}
	if method != http.MethodGet || authMode != "none" {
		return false
	}
	if reqHeaders != nil {
		for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Elenktis-Session", "X-Api-Key", "X-Auth-Token"} {
			if reqHeaders.Get(h) != "" {
				return false
			}
		}
		if strings.Contains(strings.ToLower(reqHeaders.Get("Cache-Control")), "no-store") {
			return false
		}
	}
	return true
}

// BuildKey produces a deterministic SHA-256 cache key scoped to route, path, query, and vary headers.
func BuildKey(routeID, canonicalPath, rawQuery string, spec *blueprint.CachePolicySpec, reqHeaders http.Header) string {
	var b strings.Builder
	b.WriteString(routeID)
	b.WriteByte('\n')
	b.WriteString(canonicalPath)
	b.WriteByte('?')
	b.WriteString(rawQuery)
	if spec != nil && len(spec.VaryHeaders) > 0 {
		vary := append([]string(nil), spec.VaryHeaders...)
		sort.Strings(vary)
		for _, h := range vary {
			b.WriteByte('\n')
			b.WriteString(strings.ToLower(h))
			b.WriteByte(':')
			if reqHeaders != nil {
				vals := reqHeaders.Values(h)
				if len(vals) > 0 {
					b.WriteString(strings.Join(vals, "\x00"))
				}
			}
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "elenktis:cache:" + hex.EncodeToString(sum[:])
}

// Lookup returns a fresh cached Entry for key if present.
func (s *Store) Lookup(ctx context.Context, key string) (*Entry, bool) {
	if s == nil {
		return nil, false
	}
	now := s.nowFn()
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if ok {
		if now.Before(e.ExpiresAt) {
			return cloneEntry(e), true
		}
		s.mu.Lock()
		delete(s.entries, key)
		s.mu.Unlock()
	}
	if s.redis != nil {
		raw, err := s.redis.Get(ctx, key)
		if err == nil && raw != "" {
			var re Entry
			if json.Unmarshal([]byte(raw), &re) == nil && now.Before(re.ExpiresAt) {
				s.storeLocal(key, re, now)
				return cloneEntry(re), true
			}
		}
	}
	return nil, false
}

// Store saves a public GET response when permitted by Cache-Control and size bounds.
func (s *Store) Store(ctx context.Context, key string, spec *blueprint.CachePolicySpec, statusCode int, hdrs http.Header, body []byte) bool {
	if s == nil || spec == nil || !spec.Enabled {
		return false
	}
	if statusCode != http.StatusOK && statusCode != http.StatusNonAuthoritativeInfo {
		return false
	}
	if hdrs != nil {
		cc := strings.ToLower(hdrs.Get("Cache-Control"))
		if strings.Contains(cc, "no-store") || strings.Contains(cc, "private") {
			return false
		}
		if hdrs.Get("Set-Cookie") != "" {
			return false
		}
	}
	maxBytes := spec.MaxObjectBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxObjectBytes
	}
	if uint64(len(body)) > maxBytes {
		return false
	}
	ttl := time.Duration(spec.TTLNs)
	if ttl <= 0 {
		ttl = defaultTTL
	}
	now := s.nowFn()
	savedHdrs := make(map[string]string)
	var ct, etag string
	if hdrs != nil {
		ct = hdrs.Get("Content-Type")
		etag = hdrs.Get("ETag")
		if cc := hdrs.Get("Cache-Control"); cc != "" {
			savedHdrs["Cache-Control"] = cc
		}
		if vary := hdrs.Get("Vary"); vary != "" {
			savedHdrs["Vary"] = vary
		}
	}
	e := Entry{
		StatusCode:  statusCode,
		ContentType: ct,
		ETag:        etag,
		Headers:     savedHdrs,
		Body:        append([]byte(nil), body...),
		ExpiresAt:   now.Add(ttl),
	}
	s.storeLocal(key, e, now)
	if s.redis != nil {
		if raw, err := json.Marshal(e); err == nil {
			_ = s.redis.SetMillis(ctx, key, string(raw), ttl)
		}
	}
	return true
}

// MatchETag reports whether an incoming If-None-Match header matches the cached ETag.
func MatchETag(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" || strings.TrimSpace(etag) == "" {
		return false
	}
	if strings.TrimSpace(ifNoneMatch) == "*" {
		return true
	}
	clean := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(ifNoneMatch, ",") {
		cand := strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if cand == clean {
			return true
		}
	}
	return false
}

func (s *Store) storeLocal(key string, e Entry, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[key]; !exists && len(s.entries) >= s.maxEnt {
		var earliestKey string
		var earliestExp time.Time
		for k, v := range s.entries {
			if !now.Before(v.ExpiresAt) {
				delete(s.entries, k)
				continue
			}
			if earliestKey == "" || v.ExpiresAt.Before(earliestExp) {
				earliestKey = k
				earliestExp = v.ExpiresAt
			}
		}
		if len(s.entries) >= s.maxEnt && earliestKey != "" {
			delete(s.entries, earliestKey)
		}
	}
	s.entries[key] = e
}

func cloneEntry(e Entry) *Entry {
	cp := e
	cp.Body = append([]byte(nil), e.Body...)
	if e.Headers != nil {
		cp.Headers = make(map[string]string, len(e.Headers))
		for k, v := range e.Headers {
			cp.Headers[k] = v
		}
	}
	return &cp
}
