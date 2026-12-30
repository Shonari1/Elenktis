// Package cache implements an opt-in, bounded response cache strictly limited
// to unauthenticated GET routes, with ETag/If-None-Match (304) and Cache-Control awareness.
package cache

import (
	"container/list"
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
	defaultMaxTotalBytes  = uint64(64 * 1024 * 1024)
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

type lruNode struct {
	key   string
	entry Entry
	size  uint64
}

// Store provides bounded in-memory caching with optional Redis persistence.
type Store struct {
	mu       sync.Mutex
	entries  map[string]*list.Element
	lru      *list.List
	maxEnt   int
	maxBytes uint64
	curBytes uint64
	redis    *redisclient.Client
	nowFn    func() time.Time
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
		entries:  make(map[string]*list.Element),
		lru:      list.New(),
		maxEnt:   maxEntries,
		maxBytes: defaultMaxTotalBytes,
		redis:    redis,
		nowFn:    nowFn,
	}
}

func hasCacheDirective(hdrs http.Header, names ...string) bool {
	if hdrs == nil {
		return false
	}
	for _, raw := range hdrs.Values("Cache-Control") {
		for _, tok := range strings.Split(raw, ",") {
			d := strings.ToLower(strings.TrimSpace(tok))
			for _, name := range names {
				if d == name || strings.HasPrefix(d, name+"=") {
					return true
				}
			}
		}
	}
	return false
}

func isZeroMaxAge(hdrs http.Header) bool {
	if hdrs == nil {
		return false
	}
	for _, raw := range hdrs.Values("Cache-Control") {
		for _, tok := range strings.Split(raw, ",") {
			d := strings.ToLower(strings.TrimSpace(tok))
			if d == "max-age=0" || d == "s-maxage=0" {
				return true
			}
		}
	}
	return false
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
			if len(reqHeaders.Values(h)) > 0 {
				return false
			}
		}
		if hasCacheDirective(reqHeaders, "no-store", "no-cache") || isZeroMaxAge(reqHeaders) {
			return false
		}
	}
	return true
}

// BuildKeyWithHost produces a deterministic SHA-256 cache key scoped to route, host, path, query, and vary headers.
func BuildKeyWithHost(routeID, host, canonicalPath, rawQuery string, spec *blueprint.CachePolicySpec, reqHeaders http.Header) string {
	var b strings.Builder
	b.WriteString(routeID)
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(strings.TrimSpace(host)))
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

// BuildKey produces a deterministic SHA-256 cache key scoped to route, host header, path, query, and vary headers.
func BuildKey(routeID, canonicalPath, rawQuery string, spec *blueprint.CachePolicySpec, reqHeaders http.Header) string {
	host := ""
	if reqHeaders != nil {
		host = reqHeaders.Get("Host")
	}
	return BuildKeyWithHost(routeID, host, canonicalPath, rawQuery, spec, reqHeaders)
}

// Lookup returns a fresh cached Entry for key if present.
func (s *Store) Lookup(ctx context.Context, key string) (*Entry, bool) {
	if s == nil {
		return nil, false
	}
	now := s.nowFn()
	s.mu.Lock()
	elem, ok := s.entries[key]
	if ok {
		node := elem.Value.(*lruNode)
		if now.Before(node.entry.ExpiresAt) {
			s.lru.MoveToFront(elem)
			cp := cloneEntry(node.entry)
			s.mu.Unlock()
			return cp, true
		}
		s.removeElementLocked(elem)
	}
	s.mu.Unlock()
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

// Store saves a public GET response when permitted by Cache-Control, Vary, and size bounds.
func (s *Store) Store(ctx context.Context, key string, spec *blueprint.CachePolicySpec, statusCode int, hdrs http.Header, body []byte) bool {
	if s == nil || spec == nil || !spec.Enabled {
		return false
	}
	if statusCode != http.StatusOK && statusCode != http.StatusNonAuthoritativeInfo {
		return false
	}
	if hdrs != nil {
		if hasCacheDirective(hdrs, "no-store", "no-cache", "private") || isZeroMaxAge(hdrs) {
			return false
		}
		if len(hdrs.Values("Set-Cookie")) > 0 {
			return false
		}
		declaredVary := make(map[string]bool, len(spec.VaryHeaders))
		for _, vh := range spec.VaryHeaders {
			declaredVary[strings.ToLower(strings.TrimSpace(vh))] = true
		}
		for _, rawVary := range hdrs.Values("Vary") {
			for _, part := range strings.Split(rawVary, ",") {
				v := strings.ToLower(strings.TrimSpace(part))
				if v == "" {
					continue
				}
				if v == "*" || !declaredVary[v] {
					return false
				}
			}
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
		if ccs := hdrs.Values("Cache-Control"); len(ccs) > 0 {
			savedHdrs["Cache-Control"] = strings.Join(ccs, ", ")
		}
		if varies := hdrs.Values("Vary"); len(varies) > 0 {
			savedHdrs["Vary"] = strings.Join(varies, ", ")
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
		raw, err := json.Marshal(e)
		if err != nil {
			return false
		}
		if err := s.redis.SetMillis(ctx, key, string(raw), ttl); err != nil {
			return false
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

func (s *Store) removeElementLocked(elem *list.Element) {
	node := elem.Value.(*lruNode)
	s.lru.Remove(elem)
	delete(s.entries, node.key)
	if s.curBytes >= node.size {
		s.curBytes -= node.size
	} else {
		s.curBytes = 0
	}
}

func entrySize(e Entry) uint64 {
	sz := uint64(len(e.Body)) + uint64(len(e.ContentType)) + uint64(len(e.ETag))
	for k, v := range e.Headers {
		sz += uint64(len(k)) + uint64(len(v))
	}
	return sz
}

func (s *Store) storeLocal(key string, e Entry, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sz := entrySize(e)
	if s.maxBytes > 0 && sz > s.maxBytes {
		return
	}
	if elem, exists := s.entries[key]; exists {
		s.removeElementLocked(elem)
	}
	for len(s.entries) >= s.maxEnt || (s.maxBytes > 0 && s.curBytes+sz > s.maxBytes) {
		back := s.lru.Back()
		if back == nil {
			break
		}
		s.removeElementLocked(back)
	}
	// Evict any expired tail entries opportunistically (bounded to 4 steps).
	for i := 0; i < 4; i++ {
		back := s.lru.Back()
		if back == nil {
			break
		}
		if !now.Before(back.Value.(*lruNode).entry.ExpiresAt) {
			s.removeElementLocked(back)
			continue
		}
		break
	}
	elem := s.lru.PushFront(&lruNode{key: key, entry: e, size: sz})
	s.entries[key] = elem
	s.curBytes += sz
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
