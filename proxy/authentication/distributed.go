package authentication

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"elenktis/internal/redisclient"
	"elenktis/runtime/errors"
)

// HasDistributedSessions reports whether the authenticator uses a shared SessionBackend.
func (a *Authenticator) HasDistributedSessions() bool {
	return a != nil && a.cfg.Sessions != nil && a.cfg.Sessions.backend != nil
}

// PingSessions verifies distributed session backend health for readiness probes.
func (a *Authenticator) PingSessions(ctx context.Context) error {
	if a == nil || a.cfg.Sessions == nil {
		return nil
	}
	return a.cfg.Sessions.Ping(ctx)
}

// Ping verifies underlying distributed session backend connectivity when configured.
func (s *SessionStore) Ping(ctx context.Context) error {
	if s == nil || s.backend == nil {
		return nil
	}
	if p, ok := s.backend.(interface{ Ping(context.Context) error }); ok {
		return p.Ping(ctx)
	}
	return nil
}

// PutContext stores a session record in the distributed backend (if configured) or local store.
func (s *SessionStore) PutContext(ctx context.Context, token string, rec SessionRecord) error {
	if s.backend != nil {
		if err := s.backend.Put(ctx, HashSessionToken(token), rec); err != nil {
			return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed session store unavailable").WithCause(err)
		}
		return nil
	}
	s.Put(token, rec)
	return nil
}

// LookupContext fetches a valid non-expired session from the distributed backend (fail-closed on error) or local store.
func (s *SessionStore) LookupContext(ctx context.Context, token string, now time.Time) (SessionRecord, bool, error) {
	if s == nil {
		return SessionRecord{}, false, nil
	}
	if s.backend != nil {
		rec, ok, err := s.backend.Get(ctx, HashSessionToken(token))
		if err != nil {
			return SessionRecord{}, false, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed session store unavailable").WithCause(err)
		}
		if !ok {
			return SessionRecord{}, false, nil
		}
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			return SessionRecord{}, false, nil
		}
		return rec, true, nil
	}
	rec, ok := s.Lookup(token, now)
	return rec, ok, nil
}

// DeleteContext removes a session record from the distributed backend (if configured) or local store.
func (s *SessionStore) DeleteContext(ctx context.Context, token string) error {
	if s == nil {
		return nil
	}
	if s.backend != nil {
		if err := s.backend.Delete(ctx, HashSessionToken(token)); err != nil {
			return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed session store unavailable").WithCause(err)
		}
		return nil
	}
	s.Delete(token)
	return nil
}

// SessionBackend persists and retrieves active PoP sessions across multiple proxy replicas.
// Keys passed to SessionBackend are SHA-512 digests so raw session tokens are never stored remotely.
type SessionBackend interface {
	Get(ctx context.Context, tokenHash string) (SessionRecord, bool, error)
	Put(ctx context.Context, tokenHash string, rec SessionRecord) error
	Delete(ctx context.Context, tokenHash string) error
}

// HashSessionToken returns a stable SHA-512 hex digest for a session token.
func HashSessionToken(token string) string {
	sum := sha512.Sum512([]byte(token))
	return hex.EncodeToString(sum[:])
}

// RedisSessionBackend stores hashed session records in Redis/Valkey with bounded TTL.
type RedisSessionBackend struct {
	Client    *redisclient.Client
	KeyPrefix string
}

// NewRedisSessionBackend wraps a pooled Redis/Valkey client for multi-replica sessions.
func NewRedisSessionBackend(client *redisclient.Client, keyPrefix string) *RedisSessionBackend {
	if keyPrefix == "" {
		keyPrefix = "elenktis:sess:"
	}
	return &RedisSessionBackend{Client: client, KeyPrefix: keyPrefix}
}

func (r *RedisSessionBackend) prefix() string {
	if r != nil && r.KeyPrefix != "" {
		return r.KeyPrefix
	}
	return "elenktis:sess:"
}

// Get loads a session record by tokenHash from Redis/Valkey.
func (r *RedisSessionBackend) Get(ctx context.Context, tokenHash string) (SessionRecord, bool, error) {
	if r == nil || r.Client == nil {
		return SessionRecord{}, false, fmt.Errorf("redis session backend uninitialized")
	}
	raw, err := r.Client.Get(ctx, r.prefix()+tokenHash)
	if err != nil {
		if stderrors.Is(err, redisclient.ErrNil) {
			return SessionRecord{}, false, nil
		}
		return SessionRecord{}, false, err
	}
	var rec SessionRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return SessionRecord{}, false, err
	}
	return rec, true, nil
}

// Put writes a session record to Redis/Valkey with millisecond TTL derived from ExpiresAt.
func (r *RedisSessionBackend) Put(ctx context.Context, tokenHash string, rec SessionRecord) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis session backend uninitialized")
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	var ttl time.Duration
	if !rec.ExpiresAt.IsZero() {
		ttl = time.Until(rec.ExpiresAt)
		if ttl <= 0 {
			return nil
		}
	}
	return r.Client.SetMillis(ctx, r.prefix()+tokenHash, string(encoded), ttl)
}

// Delete removes a session record from Redis/Valkey.
func (r *RedisSessionBackend) Delete(ctx context.Context, tokenHash string) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis session backend uninitialized")
	}
	return r.Client.Del(ctx, r.prefix()+tokenHash)
}

// Ping verifies Redis/Valkey connectivity for readiness checks.
func (r *RedisSessionBackend) Ping(ctx context.Context) error {
	if r == nil || r.Client == nil {
		return fmt.Errorf("redis session backend uninitialized")
	}
	return r.Client.Ping(ctx)
}

// HTTPSessionBackend delegates session lookup/write/delete to a central cluster state service.
type HTTPSessionBackend struct {
	Endpoint string
	Token    string
	Client   *http.Client

	clientOnce    sync.Once
	defaultClient *http.Client
}

func (h *HTTPSessionBackend) httpClient() *http.Client {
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

type sessionPutReq struct {
	TokenHash string        `json:"token_hash"`
	Record    SessionRecord `json:"record"`
}

// Get fetches a session record from /get?token_hash=...
func (h *HTTPSessionBackend) Get(ctx context.Context, tokenHash string) (SessionRecord, bool, error) {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return SessionRecord{}, false, fmt.Errorf("shared HTTP session endpoint missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Endpoint, "/")+"/get?token_hash="+tokenHash, nil)
	if err != nil {
		return SessionRecord{}, false, err
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return SessionRecord{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return SessionRecord{}, false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SessionRecord{}, false, fmt.Errorf("remote session service returned %d", resp.StatusCode)
	}
	var rec SessionRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&rec); err != nil {
		return SessionRecord{}, false, err
	}
	return rec, true, nil
}

// Put stores a session record via POST /put.
func (h *HTTPSessionBackend) Put(ctx context.Context, tokenHash string, rec SessionRecord) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP session endpoint missing")
	}
	raw, err := json.Marshal(sessionPutReq{TokenHash: tokenHash, Record: rec})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.Endpoint, "/")+"/put", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote session service returned %d", resp.StatusCode)
	}
	return nil
}

// Delete removes a session record via POST /delete.
func (h *HTTPSessionBackend) Delete(ctx context.Context, tokenHash string) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP session endpoint missing")
	}
	raw, _ := json.Marshal(map[string]string{"token_hash": tokenHash})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.Endpoint, "/")+"/delete", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.httpClient().Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("remote session service returned %d", resp.StatusCode)
	}
	return nil
}

// Ping checks remote session service health via GET /healthz.
func (h *HTTPSessionBackend) Ping(ctx context.Context) error {
	if h == nil || strings.TrimSpace(h.Endpoint) == "" {
		return fmt.Errorf("shared HTTP session endpoint missing")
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
		return fmt.Errorf("remote session service unhealthy (%d)", resp.StatusCode)
	}
	return nil
}

// NewSharedSessionHandler serves distributed session get/put/delete/healthz over HTTP.
func NewSharedSessionHandler(backend SessionBackend, authToken string) http.Handler {
	mux := http.NewServeMux()
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if authToken == "" {
			return true
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(authToken)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return false
		}
		return true
	}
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
	mux.HandleFunc("/get", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !checkAuth(w, r) {
			return
		}
		h := r.URL.Query().Get("token_hash")
		if h == "" {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		rec, ok, err := backend.Get(r.Context(), h)
		if err != nil {
			http.Error(w, `{"error":"unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		if !ok {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rec)
	})
	mux.HandleFunc("/put", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !checkAuth(w, r) {
			return
		}
		var req sessionPutReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 32768)).Decode(&req); err != nil || req.TokenHash == "" {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		if err := backend.Put(r.Context(), req.TokenHash, req.Record); err != nil {
			http.Error(w, `{"error":"unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !checkAuth(w, r) {
			return
		}
		var req struct {
			TokenHash string `json:"token_hash"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.TokenHash == "" {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		if err := backend.Delete(r.Context(), req.TokenHash); err != nil {
			http.Error(w, `{"error":"unavailable"}`, http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return mux
}
