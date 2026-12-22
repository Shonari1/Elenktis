package authentication

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"fmt"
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
	ttl := 24 * time.Hour
	if !rec.ExpiresAt.IsZero() {
		ttl = time.Until(rec.ExpiresAt)
		if ttl <= 0 {
			return nil
		}
		if ttl > 7*24*time.Hour {
			ttl = 7 * 24 * time.Hour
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
