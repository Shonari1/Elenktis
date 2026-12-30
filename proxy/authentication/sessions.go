package authentication

import (
	"context"
	"sync"
	"time"
)

// SessionRecord maps an active session token to its authenticated Identity and PoP key.
type SessionRecord struct {
	Identity  Identity
	ExpiresAt time.Time
}

// SessionStore stores active PoP sessions in memory or delegates to a shared SessionBackend.
type SessionStore struct {
	mu         sync.RWMutex
	maxEntries int
	sessions   map[string]SessionRecord
	backend    SessionBackend
}

// NewSessionStore creates a thread-safe bounded session registry.
func NewSessionStore() *SessionStore {
	return NewBoundedSessionStore(100000)
}

// NewBoundedSessionStore creates a thread-safe session registry bounded to maxEntries.
func NewBoundedSessionStore(maxEntries int) *SessionStore {
	return NewDistributedSessionStore(maxEntries, nil)
}

// NewDistributedSessionStore creates a session store backed by a shared cluster SessionBackend.
func NewDistributedSessionStore(maxEntries int, backend SessionBackend) *SessionStore {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	return &SessionStore{
		maxEntries: maxEntries,
		sessions:   make(map[string]SessionRecord),
		backend:    backend,
	}
}

// Put registers or updates a session token with expiration and identity binding.
// When a distributed backend is configured, it writes directly to that backend.
// When the local store is saturated with active (non-expired) sessions, new entries are rejected
// rather than evicting valid active sessions.
func (s *SessionStore) Put(token string, rec SessionRecord) {
	if s == nil {
		return
	}
	if s.backend != nil {
		_ = s.backend.Put(context.Background(), HashSessionToken(token), rec)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxEntries <= 0 {
		s.maxEntries = 100000
	}
	if _, exists := s.sessions[token]; !exists && len(s.sessions) >= s.maxEntries {
		now := time.Now()
		for k, v := range s.sessions {
			if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
				delete(s.sessions, k)
			}
		}
		if len(s.sessions) >= s.maxEntries {
			// Refuse to evict active non-expired sessions on flood.
			return
		}
	}
	s.sessions[token] = rec
}

// Lookup returns a valid non-expired session record.
// When a distributed backend is configured, it reads directly from that backend (fail-closed on error).
func (s *SessionStore) Lookup(token string, now time.Time) (SessionRecord, bool) {
	if s == nil {
		return SessionRecord{}, false
	}
	if s.backend != nil {
		rec, ok, err := s.backend.Get(context.Background(), HashSessionToken(token))
		if err != nil || !ok {
			return SessionRecord{}, false
		}
		if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
			return SessionRecord{}, false
		}
		return rec, true
	}
	s.mu.RLock()
	rec, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok {
		return SessionRecord{}, false
	}
	if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
		s.mu.Lock()
		if cur, ok2 := s.sessions[token]; ok2 && !cur.ExpiresAt.IsZero() && now.After(cur.ExpiresAt) {
			delete(s.sessions, token)
		}
		s.mu.Unlock()
		return SessionRecord{}, false
	}
	return rec, true
}

// Delete removes a session token (e.g. logout/revocation).
// When a distributed backend is configured, it deletes from that backend.
func (s *SessionStore) Delete(token string) {
	if s == nil {
		return
	}
	if s.backend != nil {
		_ = s.backend.Delete(context.Background(), HashSessionToken(token))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}
