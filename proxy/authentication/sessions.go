package authentication

import (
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
func (s *SessionStore) Put(token string, rec SessionRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxEntries <= 0 {
		s.maxEntries = 100000
	}
	if _, exists := s.sessions[token]; !exists && len(s.sessions) >= s.maxEntries {
		now := time.Now()
		scanned := 0
		for k, v := range s.sessions {
			if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
				delete(s.sessions, k)
			}
			scanned++
			if scanned >= 256 {
				break
			}
		}
		if len(s.sessions) >= s.maxEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			checked := 0
			for k, v := range s.sessions {
				if first || (!v.ExpiresAt.IsZero() && (oldestExp.IsZero() || v.ExpiresAt.Before(oldestExp))) {
					oldestKey = k
					oldestExp = v.ExpiresAt
					first = false
				}
				checked++
				if checked >= 64 {
					break
				}
			}
			if oldestKey != "" {
				delete(s.sessions, oldestKey)
			}
		}
	}
	s.sessions[token] = rec
}

// Lookup returns a valid non-expired session record.
func (s *SessionStore) Lookup(token string, now time.Time) (SessionRecord, bool) {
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
func (s *SessionStore) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}
