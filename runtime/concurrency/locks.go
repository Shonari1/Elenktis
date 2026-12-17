package concurrency

import (
	stdctx "context"
	"net/http"
	"sync"

	"elenktis/runtime/errors"
)

// Mutex is a cancellation-aware mutual exclusion guard protecting an inner value.
type Mutex struct {
	mu     sync.Mutex
	locked bool
	val    any
	wait   chan struct{}
}

// NewMutex constructs a Mutex guarding initial.
func NewMutex(initial any) *Mutex {
	return &Mutex{
		val:  initial,
		wait: make(chan struct{}),
	}
}

// Lock acquires the mutex or returns a cancellation error if ctx expires first.
func (m *Mutex) Lock(ctx stdctx.Context) (any, error) {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	for {
		if ctx.Err() != nil {
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "mutex lock cancelled").WithCause(ctx.Err())
		}
		m.mu.Lock()
		if !m.locked {
			m.locked = true
			v := m.val
			m.mu.Unlock()
			return v, nil
		}
		w := m.wait
		m.mu.Unlock()

		select {
		case <-w:
		case <-ctx.Done():
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "mutex lock cancelled").WithCause(ctx.Err())
		}
	}
}

// TryLock attempts non-blocking acquisition cleanly.
func (m *Mutex) TryLock() (any, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locked {
		return nil, false
	}
	m.locked = true
	return m.val, true
}

// Unlock releases the mutex idempotently and wakes waiting acquirers.
func (m *Mutex) Unlock() {
	m.mu.Lock()
	if m.locked {
		m.locked = false
		close(m.wait)
		m.wait = make(chan struct{})
	}
	m.mu.Unlock()
}

// Set updates the guarded value cleanly while locked or exclusively owned.
func (m *Mutex) Set(val any) {
	m.mu.Lock()
	m.val = val
	m.mu.Unlock()
}

// Get reads the guarded value cleanly.
func (m *Mutex) Get() any {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.val
}

// RwLock is a cancellation-aware multiple-reader / single-writer lock guarding an inner value.
type RwLock struct {
	mu      sync.Mutex
	readers int
	writer  bool
	val     any
	wait    chan struct{}
}

// NewRwLock constructs an RwLock protecting initial.
func NewRwLock(initial any) *RwLock {
	return &RwLock{
		val:  initial,
		wait: make(chan struct{}),
	}
}

// RLock acquires a shared read lock cleanly.
func (rw *RwLock) RLock(ctx stdctx.Context) (any, error) {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	for {
		if ctx.Err() != nil {
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "rwlock rlock cancelled").WithCause(ctx.Err())
		}
		rw.mu.Lock()
		if !rw.writer {
			rw.readers++
			v := rw.val
			rw.mu.Unlock()
			return v, nil
		}
		w := rw.wait
		rw.mu.Unlock()

		select {
		case <-w:
		case <-ctx.Done():
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "rwlock rlock cancelled").WithCause(ctx.Err())
		}
	}
}

// RUnlock releases one shared read hold cleanly.
func (rw *RwLock) RUnlock() {
	rw.mu.Lock()
	if rw.readers > 0 {
		rw.readers--
		if rw.readers == 0 {
			close(rw.wait)
			rw.wait = make(chan struct{})
		}
	}
	rw.mu.Unlock()
}

// Lock acquires an exclusive write lock cleanly.
func (rw *RwLock) Lock(ctx stdctx.Context) (any, error) {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	for {
		if ctx.Err() != nil {
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "rwlock write lock cancelled").WithCause(ctx.Err())
		}
		rw.mu.Lock()
		if !rw.writer && rw.readers == 0 {
			rw.writer = true
			v := rw.val
			rw.mu.Unlock()
			return v, nil
		}
		w := rw.wait
		rw.mu.Unlock()

		select {
		case <-w:
		case <-ctx.Done():
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "rwlock write lock cancelled").WithCause(ctx.Err())
		}
	}
}

// Unlock releases an exclusive write hold cleanly.
func (rw *RwLock) Unlock() {
	rw.mu.Lock()
	if rw.writer {
		rw.writer = false
		close(rw.wait)
		rw.wait = make(chan struct{})
	}
	rw.mu.Unlock()
}

// Set updates the guarded value cleanly.
func (rw *RwLock) Set(val any) {
	rw.mu.Lock()
	rw.val = val
	rw.mu.Unlock()
}

// Get reads the guarded value cleanly.
func (rw *RwLock) Get() any {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	return rw.val
}
