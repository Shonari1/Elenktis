package scheduler

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"elenktis/runtime/concurrency"
	"elenktis/runtime/errors"
	"elenktis/vm/memory"
)

// SelectCase describes a VM select operation over a channel or timeout/default.
type SelectCase struct {
	Kind    concurrency.SelectKind
	ChanID  uint64
	SendVal memory.Value
	After   time.Duration
}

// NewChannel creates a bounded or unbuffered (capacity == 0) channel handle.
func (s *Scheduler) NewChannel(capacity int) (uint64, error) {
	ch, err := concurrency.NewChannel(capacity, s.quotas.MaxChannelCapacity)
	if err != nil {
		return 0, err
	}
	id := s.nextChanID.Add(1)
	s.mu.Lock()
	s.channels[id] = ch
	s.mu.Unlock()
	_, err = s.resources.Register("channel", func() error {
		s.mu.Lock()
		delete(s.channels, id)
		s.mu.Unlock()
		return ch.Close()
	})
	if err != nil {
		s.mu.Lock()
		delete(s.channels, id)
		s.mu.Unlock()
		_ = ch.Close()
		return 0, err
	}
	return id, nil
}

// ChanSend transmits val to channel id or returns an explicit error on close/cancel.
func (s *Scheduler) ChanSend(ctx context.Context, id uint64, val memory.Value) error {
	ch, err := s.lookupChannel(id)
	if err != nil {
		return err
	}
	return ch.Send(ctx, val)
}

// ChanRecv pops a value from channel id; returns (_, false, nil) once closed & drained.
func (s *Scheduler) ChanRecv(ctx context.Context, id uint64) (memory.Value, bool, error) {
	ch, err := s.lookupChannel(id)
	if err != nil {
		return memory.Value{}, false, err
	}
	raw, ok, err := ch.Recv(ctx)
	if err != nil {
		return memory.Value{}, false, err
	}
	if !ok {
		return memory.NoneVal(), false, nil
	}
	mv, okVal := raw.(memory.Value)
	if !okVal {
		return memory.UnitVal(), true, nil
	}
	return mv, true, nil
}

// ChanTrySend performs a non-blocking channel send cleanly.
func (s *Scheduler) ChanTrySend(id uint64, val memory.Value) (bool, error) {
	ch, err := s.lookupChannel(id)
	if err != nil {
		return false, err
	}
	return ch.TrySend(val)
}

// ChanTryRecv performs a non-blocking channel receive cleanly.
func (s *Scheduler) ChanTryRecv(id uint64) (memory.Value, bool, bool, error) {
	ch, err := s.lookupChannel(id)
	if err != nil {
		return memory.Value{}, false, false, err
	}
	raw, ok, ready := ch.TryRecv()
	if !ready || !ok {
		return memory.NoneVal(), ok, ready, nil
	}
	mv, _ := raw.(memory.Value)
	return mv, true, true, nil
}

// ChanClose marks channel id closed idempotently while keeping it readable until drained.
// The channel handle is removed from the registry when the scheduler releases resources.
func (s *Scheduler) ChanClose(id uint64) error {
	ch, err := s.lookupChannel(id)
	if err != nil {
		return err
	}
	return ch.Close()
}

// Select executes a non-spinning cancellation-aware select over VM channels/timers.
func (s *Scheduler) Select(ctx context.Context, cases ...SelectCase) (int, memory.Value, bool, error) {
	rc := make([]concurrency.SelectCase, len(cases))
	for i, c := range cases {
		var ch *concurrency.Channel
		if c.Kind == concurrency.SelectRecv || c.Kind == concurrency.SelectSend {
			var err error
			ch, err = s.lookupChannel(c.ChanID)
			if err != nil {
				return -1, memory.Value{}, false, err
			}
		}
		rc[i] = concurrency.SelectCase{
			Kind:    c.Kind,
			Chan:    ch,
			SendVal: c.SendVal,
			After:   c.After,
		}
	}
	res, err := concurrency.Select(ctx, rc...)
	if err != nil {
		return res.Index, memory.Value{}, false, err
	}
	mv, ok := res.Value.(memory.Value)
	if !ok {
		mv = memory.UnitVal()
	}
	return res.Index, mv, res.Ok, nil
}

func (s *Scheduler) lookupChannel(id uint64) (*concurrency.Channel, error) {
	s.mu.Lock()
	ch, ok := s.channels[id]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, fmt.Sprintf("unknown channel #%d", id))
	}
	return ch, nil
}

// NewMutex allocates a VM mutex handle protecting initial value v.
func (s *Scheduler) NewMutex(v memory.Value) uint64 {
	id := s.nextLockID.Add(1)
	s.mu.Lock()
	s.mutexes[id] = concurrency.NewMutex(v)
	s.mu.Unlock()
	return id
}

// LockMutex acquires mutex id and returns its protected value.
func (s *Scheduler) LockMutex(id uint64) (memory.Value, error) {
	return s.LockMutexCtx(context.Background(), id)
}

// LockMutexCtx acquires mutex id cleanly with cancellation support.
func (s *Scheduler) LockMutexCtx(ctx context.Context, id uint64) (memory.Value, error) {
	m, err := s.lookupMutex(id)
	if err != nil {
		return memory.Value{}, err
	}
	raw, err := m.Lock(ctx)
	if err != nil {
		return memory.Value{}, err
	}
	mv, _ := raw.(memory.Value)
	return mv, nil
}

// TryLockMutex attempts non-blocking acquisition of mutex id cleanly.
func (s *Scheduler) TryLockMutex(id uint64) (memory.Value, bool, error) {
	m, err := s.lookupMutex(id)
	if err != nil {
		return memory.Value{}, false, err
	}
	raw, ok := m.TryLock()
	if !ok {
		return memory.Value{}, false, nil
	}
	mv, _ := raw.(memory.Value)
	return mv, true, nil
}

// UnlockMutex releases mutex id cleanly.
func (s *Scheduler) UnlockMutex(id uint64) error {
	m, err := s.lookupMutex(id)
	if err != nil {
		return err
	}
	m.Unlock()
	return nil
}

// DropMutex removes a mutex handle from the scheduler map.
func (s *Scheduler) DropMutex(id uint64) {
	s.mu.Lock()
	delete(s.mutexes, id)
	s.mu.Unlock()
}

// SetMutex updates mutex id's protected value cleanly.
func (s *Scheduler) SetMutex(id uint64, val memory.Value) error {
	m, err := s.lookupMutex(id)
	if err != nil {
		return err
	}
	m.Set(val)
	return nil
}

func (s *Scheduler) lookupMutex(id uint64) (*concurrency.Mutex, error) {
	s.mu.Lock()
	m, ok := s.mutexes[id]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, fmt.Sprintf("unknown mutex #%d", id))
	}
	return m, nil
}

// NewRwLock allocates a VM read-write lock protecting initial value v.
func (s *Scheduler) NewRwLock(v memory.Value) uint64 {
	id := s.nextRwID.Add(1)
	s.mu.Lock()
	s.rwlocks[id] = concurrency.NewRwLock(v)
	s.mu.Unlock()
	return id
}

// RLockRw acquires a shared read lock on rwlock id.
func (s *Scheduler) RLockRw(ctx context.Context, id uint64) (memory.Value, error) {
	rw, err := s.lookupRwLock(id)
	if err != nil {
		return memory.Value{}, err
	}
	raw, err := rw.RLock(ctx)
	if err != nil {
		return memory.Value{}, err
	}
	mv, _ := raw.(memory.Value)
	return mv, nil
}

// RUnlockRw releases a shared read lock on rwlock id.
func (s *Scheduler) RUnlockRw(id uint64) error {
	rw, err := s.lookupRwLock(id)
	if err != nil {
		return err
	}
	rw.RUnlock()
	return nil
}

// LockRw acquires an exclusive write lock on rwlock id.
func (s *Scheduler) LockRw(ctx context.Context, id uint64) (memory.Value, error) {
	rw, err := s.lookupRwLock(id)
	if err != nil {
		return memory.Value{}, err
	}
	raw, err := rw.Lock(ctx)
	if err != nil {
		return memory.Value{}, err
	}
	mv, _ := raw.(memory.Value)
	return mv, nil
}

// UnlockRw releases an exclusive write lock on rwlock id.
func (s *Scheduler) UnlockRw(id uint64) error {
	rw, err := s.lookupRwLock(id)
	if err != nil {
		return err
	}
	rw.Unlock()
	return nil
}

// DropRwLock removes an rwlock handle from the scheduler map.
func (s *Scheduler) DropRwLock(id uint64) {
	s.mu.Lock()
	delete(s.rwlocks, id)
	s.mu.Unlock()
}

// SetRw updates the protected value inside rwlock id cleanly.
func (s *Scheduler) SetRw(id uint64, val memory.Value) error {
	rw, err := s.lookupRwLock(id)
	if err != nil {
		return err
	}
	rw.Set(val)
	return nil
}

func (s *Scheduler) lookupRwLock(id uint64) (*concurrency.RwLock, error) {
	s.mu.Lock()
	rw, ok := s.rwlocks[id]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, fmt.Sprintf("unknown rwlock #%d", id))
	}
	return rw, nil
}

type sharedSlot struct {
	mu    sync.RWMutex
	refs  int64
	alive bool
	val   memory.Value
}

// NewShared wraps v in a thread-safe Shared<T> slot for explicit concurrent sharing.
func (s *Scheduler) NewShared(v memory.Value) uint64 {
	id := s.nextShareID.Add(1)
	s.mu.Lock()
	s.shared[id] = &sharedSlot{refs: 1, alive: true, val: v}
	s.mu.Unlock()
	return id
}

// CloneShared increments strong ref-count cleanly and returns id.
func (s *Scheduler) CloneShared(id uint64) (uint64, error) {
	sl, err := s.lookupShared(id)
	if err != nil {
		return 0, err
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if !sl.alive {
		return 0, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "shared reference dropped")
	}
	sl.refs++
	return id, nil
}

// GetShared reads the shared value safely.
func (s *Scheduler) GetShared(id uint64) (memory.Value, error) {
	sl, err := s.lookupShared(id)
	if err != nil {
		return memory.Value{}, err
	}
	sl.mu.RLock()
	defer sl.mu.RUnlock()
	if !sl.alive {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "shared reference dropped")
	}
	return sl.val, nil
}

// UpgradeWeak attempts to upgrade Weak<T> back to Option<Shared<T>> cleanly.
func (s *Scheduler) UpgradeWeak(id uint64) (uint64, bool) {
	s.mu.Lock()
	sl, ok := s.shared[id]
	s.mu.Unlock()
	if !ok {
		return 0, false
	}
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if !sl.alive || sl.refs <= 0 {
		return 0, false
	}
	sl.refs++
	return id, true
}

// DropShared decrements the strong ref-count for id and removes the slot when it reaches zero.
func (s *Scheduler) DropShared(id uint64) error {
	sl, err := s.lookupShared(id)
	if err != nil {
		return err
	}
	sl.mu.Lock()
	if sl.refs > 0 {
		sl.refs--
	}
	dead := sl.refs <= 0
	if dead {
		sl.alive = false
		sl.val = memory.Value{}
	}
	sl.mu.Unlock()
	if dead {
		s.mu.Lock()
		delete(s.shared, id)
		s.mu.Unlock()
	}
	return nil
}

func (s *Scheduler) lookupShared(id uint64) (*sharedSlot, error) {
	s.mu.Lock()
	sl, ok := s.shared[id]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, fmt.Sprintf("unknown shared handle #%d", id))
	}
	return sl, nil
}
