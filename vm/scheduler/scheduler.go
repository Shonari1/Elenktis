// Package scheduler implements bounded cooperative task scheduling, panic-isolated
// child task execution, structured TaskGroups, and deterministic resource cleanup for the VM.
package scheduler

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/runtime/concurrency"
	rtctx "elenktis/runtime/context"
	"elenktis/runtime/errors"
	"elenktis/runtime/resources"
	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

type ctxKey struct{}

// WithScheduler binds s to ctx so host capabilities share the active VM scheduler and resource registry.
func WithScheduler(ctx context.Context, s *Scheduler) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ctxKey{}, s)
}

// FromContext retrieves the bound VM Scheduler from ctx if present.
func FromContext(ctx context.Context) (*Scheduler, bool) {
	if ctx == nil {
		return nil, false
	}
	s, ok := ctx.Value(ctxKey{}).(*Scheduler)
	return s, ok && s != nil
}

// Scheduler enforces bounded task/channel/resource quotas and coordinates async VM tasks.
type Scheduler struct {
	mu          sync.Mutex
	quotas      limits.Quotas
	pool        *concurrency.Pool
	wheel       *rtctx.DeadlineWheel
	resources   *resources.Registry
	groups      map[uint64]*concurrency.TaskGroup
	channels    map[uint64]*concurrency.Channel
	mutexes     map[uint64]*concurrency.Mutex
	rwlocks     map[uint64]*concurrency.RwLock
	shared      map[uint64]*sharedSlot
	nextGroupID atomic.Uint64
	nextChanID  atomic.Uint64
	nextLockID  atomic.Uint64
	nextRwID    atomic.Uint64
	nextShareID atomic.Uint64
	closed      bool
}

// New constructs a bounded VM task and synchronization scheduler backed by runtime/concurrency.
func New(q limits.Quotas) *Scheduler {
	def := limits.DefaultQuotas()
	if q.MaxTasks <= 0 {
		q.MaxTasks = def.MaxTasks
	}
	if q.MaxWorkers <= 0 {
		q.MaxWorkers = q.MaxTasks
	}
	if q.MaxTimers <= 0 {
		q.MaxTimers = def.MaxTimers
	}
	if q.MaxChannelCapacity <= 0 {
		q.MaxChannelCapacity = def.MaxChannelCapacity
	}
	pool := concurrency.NewPool(concurrency.PoolConfig{
		MaxWorkers: q.MaxWorkers,
		MaxTasks:   q.MaxTasks,
		QueueSize:  q.MaxTasks,
	})
	return &Scheduler{
		quotas:    q,
		pool:      pool,
		wheel:     rtctx.NewDeadlineWheel(5*time.Millisecond, q.MaxTimers),
		resources: resources.NewRegistry(resources.DefaultMaxResources),
		groups:    make(map[uint64]*concurrency.TaskGroup),
		channels:  make(map[uint64]*concurrency.Channel),
		mutexes:   make(map[uint64]*concurrency.Mutex),
		rwlocks:   make(map[uint64]*concurrency.RwLock),
		shared:    make(map[uint64]*sharedSlot),
	}
}

// Quotas returns the active VM scheduler limits.
func (s *Scheduler) Quotas() limits.Quotas {
	return s.quotas
}

// DeadlineWheel returns the bounded deadline wheel owned by this scheduler.
func (s *Scheduler) DeadlineWheel() *rtctx.DeadlineWheel {
	return s.wheel
}

// Spawn launches fn inside a bounded panic-isolated task context.
func (s *Scheduler) Spawn(ctx context.Context, fn func(context.Context) (memory.Value, error)) (uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	h, err := s.pool.Submit(WithScheduler(ctx, s), func(c context.Context) (any, error) {
		return fn(WithScheduler(c, s))
	})
	if err != nil {
		return 0, err
	}
	return h.ID, nil
}

// Await blocks until task id finishes or ctx is cancelled.
func (s *Scheduler) Await(ctx context.Context, id uint64) (memory.Value, error) {
	h, ok := s.pool.Lookup(id)
	if !ok {
		return memory.Value{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("unknown task handle #%d", id))
	}
	v, err := h.Await(ctx)
	if err != nil {
		return memory.Value{}, err
	}
	mv, ok := v.(memory.Value)
	if !ok {
		return memory.UnitVal(), nil
	}
	return mv, nil
}

// CancelAll cancels every tracked child task and task group cleanly.
func (s *Scheduler) CancelAll() {
	s.pool.CancelAll()
	s.mu.Lock()
	groups := make([]*concurrency.TaskGroup, 0, len(s.groups))
	for _, g := range s.groups {
		groups = append(groups, g)
	}
	s.mu.Unlock()
	for _, g := range groups {
		g.Cancel()
	}
}

// NewTaskGroup allocates a structured concurrency TaskGroup inheriting ctx.
func (s *Scheduler) NewTaskGroup(ctx context.Context) (uint64, error) {
	id := s.nextGroupID.Add(1)
	g := concurrency.NewTaskGroup(WithScheduler(ctx, s), s.pool, s.quotas.MaxTasks)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = g.Close()
		return 0, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "scheduler is closed")
	}
	s.groups[id] = g
	s.mu.Unlock()

	if _, err := s.resources.Register("task_group", g.Close); err != nil {
		_ = g.Close()
		s.mu.Lock()
		delete(s.groups, id)
		s.mu.Unlock()
		return 0, err
	}
	return id, nil
}

// GroupSpawn launches a child task inside structured TaskGroup groupID.
func (s *Scheduler) GroupSpawn(groupID uint64, fn func(context.Context) (memory.Value, error)) (uint64, error) {
	g, err := s.lookupGroup(groupID)
	if err != nil {
		return 0, err
	}
	h, err := g.Spawn(func(c context.Context) (any, error) {
		return fn(WithScheduler(c, s))
	})
	if err != nil {
		return 0, err
	}
	return h.ID, nil
}

// GroupWait waits for all tasks in TaskGroup groupID, cancelling siblings on first failure.
func (s *Scheduler) GroupWait(ctx context.Context, groupID uint64) ([]memory.Value, error) {
	g, err := s.lookupGroup(groupID)
	if err != nil {
		return nil, err
	}
	raw, err := g.Wait(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]memory.Value, len(raw))
	for i, item := range raw {
		if mv, ok := item.(memory.Value); ok {
			out[i] = mv
		} else {
			out[i] = memory.UnitVal()
		}
	}
	return out, nil
}

// GroupCancel cancels all children in TaskGroup groupID immediately.
func (s *Scheduler) GroupCancel(groupID uint64) error {
	g, err := s.lookupGroup(groupID)
	if err != nil {
		return err
	}
	g.Cancel()
	return nil
}

// GroupClose cancels remaining tasks, waits for every child in groupID, and removes it from the registry.
func (s *Scheduler) GroupClose(groupID uint64) error {
	s.mu.Lock()
	g, ok := s.groups[groupID]
	if ok {
		delete(s.groups, groupID)
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	return g.Close()
}

func (s *Scheduler) lookupGroup(id uint64) (*concurrency.TaskGroup, error) {
	s.mu.Lock()
	g, ok := s.groups[id]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, fmt.Sprintf("unknown task group #%d", id))
	}
	return g, nil
}

// RegisterResource binds an open resource closer so VM shutdown cleans it up deterministically.
func (s *Scheduler) RegisterResource(kind string, closer func() error) (uint64, error) {
	return s.resources.Register(kind, closer)
}

// CloseResource closes a registered resource handle idempotently.
func (s *Scheduler) CloseResource(id uint64) error {
	return s.resources.CloseHandle(id)
}

// ActiveResources returns the count of currently open tracked runtime resources.
func (s *Scheduler) ActiveResources() int {
	return s.resources.ActiveCount()
}

// PoolStats returns active task count and ready queue depth cleanly.
func (s *Scheduler) PoolStats() (activeTasks, queueDepth int) {
	if s == nil || s.pool == nil {
		return 0, 0
	}
	return s.pool.ActiveTasks(), s.pool.QueueDepth()
}

// Close cancels all tasks, waits for workers, stops timers, and closes open resources in LIFO order.
func (s *Scheduler) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	s.CancelAll()
	err := s.resources.CloseAll()
	s.pool.Close()
	s.wheel.Close()
	return err
}
