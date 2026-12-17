package concurrency

import (
	stdctx "context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"elenktis/runtime/errors"
)

// PoolConfig configures bounded task and queue limits for a Pool.
type PoolConfig struct {
	MaxWorkers int
	MaxTasks   int
	QueueSize  int
}

// DefaultPoolConfig returns bounded defaults aligned with VM limits.
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MaxWorkers: 256,
		MaxTasks:   256,
		QueueSize:  256,
	}
}

// TaskHandle represents a submitted panic-isolated async task.
type TaskHandle struct {
	ID     uint64
	cancel stdctx.CancelFunc
	done   chan struct{}
	val    any
	err    error
}

// Await blocks until the task completes or ctx is cancelled.
func (h *TaskHandle) Await(ctx stdctx.Context) (any, error) {
	if h == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot await nil task")
	}
	if ctx == nil {
		ctx = stdctx.Background()
	}
	select {
	case <-h.done:
		return h.val, h.err
	case <-ctx.Done():
		h.cancel()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			"task await interrupted by cancellation").WithCause(ctx.Err())
	}
}

// Cancel cancels this task cleanly.
func (h *TaskHandle) Cancel() {
	if h != nil && h.cancel != nil {
		h.cancel()
	}
}

// Done returns the completion channel cleanly.
func (h *TaskHandle) Done() <-chan struct{} {
	return h.done
}

type queuedTask struct {
	ctx    stdctx.Context
	handle *TaskHandle
	fn     func(stdctx.Context) (any, error)
}

// Pool runs async tasks with bounded worker concurrency, bounded ready queues,
// and per-task panic recovery boundaries.
type Pool struct {
	mu         sync.Mutex
	cfg        PoolConfig
	nextID     atomic.Uint64
	queue      chan queuedTask
	workers    int
	idle       int
	active     int
	closed     bool
	stopCh     chan struct{}
	wg         sync.WaitGroup
	allHandles map[uint64]*TaskHandle
}

// NewPool constructs a bounded task worker pool.
func NewPool(cfg PoolConfig) *Pool {
	def := DefaultPoolConfig()
	if cfg.MaxTasks <= 0 {
		cfg.MaxTasks = def.MaxTasks
	}
	if cfg.MaxWorkers <= 0 || cfg.MaxWorkers > cfg.MaxTasks {
		cfg.MaxWorkers = cfg.MaxTasks
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = cfg.MaxTasks
	}
	return &Pool{
		cfg:        cfg,
		queue:      make(chan queuedTask, cfg.QueueSize),
		stopCh:     make(chan struct{}),
		allHandles: make(map[uint64]*TaskHandle),
	}
}

// Submit schedules fn inside a panic-isolated, cancellation-aware task handle.
func (p *Pool) Submit(ctx stdctx.Context, fn func(stdctx.Context) (any, error)) (*TaskHandle, error) {
	if fn == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot spawn nil task function")
	}
	if ctx == nil {
		ctx = stdctx.Background()
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "scheduler pool is closed")
	}
	if p.active >= p.cfg.MaxTasks {
		p.mu.Unlock()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("task limit %d exceeded", p.cfg.MaxTasks))
	}
	id := p.nextID.Add(1)
	childCtx, cancel := stdctx.WithCancel(ctx)
	h := &TaskHandle{
		ID:     id,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	p.active++
	p.allHandles[id] = h
	needWorker := p.idle == 0 && p.workers < p.cfg.MaxWorkers
	if needWorker {
		p.workers++
		p.wg.Add(1)
		go p.workerLoop()
	}
	p.mu.Unlock()

	qt := queuedTask{ctx: childCtx, handle: h, fn: fn}
	select {
	case p.queue <- qt:
		return h, nil
	default:
		cancel()
		p.mu.Lock()
		p.active--
		delete(p.allHandles, id)
		p.mu.Unlock()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("scheduler ready queue limit %d exceeded", p.cfg.QueueSize))
	}
}

func (p *Pool) workerLoop() {
	defer p.wg.Done()
	for {
		p.mu.Lock()
		p.idle++
		p.mu.Unlock()

		var qt queuedTask
		select {
		case <-p.stopCh:
			p.mu.Lock()
			p.idle--
			p.workers--
			p.mu.Unlock()
			return
		case qt = <-p.queue:
			p.mu.Lock()
			p.idle--
			p.mu.Unlock()
		}

		p.execTask(qt)
	}
}

func (p *Pool) execTask(qt queuedTask) {
	defer func() {
		if rec := recover(); rec != nil {
			qt.handle.val = nil
			qt.handle.err = errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("task #%d panicked safely: %v", qt.handle.ID, rec))
		}
		qt.handle.cancel()
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
		close(qt.handle.done)
	}()

	if qt.ctx.Err() != nil {
		qt.handle.err = errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			"task cancelled before start").WithCause(qt.ctx.Err())
		return
	}
	qt.handle.val, qt.handle.err = qt.fn(qt.ctx)
}

// Lookup returns the tracked handle for id if present.
func (p *Pool) Lookup(id uint64) (*TaskHandle, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h, ok := p.allHandles[id]
	return h, ok
}

// ActiveTasks returns the number of active/queued tasks cleanly.
func (p *Pool) ActiveTasks() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.active
}

// QueueDepth returns the current number of waiting tasks in the ready queue.
func (p *Pool) QueueDepth() int {
	if p == nil {
		return 0
	}
	return len(p.queue)
}

// CancelAll cancels all tracked active tasks without closing the pool.
func (p *Pool) CancelAll() {
	p.mu.Lock()
	handles := make([]*TaskHandle, 0, len(p.allHandles))
	for _, h := range p.allHandles {
		handles = append(handles, h)
	}
	p.mu.Unlock()
	for _, h := range handles {
		h.Cancel()
	}
}

// Close cancels all tasks and stops all pool workers cleanly.
func (p *Pool) Close() {
	p.CancelAll()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.stopCh)
	p.mu.Unlock()
	p.wg.Wait()
}
