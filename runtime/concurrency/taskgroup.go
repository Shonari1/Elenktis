package concurrency

import (
	stdctx "context"
	"net/http"
	"sync"

	"elenktis/runtime/errors"
)

// TaskGroup implements structured concurrency: child tasks inherit parent context
// and deadlines, any child failure cancels sibling tasks cleanly, and Wait/Close
// always await completion of every spawned child (zero detached tasks).
type TaskGroup struct {
	mu       sync.Mutex
	pool     *Pool
	ctx      stdctx.Context
	cancel   stdctx.CancelFunc
	maxTasks int
	handles  []*TaskHandle
	firstErr error
	closed   bool
}

// NewTaskGroup creates a structured TaskGroup bound to parentCtx and backed by pool.
func NewTaskGroup(parentCtx stdctx.Context, pool *Pool, maxTasks int) *TaskGroup {
	if parentCtx == nil {
		parentCtx = stdctx.Background()
	}
	if pool == nil {
		pool = NewPool(DefaultPoolConfig())
	}
	ctx, cancel := stdctx.WithCancel(parentCtx)
	return &TaskGroup{
		pool:     pool,
		ctx:      ctx,
		cancel:   cancel,
		maxTasks: maxTasks,
	}
}

// Spawn launches a structured child task inside this TaskGroup.
// If fn returns a non-nil error or panics, all sibling tasks are cancelled immediately.
func (g *TaskGroup) Spawn(fn func(stdctx.Context) (any, error)) (*TaskHandle, error) {
	if fn == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot spawn nil TaskGroup task")
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "TaskGroup is closed")
	}
	if g.maxTasks > 0 && len(g.handles) >= g.maxTasks {
		g.mu.Unlock()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "TaskGroup child task limit exceeded")
	}
	g.mu.Unlock()

	h, err := g.pool.Submit(g.ctx, func(childCtx stdctx.Context) (any, error) {
		val, runErr := fn(childCtx)
		if runErr != nil {
			g.recordErrorAndCancel(runErr)
		}
		return val, runErr
	})
	if err != nil {
		return nil, err
	}

	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		h.Cancel()
		_, _ = h.Await(stdctx.Background())
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "TaskGroup closed during spawn")
	}
	g.handles = append(g.handles, h)
	g.mu.Unlock()
	return h, nil
}

func (g *TaskGroup) recordErrorAndCancel(err error) {
	if err == nil {
		return
	}
	g.mu.Lock()
	if g.firstErr == nil {
		g.firstErr = err
	}
	g.mu.Unlock()
	g.cancel()
}

// Wait blocks until all spawned children in the TaskGroup complete, returning
// the values in spawn order or the first child error encountered.
func (g *TaskGroup) Wait(waitCtx stdctx.Context) ([]any, error) {
	if waitCtx == nil {
		waitCtx = stdctx.Background()
	}
	g.mu.Lock()
	handles := append([]*TaskHandle(nil), g.handles...)
	g.mu.Unlock()

	results := make([]any, len(handles))
	for i, h := range handles {
		val, err := h.Await(waitCtx)
		if err != nil {
			g.recordErrorAndCancel(err)
			// Drain remaining siblings cleanly so no child outlives Wait().
			for j := i + 1; j < len(handles); j++ {
				handles[j].Cancel()
				_, _ = handles[j].Await(stdctx.Background())
			}
			g.mu.Lock()
			outErr := g.firstErr
			g.mu.Unlock()
			return nil, outErr
		}
		results[i] = val
	}

	g.mu.Lock()
	outErr := g.firstErr
	g.mu.Unlock()
	if outErr != nil {
		return nil, outErr
	}
	return results, nil
}

// Cancel cancels all child tasks in this group immediately.
func (g *TaskGroup) Cancel() {
	g.cancel()
	g.mu.Lock()
	handles := append([]*TaskHandle(nil), g.handles...)
	g.mu.Unlock()
	for _, h := range handles {
		h.Cancel()
	}
}

// Close satisfies the Close contract: cancels remaining work and awaits every child cleanly.
func (g *TaskGroup) Close() error {
	g.mu.Lock()
	g.closed = true
	handles := append([]*TaskHandle(nil), g.handles...)
	g.mu.Unlock()
	g.cancel()
	for _, h := range handles {
		h.Cancel()
		_, _ = h.Await(stdctx.Background())
	}
	return nil
}

// ChildCount returns how many tasks have been spawned in this group.
func (g *TaskGroup) ChildCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.handles)
}
