package context

import (
	stdctx "context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/runtime/errors"
)

// DefaultMaxTimers caps simultaneously tracked wheel timers to prevent unbounded timer growth.
const DefaultMaxTimers = 4096

// ExecContext represents a bounded cancellation and deadline tree node for Elenktis execution.
type ExecContext struct {
	std       stdctx.Context
	cancel    stdctx.CancelCauseFunc
	wheelStop func()
	hasDead   bool
	deadline  time.Time
	children  atomic.Int64
}

// NewRoot creates a root execution context with an optional relative deadline (> 0).
func NewRoot(timeout time.Duration) *ExecContext {
	var base stdctx.Context
	var cancel stdctx.CancelCauseFunc
	var dl time.Time
	hasDead := false

	if timeout > 0 {
		dl = time.Now().Add(timeout)
		hasDead = true
		var deadCancel stdctx.CancelFunc
		base, deadCancel = stdctx.WithDeadline(stdctx.Background(), dl)
		var causeCancel stdctx.CancelCauseFunc
		base, causeCancel = stdctx.WithCancelCause(base)
		cancel = func(cause error) {
			causeCancel(cause)
			deadCancel()
		}
	} else {
		base, cancel = stdctx.WithCancelCause(stdctx.Background())
	}

	return &ExecContext{
		std:      base,
		cancel:   cancel,
		hasDead:  hasDead,
		deadline: dl,
	}
}

// FromStd wraps an existing standard Go context in an ExecContext.
func FromStd(parent stdctx.Context) *ExecContext {
	if parent == nil {
		parent = stdctx.Background()
	}
	dl, hasDead := parent.Deadline()
	base, cancel := stdctx.WithCancelCause(parent)
	return &ExecContext{
		std:      base,
		cancel:   cancel,
		hasDead:  hasDead,
		deadline: dl,
	}
}

// WithCancel derives a cancellable child context inheriting parent's deadline and cancellation.
func WithCancel(parent *ExecContext) *ExecContext {
	if parent == nil {
		return NewRoot(0)
	}
	parent.children.Add(1)
	base, causeCancel := stdctx.WithCancelCause(parent.std)
	var once sync.Once
	return &ExecContext{
		std: base,
		cancel: func(cause error) {
			once.Do(func() {
				causeCancel(cause)
				parent.children.Add(-1)
			})
		},
		hasDead:  parent.hasDead,
		deadline: parent.deadline,
	}
}

// WithTimeout derives a child context bounded by the earlier of parent's deadline or time.Now().Add(d).
func WithTimeout(parent *ExecContext, d time.Duration) *ExecContext {
	return WithDeadline(parent, time.Now().Add(d))
}

// WithDeadline derives a child context whose deadline never exceeds parent's deadline.
func WithDeadline(parent *ExecContext, target time.Time) *ExecContext {
	if parent == nil {
		parent = NewRoot(0)
	}
	effective := target
	if parent.hasDead && parent.deadline.Before(effective) {
		effective = parent.deadline
	}
	parent.children.Add(1)
	dctx, dcancel := stdctx.WithDeadline(parent.std, effective)
	base, causeCancel := stdctx.WithCancelCause(dctx)
	var once sync.Once
	return &ExecContext{
		std: base,
		cancel: func(cause error) {
			once.Do(func() {
				causeCancel(cause)
				dcancel()
				parent.children.Add(-1)
			})
		},
		hasDead:  true,
		deadline: effective,
	}
}

// Cancel cancels this context and all descendant contexts with reason.
func (c *ExecContext) Cancel(reason error) {
	if c == nil || c.cancel == nil {
		return
	}
	if reason == nil {
		reason = errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "execution cancelled")
	}
	if c.wheelStop != nil {
		c.wheelStop()
	}
	c.cancel(reason)
}

// Std returns the underlying Go context for interop with stdlib/VM primitives.
func (c *ExecContext) Std() stdctx.Context {
	if c == nil || c.std == nil {
		return stdctx.Background()
	}
	return c.std
}

// Done returns the cancellation signal channel.
func (c *ExecContext) Done() <-chan struct{} {
	return c.Std().Done()
}

// IsCancelled reports whether the context has been cancelled or expired.
func (c *ExecContext) IsCancelled() bool {
	if c == nil || c.std == nil {
		return false
	}
	return c.std.Err() != nil
}

// Err returns the cancellation or deadline error cleanly.
func (c *ExecContext) Err() error {
	if c == nil || c.std == nil {
		return nil
	}
	if cause := stdctx.Cause(c.std); cause != nil {
		return cause
	}
	return c.std.Err()
}

// Deadline returns the inherited effective deadline if set.
func (c *ExecContext) Deadline() (time.Time, bool) {
	if c == nil {
		return time.Time{}, false
	}
	return c.deadline, c.hasDead
}

// Remaining returns the remaining time until deadline (0 if already expired or unset).
func (c *ExecContext) Remaining() time.Duration {
	if c == nil || !c.hasDead {
		return 0
	}
	rem := time.Until(c.deadline)
	if rem < 0 {
		return 0
	}
	return rem
}

type wheelTimer struct {
	id       uint64
	deadline time.Time
	fn       func()
	stopped  bool
}

// DeadlineWheel manages bounded timer callbacks on a single tick goroutine,
// avoiding unbounded per-timer goroutines during cancellation/timeout storms.
type DeadlineWheel struct {
	mu        sync.Mutex
	maxTimers int
	tick      time.Duration
	nextID    uint64
	timers    map[uint64]*wheelTimer
	stopCh    chan struct{}
	doneCh    chan struct{}
	closed    bool
}

// NewDeadlineWheel starts a bounded deadline wheel ticking at interval.
func NewDeadlineWheel(tick time.Duration, maxTimers int) *DeadlineWheel {
	if tick <= 0 {
		tick = 5 * time.Millisecond
	}
	if maxTimers <= 0 {
		maxTimers = DefaultMaxTimers
	}
	w := &DeadlineWheel{
		maxTimers: maxTimers,
		tick:      tick,
		timers:    make(map[uint64]*wheelTimer),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	go w.loop()
	return w
}

func (w *DeadlineWheel) loop() {
	defer close(w.doneCh)
	tk := time.NewTicker(w.tick)
	defer tk.Stop()
	for {
		select {
		case <-w.stopCh:
			return
		case now := <-tk.C:
			w.fireDue(now)
		}
	}
}

func (w *DeadlineWheel) fireDue(now time.Time) {
	var due []*wheelTimer
	w.mu.Lock()
	for id, t := range w.timers {
		if t.stopped {
			delete(w.timers, id)
			continue
		}
		if !t.deadline.After(now) {
			due = append(due, t)
			delete(w.timers, id)
		}
	}
	w.mu.Unlock()
	for _, t := range due {
		if t.fn != nil {
			t.fn()
		}
	}
}

// Schedule registers fn to run when at is reached, returning an idempotent cancel closure.
func (w *DeadlineWheel) Schedule(at time.Time, fn func()) (func(), error) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return func() {}, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "deadline wheel is closed")
	}
	if len(w.timers) >= w.maxTimers {
		w.mu.Unlock()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("deadline wheel timer limit %d exceeded", w.maxTimers))
	}
	w.nextID++
	id := w.nextID
	wt := &wheelTimer{id: id, deadline: at, fn: fn}
	w.timers[id] = wt
	w.mu.Unlock()

	return func() {
		w.mu.Lock()
		wt.stopped = true
		delete(w.timers, id)
		w.mu.Unlock()
	}, nil
}

// ActiveTimers returns the count of pending timers cleanly.
func (w *DeadlineWheel) ActiveTimers() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.timers)
}

// Close shuts down the deadline wheel cleanly.
func (w *DeadlineWheel) Close() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	w.timers = make(map[uint64]*wheelTimer)
	close(w.stopCh)
	w.mu.Unlock()
	<-w.doneCh
}
