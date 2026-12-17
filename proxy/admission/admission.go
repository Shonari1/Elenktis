package admission

import (
	"context"
	"sync"
	"sync/atomic"

	"elenktis/runtime/errors"
)

// Controller bounds concurrent active requests and waiting queue slots per proxy.
type Controller struct {
	sem     chan struct{}
	queue   chan struct{}
	active  atomic.Int64
	queued  atomic.Int64
	maxConc int64
	maxQ    int64
}

// New creates a bounded admission controller. Zero values use safe conservative minimums.
func New(maxConcurrent, queueCapacity int64) *Controller {
	if maxConcurrent <= 0 {
		maxConcurrent = 1024
	}
	if queueCapacity <= 0 {
		queueCapacity = 256
	}
	return &Controller{
		sem:     make(chan struct{}, maxConcurrent),
		queue:   make(chan struct{}, queueCapacity),
		maxConc: maxConcurrent,
		maxQ:    queueCapacity,
	}
}

// Acquire claims an active execution slot, waiting up to ctx cancellation if the queue has room.
// Excess load returns 503 Service Unavailable immediately (fail closed, zero unbounded buffering).
func (c *Controller) Acquire(ctx context.Context) (func(), error) {
	if c == nil {
		return func() {}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Fast path: immediate execution slot available.
	select {
	case c.sem <- struct{}{}:
		c.active.Add(1)
		return c.releaseFunc(), nil
	default:
	}

	// Bounded wait queue: reject immediately if queue is full.
	select {
	case c.queue <- struct{}{}:
		c.queued.Add(1)
	default:
		return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "proxy admission queue saturated")
	}
	defer func() {
		<-c.queue
		c.queued.Add(-1)
	}()

	select {
	case c.sem <- struct{}{}:
		c.active.Add(1)
		return c.releaseFunc(), nil
	case <-ctx.Done():
		return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "proxy admission timed out waiting for slot").WithCause(ctx.Err())
	}
}

func (c *Controller) releaseFunc() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			<-c.sem
			c.active.Add(-1)
		})
	}
}

// Stats returns current active and queued request counts.
func (c *Controller) Stats() (active, queued int64) {
	if c == nil {
		return 0, 0
	}
	return c.active.Load(), c.queued.Load()
}
