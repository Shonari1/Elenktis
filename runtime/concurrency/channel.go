package concurrency

import (
	stdctx "context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"elenktis/runtime/errors"
)

// ErrChannelClosed is returned cleanly when sending to a closed Channel.
var ErrChannelClosed = errors.New(errors.CodeVMTrap, http.StatusConflict, "ChannelClosed")

type channelWaiter struct {
	val     any
	claim   *atomic.Bool // nil for direct waiters; shared by select cases
	signal  chan struct{}
	handoff chan any
	errOut  error
	okOut   bool
}

// Channel is a bounded or unbuffered (capacity == 0) typed message channel
// supporting synchronous rendezvous, idempotent close, and non-spinning select.
type Channel struct {
	mu           sync.Mutex
	capacity     int
	closed       bool
	buf          []any
	sendWaiters  []*channelWaiter
	recvWaiters  []*channelWaiter
	selectWatch  map[uint64]chan struct{}
	nextWatchSeq uint64
}

// NewChannel creates a bounded channel; capacity == 0 selects unbuffered synchronous rendezvous.
func NewChannel(capacity, maxCapacity int) (*Channel, error) {
	if capacity < 0 {
		capacity = 0
	}
	if maxCapacity > 0 && capacity > maxCapacity {
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("channel capacity %d exceeds limit %d", capacity, maxCapacity))
	}
	return &Channel{
		capacity:    capacity,
		selectWatch: make(map[uint64]chan struct{}),
	}, nil
}

// Capacity returns the configured channel buffer size (0 = unbuffered).
func (c *Channel) Capacity() int {
	return c.capacity
}

// IsClosed reports whether the channel has been closed cleanly.
func (c *Channel) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// Close closes the channel idempotently and wakes all blocked senders/receivers/selects.
func (c *Channel) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	sw := c.sendWaiters
	c.sendWaiters = nil
	rw := c.recvWaiters
	c.recvWaiters = nil
	for _, w := range sw {
		w.errOut = ErrChannelClosed
		close(w.signal)
	}
	for _, w := range rw {
		w.okOut = false
		close(w.signal)
	}
	c.notifyWatchersLocked()
	c.mu.Unlock()
	return nil
}

// Send transmits val to the channel, blocking cleanly until delivered, closed, or ctx cancelled.
func (c *Channel) Send(ctx stdctx.Context, val any) error {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	if ctx.Err() != nil {
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "channel send cancelled")
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrChannelClosed
	}
	if c.deliverToWaitingRecvLocked(val) {
		c.mu.Unlock()
		return nil
	}
	if len(c.buf) < c.capacity {
		c.buf = append(c.buf, val)
		c.notifyWatchersLocked()
		c.mu.Unlock()
		return nil
	}

	w := &channelWaiter{
		val:    val,
		signal: make(chan struct{}),
	}
	c.sendWaiters = append(c.sendWaiters, w)
	c.notifyWatchersLocked()
	c.mu.Unlock()

	select {
	case <-w.signal:
		return w.errOut
	case <-ctx.Done():
		c.removeSendWaiter(w)
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "channel send cancelled").WithCause(ctx.Err())
	}
}

// Recv reads one item from the channel; returns (_, false, nil) once closed & drained.
func (c *Channel) Recv(ctx stdctx.Context) (any, bool, error) {
	if ctx == nil {
		ctx = stdctx.Background()
	}
	if ctx.Err() != nil {
		return nil, false, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "channel recv cancelled")
	}

	c.mu.Lock()
	if val, ok := c.popBufferedOrSenderLocked(); ok {
		c.mu.Unlock()
		return val, true, nil
	}
	if c.closed {
		c.mu.Unlock()
		return nil, false, nil
	}

	w := &channelWaiter{
		signal: make(chan struct{}),
	}
	c.recvWaiters = append(c.recvWaiters, w)
	c.notifyWatchersLocked()
	c.mu.Unlock()

	select {
	case <-w.signal:
		return w.val, w.okOut, w.errOut
	case <-ctx.Done():
		c.removeRecvWaiter(w)
		return nil, false, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "channel recv cancelled").WithCause(ctx.Err())
	}
}

// TrySend attempts a non-blocking send, returning (sent, err).
func (c *Channel) TrySend(val any) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false, ErrChannelClosed
	}
	if c.deliverToWaitingRecvLocked(val) {
		return true, nil
	}
	if len(c.buf) < c.capacity {
		c.buf = append(c.buf, val)
		c.notifyWatchersLocked()
		return true, nil
	}
	return false, nil
}

// TryRecv attempts a non-blocking receive, returning (val, closedOrDelivered, hasEvent).
// If hasEvent is false, the channel is open and currently has no buffered item or waiting sender.
func (c *Channel) TryRecv() (val any, ok bool, ready bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if item, got := c.popBufferedOrSenderLocked(); got {
		return item, true, true
	}
	if c.closed {
		return nil, false, true
	}
	return nil, false, false
}

func (c *Channel) deliverToWaitingRecvLocked(val any) bool {
	for len(c.recvWaiters) > 0 {
		rw := c.recvWaiters[0]
		c.recvWaiters = c.recvWaiters[1:]
		rw.val = val
		rw.okOut = true
		close(rw.signal)
		return true
	}
	return false
}

func (c *Channel) popBufferedOrSenderLocked() (any, bool) {
	if len(c.buf) > 0 {
		val := c.buf[0]
		c.buf = c.buf[1:]
		for len(c.sendWaiters) > 0 {
			sw := c.sendWaiters[0]
			c.sendWaiters = c.sendWaiters[1:]
			c.buf = append(c.buf, sw.val)
			close(sw.signal)
			break
		}
		c.notifyWatchersLocked()
		return val, true
	}
	for len(c.sendWaiters) > 0 {
		sw := c.sendWaiters[0]
		c.sendWaiters = c.sendWaiters[1:]
		close(sw.signal)
		c.notifyWatchersLocked()
		return sw.val, true
	}
	return nil, false
}

func (c *Channel) removeSendWaiter(target *channelWaiter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, w := range c.sendWaiters {
		if w == target {
			c.sendWaiters = append(c.sendWaiters[:i], c.sendWaiters[i+1:]...)
			break
		}
	}
}

func (c *Channel) removeRecvWaiter(target *channelWaiter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, w := range c.recvWaiters {
		if w == target {
			c.recvWaiters = append(c.recvWaiters[:i], c.recvWaiters[i+1:]...)
			break
		}
	}
}

func (c *Channel) addWatch(sig chan struct{}) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextWatchSeq++
	id := c.nextWatchSeq
	c.selectWatch[id] = sig
	return id
}

func (c *Channel) removeWatch(id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.selectWatch, id)
}

func (c *Channel) notifyWatchersLocked() {
	for _, ch := range c.selectWatch {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
