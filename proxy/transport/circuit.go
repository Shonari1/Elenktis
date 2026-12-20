package transport

import (
	"sync"
	"time"
)

type breakerState uint8

const (
	stateClosed breakerState = iota
	stateOpen
	stateHalfOpen
)

type circuitBreaker struct {
	mu           sync.Mutex
	maxFailures  int
	cooldown     time.Duration
	state        breakerState
	failures     int
	openedAt     time.Time
	halfOpenUsed bool
}

func newCircuitBreaker(maxFailures int, cooldown time.Duration) *circuitBreaker {
	if maxFailures == 0 {
		maxFailures = 5
	}
	if cooldown <= 0 {
		cooldown = 10 * time.Second
	}
	return &circuitBreaker{
		maxFailures: maxFailures,
		cooldown:    cooldown,
		state:       stateClosed,
	}
}

func (cb *circuitBreaker) allow(now time.Time) bool {
	if cb == nil || cb.maxFailures < 0 {
		return true
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	switch cb.state {
	case stateClosed:
		return true
	case stateOpen:
		if now.Sub(cb.openedAt) >= cb.cooldown {
			cb.state = stateHalfOpen
			cb.halfOpenUsed = true
			return true
		}
		return false
	case stateHalfOpen:
		if cb.halfOpenUsed {
			return false
		}
		cb.halfOpenUsed = true
		return true
	default:
		return true
	}
}

func (cb *circuitBreaker) recordSuccess() {
	if cb == nil || cb.maxFailures < 0 {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures = 0
	cb.state = stateClosed
	cb.halfOpenUsed = false
}

func (cb *circuitBreaker) recordFailure(now time.Time) {
	if cb == nil || cb.maxFailures < 0 {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.state == stateHalfOpen {
		cb.state = stateOpen
		cb.openedAt = now
		cb.halfOpenUsed = false
		return
	}
	cb.failures++
	if cb.failures >= cb.maxFailures {
		cb.state = stateOpen
		cb.openedAt = now
		cb.halfOpenUsed = false
	}
}

// Breaker is a thread-safe circuit breaker with a single-probe half-open guard.
type Breaker struct {
	inner *circuitBreaker
}

// NewBreaker constructs an exported Breaker with default threshold/cooldown when zero.
func NewBreaker(maxFailures int, cooldown time.Duration) *Breaker {
	return &Breaker{inner: newCircuitBreaker(maxFailures, cooldown)}
}

// Allow reports whether a request may proceed at time now.
func (b *Breaker) Allow(now time.Time) bool {
	if b == nil {
		return true
	}
	return b.inner.allow(now)
}

// RecordSuccess resets failure count and closes the breaker.
func (b *Breaker) RecordSuccess() {
	if b == nil {
		return
	}
	b.inner.recordSuccess()
}

// RecordFailure records a failure and opens the breaker when the threshold is reached.
func (b *Breaker) RecordFailure(now time.Time) {
	if b == nil {
		return
	}
	b.inner.recordFailure(now)
}
