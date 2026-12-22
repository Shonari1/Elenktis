package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/http"
	"sync"
	"time"

	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
)

// retryBudget tracks retry ratio so retries never amplify upstream outages.
type retryBudget struct {
	mu      sync.Mutex
	tokens  float64
	maxTok  float64
	lastRef time.Time
}

func (b *retryBudget) allow(percent int, now time.Time) bool {
	if percent <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxTok == 0 {
		b.maxTok = 10
		b.tokens = 10
		b.lastRef = now
	}
	// Record one primary request credit (scaled by budget percent, capped).
	credit := float64(percent) / 100.0
	if credit < 0.05 {
		credit = 0.05
	}
	b.tokens += credit
	if b.tokens > b.maxTok {
		b.tokens = b.maxTok
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

func (b *retryBudget) recordPrimary(percent int) {
	if percent <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.maxTok == 0 {
		b.maxTok = 10
		b.tokens = 10
	}
	b.tokens += float64(percent) / 100.0
	if b.tokens > b.maxTok {
		b.tokens = b.maxTok
	}
}

var defaultRetryBudget = &retryBudget{}

// ForwardOrStreamWithRetry wraps ForwardOrStream with opt-in, circuit-breaker-aware retries
// strictly limited to idempotent GET and HEAD requests.
func (p *Pool) ForwardOrStreamWithRetry(
	ctx context.Context,
	dest *backend.Destination,
	req *ForwardRequest,
	maxRespBytes uint64,
	spec *blueprint.RetryPolicySpec,
) (*StreamResult, error) {
	if spec == nil || !spec.Enabled || req == nil || (req.Method != http.MethodGet && req.Method != http.MethodHead) {
		return p.ForwardOrStream(ctx, dest, req, maxRespBytes)
	}
	maxAttempts := spec.MaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if maxAttempts > 5 {
		maxAttempts = 5
	}
	baseDelay := time.Duration(spec.BaseDelayNs)
	if baseDelay <= 0 {
		baseDelay = 40 * time.Millisecond
	}
	maxDelay := time.Duration(spec.MaxDelayNs)
	if maxDelay <= 0 {
		maxDelay = 500 * time.Millisecond
	}
	defaultRetryBudget.recordPrimary(spec.BudgetPercent)

	var lastRes *StreamResult
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		res, err := p.ForwardOrStream(ctx, dest, req, maxRespBytes)
		if err == nil && (res.Stream != nil || res.Buffered == nil || !shouldRetryStatus(res.Buffered.StatusCode, spec.RetryOnStatus)) {
			return res, nil
		}
		lastRes, lastErr = res, err
		if attempt == maxAttempts {
			break
		}
		if ctx != nil && ctx.Err() != nil {
			break
		}
		if !defaultRetryBudget.allow(spec.BudgetPercent, p.nowFunc()()) {
			break
		}
		entry := p.getOrCreate(dest)
		if !entry.breaker.allow(p.nowFunc()()) {
			break
		}
		wait := computeJitteredDelay(baseDelay, maxDelay, attempt)
		timer := time.NewTimer(wait)
		if ctx != nil {
			select {
			case <-ctx.Done():
				timer.Stop()
				return lastRes, lastErr
			case <-timer.C:
			}
		} else {
			<-timer.C
		}
	}
	return lastRes, lastErr
}

func shouldRetryStatus(status int, list []int) bool {
	if len(list) == 0 {
		return status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
	}
	for _, s := range list {
		if s == status {
			return true
		}
	}
	return false
}

func computeJitteredDelay(base, maxDur time.Duration, attempt int) time.Duration {
	d := base << uint(attempt-1)
	if d > maxDur {
		d = maxDur
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	frac := float64(binary.BigEndian.Uint64(b[:])) / float64(^uint64(0))
	return time.Duration(float64(d) * (0.5 + 0.5*frac))
}
