package telemetry

import (
	"sync"
	"time"
)

// Span captures timing and outcome for one proxy pipeline stage.
type Span struct {
	TraceID    string    `json:"trace_id"`
	Name       string    `json:"name"`
	StartTime  time.Time `json:"start_time"`
	DurationNs int64     `json:"duration_ns"`
	Status     string    `json:"status"`
}

// SpanRecorder keeps a bounded ring buffer of recent pipeline spans and
// feeds optional OTLP /v1/traces flushes with zero extra allocations or locks on drain.
type SpanRecorder struct {
	mu    sync.Mutex
	max   int
	spans []Span
	head  int
	count int
}

// NewSpanRecorder creates a bounded ring-buffered SpanRecorder.
func NewSpanRecorder(maxSpans int) *SpanRecorder {
	if maxSpans <= 0 {
		maxSpans = 1024
	}
	return &SpanRecorder{max: maxSpans, spans: make([]Span, maxSpans)}
}

// Record appends a completed pipeline stage span, evicting oldest entries in O(1) when full.
func (r *SpanRecorder) Record(traceID, name string, start time.Time, status string) {
	if r == nil {
		return
	}
	sp := Span{
		TraceID:    traceID,
		Name:       name,
		StartTime:  start.UTC(),
		DurationNs: time.Since(start).Nanoseconds(),
		Status:     status,
	}
	r.mu.Lock()
	if r.count < r.max {
		r.spans[(r.head+r.count)%r.max] = sp
		r.count++
	} else {
		r.spans[r.head] = sp
		r.head = (r.head + 1) % r.max
	}
	r.mu.Unlock()
}

// Drain returns and clears buffered spans in chronological order for batch export.
func (r *SpanRecorder) Drain() []Span {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	if r.count == 0 {
		r.mu.Unlock()
		return nil
	}
	out := make([]Span, r.count)
	for i := 0; i < r.count; i++ {
		out[i] = r.spans[(r.head+i)%r.max]
	}
	r.head = 0
	r.count = 0
	r.mu.Unlock()
	return out
}

// Recent returns up to limit of the newest recorded spans in chronological order without draining.
func (r *SpanRecorder) Recent(limit int) []Span {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit <= 0 || limit > r.count {
		limit = r.count
	}
	out := make([]Span, limit)
	start := r.count - limit
	for i := 0; i < limit; i++ {
		out[i] = r.spans[(r.head+start+i)%r.max]
	}
	return out
}

// Prepend restores previously drained spans to the front of the buffer (keeping newest up to max)
// when an asynchronous exporter fails to deliver them.
func (r *SpanRecorder) Prepend(spans []Span) {
	if r == nil || len(spans) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(spans) >= r.max {
		start := len(spans) - r.max
		copy(r.spans, spans[start:])
		r.head = 0
		r.count = r.max
		return
	}
	keepExisting := r.max - len(spans)
	if keepExisting > r.count {
		keepExisting = r.count
	}
	combined := make([]Span, 0, len(spans)+keepExisting)
	combined = append(combined, spans...)
	for i := 0; i < keepExisting; i++ {
		combined = append(combined, r.spans[(r.head+i)%r.max])
	}
	copy(r.spans, combined)
	r.head = 0
	r.count = len(combined)
}
