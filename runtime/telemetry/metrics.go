package telemetry

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// DefaultLatencyBucketsMs provides bounded millisecond latency buckets for route and upstream histograms.
var DefaultLatencyBucketsMs = []float64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000}

// Histogram records cumulative observation counts into fixed upper-bound buckets.
type Histogram struct {
	mu      sync.RWMutex
	bounds  []float64
	buckets []uint64
	count   uint64
	sum     float64
}

// NewHistogram builds a concurrent latency/value histogram using bounds (sorted ascending).
func NewHistogram(bounds []float64) *Histogram {
	b := append([]float64(nil), bounds...)
	if len(b) == 0 {
		b = append([]float64(nil), DefaultLatencyBucketsMs...)
	}
	sort.Float64s(b)
	return &Histogram{
		bounds:  b,
		buckets: make([]uint64, len(b)),
	}
}

// Observe records a sample value in the histogram.
func (h *Histogram) Observe(v float64) {
	if h == nil {
		return
	}
	if v < 0 {
		v = 0
	}
	h.mu.Lock()
	h.count++
	h.sum += v
	for i, bound := range h.bounds {
		if v <= bound {
			h.buckets[i]++
		}
	}
	h.mu.Unlock()
}

// HistogramSnapshot captures an immutable point-in-time view of a Histogram.
type HistogramSnapshot struct {
	Bounds  []float64 `json:"bounds_ms"`
	Buckets []uint64  `json:"cumulative_buckets"`
	Count   uint64    `json:"count"`
	Sum     float64   `json:"sum_ms"`
}

// Snapshot copies the current cumulative histogram state safely.
func (h *Histogram) Snapshot() HistogramSnapshot {
	if h == nil {
		return HistogramSnapshot{}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return HistogramSnapshot{
		Bounds:  append([]float64(nil), h.bounds...),
		Buckets: append([]uint64(nil), h.buckets...),
		Count:   h.count,
		Sum:     h.sum,
	}
}

// LabeledCounter tracks monotonic counters keyed by one label dimension.
type LabeledCounter struct {
	mu     sync.RWMutex
	values map[string]*atomic.Uint64
}

// NewLabeledCounter constructs a thread-safe labeled counter map.
func NewLabeledCounter() *LabeledCounter {
	return &LabeledCounter{values: make(map[string]*atomic.Uint64)}
}

// Add increments the counter for label by delta.
func (c *LabeledCounter) Add(label string, delta uint64) {
	if c == nil || label == "" || delta == 0 {
		return
	}
	c.mu.RLock()
	ctr, ok := c.values[label]
	c.mu.RUnlock()
	if !ok {
		c.mu.Lock()
		ctr, ok = c.values[label]
		if !ok {
			ctr = &atomic.Uint64{}
			c.values[label] = ctr
		}
		c.mu.Unlock()
	}
	ctr.Add(delta)
}

// Snapshot returns a deterministic map copy of all label values.
func (c *LabeledCounter) Snapshot() map[string]uint64 {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]uint64, len(c.values))
	for k, v := range c.values {
		out[k] = v.Load()
	}
	return out
}

// Registry provides Prometheus/OpenMetrics text exposition for named counters, gauges, and histograms.
type Registry struct {
	mu         sync.RWMutex
	counters   map[string]*atomic.Uint64
	labeled    map[string]labeledEntry
	gauges     map[string]*atomic.Int64
	histograms map[string]*Histogram
	help       map[string]string
}

type labeledEntry struct {
	labelName string
	counter   *LabeledCounter
}

// NewRegistry creates an empty metrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		counters:   make(map[string]*atomic.Uint64),
		labeled:    make(map[string]labeledEntry),
		gauges:     make(map[string]*atomic.Int64),
		histograms: make(map[string]*Histogram),
		help:       make(map[string]string),
	}
}

// Counter registers or returns an existing monotonic counter metric.
func (r *Registry) Counter(name, help string) *atomic.Uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.counters[name]; ok {
		return c
	}
	c := &atomic.Uint64{}
	r.counters[name] = c
	r.help[name] = help
	return c
}

// LabeledCounter registers or returns a labeled counter metric.
func (r *Registry) LabeledCounter(name, labelName, help string) *LabeledCounter {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.labeled[name]; ok {
		return e.counter
	}
	lc := NewLabeledCounter()
	r.labeled[name] = labeledEntry{labelName: labelName, counter: lc}
	r.help[name] = help
	return lc
}

// Gauge registers or returns a signed integer gauge metric.
func (r *Registry) Gauge(name, help string) *atomic.Int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if g, ok := r.gauges[name]; ok {
		return g
	}
	g := &atomic.Int64{}
	r.gauges[name] = g
	r.help[name] = help
	return g
}

// Histogram registers or returns a cumulative histogram metric.
func (r *Registry) Histogram(name, help string, bounds []float64) *Histogram {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h, ok := r.histograms[name]; ok {
		return h
	}
	h := NewHistogram(bounds)
	r.histograms[name] = h
	r.help[name] = help
	return h
}

// WritePrometheus writes all registered metrics in deterministic Prometheus v0.0.4 text format.
func (r *Registry) WritePrometheus(w io.Writer) error {
	if r == nil || w == nil {
		return nil
	}
	r.mu.RLock()
	counterNames := sortedKeys(r.counters)
	gaugeNames := sortedKeys(r.gauges)
	labeledNames := sortedKeys(r.labeled)
	histNames := sortedKeys(r.histograms)
	help := make(map[string]string, len(r.help))
	for k, v := range r.help {
		help[k] = v
	}
	counters := make(map[string]uint64, len(counterNames))
	for _, n := range counterNames {
		counters[n] = r.counters[n].Load()
	}
	gauges := make(map[string]int64, len(gaugeNames))
	for _, n := range gaugeNames {
		gauges[n] = r.gauges[n].Load()
	}
	labeled := make(map[string]labeledEntry, len(labeledNames))
	for _, n := range labeledNames {
		labeled[n] = r.labeled[n]
	}
	hists := make(map[string]*Histogram, len(histNames))
	for _, n := range histNames {
		hists[n] = r.histograms[n]
	}
	r.mu.RUnlock()

	for _, n := range counterNames {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", n, sanitizeHelp(help[n]), n, n, counters[n]); err != nil {
			return err
		}
	}
	for _, n := range gaugeNames {
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", n, sanitizeHelp(help[n]), n, n, gauges[n]); err != nil {
			return err
		}
	}
	for _, n := range labeledNames {
		entry := labeled[n]
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", n, sanitizeHelp(help[n]), n); err != nil {
			return err
		}
		snap := entry.counter.Snapshot()
		lkeys := make([]string, 0, len(snap))
		for k := range snap {
			lkeys = append(lkeys, k)
		}
		sort.Strings(lkeys)
		for _, lk := range lkeys {
			if _, err := fmt.Fprintf(w, "%s{%s=%q} %d\n", n, entry.labelName, lk, snap[lk]); err != nil {
				return err
			}
		}
	}
	for _, n := range histNames {
		snap := hists[n].Snapshot()
		if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", n, sanitizeHelp(help[n]), n); err != nil {
			return err
		}
		for i, b := range snap.Bounds {
			if _, err := fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", n, b, snap.Buckets[i]); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %g\n%s_count %d\n",
			n, snap.Count, n, snap.Sum, n, snap.Count); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sanitizeHelp(s string) string {
	return strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
}
