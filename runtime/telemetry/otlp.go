package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OTLPConfig configures periodic zero-dependency OTLP/HTTP JSON metrics export.
type OTLPConfig struct {
	Endpoint      string
	ServiceName   string
	FlushInterval time.Duration
	Headers       map[string]string
	Client        *http.Client
	Spans         *SpanRecorder
}

// OTLPExporter periodically snapshots a telemetry.Registry into OpenTelemetry OTLP/HTTP JSON.
type OTLPExporter struct {
	cfg    OTLPConfig
	reg    *Registry
	client *http.Client
	stopCh chan struct{}
	doneCh chan struct{}
	once   sync.Once
}

// StartOTLPExporter launches background OTLP metrics pushes if Endpoint and Registry are non-nil.
func StartOTLPExporter(reg *Registry, cfg OTLPConfig) *OTLPExporter {
	if reg == nil || strings.TrimSpace(cfg.Endpoint) == "" {
		return nil
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "elenktis-proxy"
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 15 * time.Second
	}
	cli := cfg.Client
	if cli == nil {
		cli = &http.Client{Timeout: 5 * time.Second}
	}
	e := &OTLPExporter{
		cfg:    cfg,
		reg:    reg,
		client: cli,
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go e.loop()
	return e
}

func (e *OTLPExporter) loop() {
	defer close(e.doneCh)
	t := time.NewTicker(e.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			_ = e.Flush(ctx)
			cancel()
		case <-e.stopCh:
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = e.Flush(ctx)
			cancel()
			return
		}
	}
}

// Close flushes remaining metrics once and stops the background exporter loop.
func (e *OTLPExporter) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() {
		close(e.stopCh)
		<-e.doneCh
	})
}

// Flush immediately pushes metrics and traces independently so a metrics failure does not block traces.
func (e *OTLPExporter) Flush(ctx context.Context) error {
	if e == nil || e.reg == nil {
		return nil
	}
	metricsErr := e.flushMetrics(ctx)
	tracesErr := e.flushTraces(ctx)
	if metricsErr != nil {
		return metricsErr
	}
	return tracesErr
}

func (e *OTLPExporter) flushMetrics(ctx context.Context) error {
	payload := e.buildPayload(time.Now().UTC())
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ep := strings.TrimRight(strings.TrimSpace(e.cfg.Endpoint), "/")
	if !strings.HasSuffix(ep, "/v1/metrics") {
		ep += "/v1/metrics"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OTLP metrics export failed with status %d", resp.StatusCode)
	}
	return nil
}

func (e *OTLPExporter) flushTraces(ctx context.Context) error {
	if e.cfg.Spans == nil {
		return nil
	}
	spans := e.cfg.Spans.Drain()
	if len(spans) == 0 {
		return nil
	}
	otlpSpans := make([]map[string]any, 0, len(spans))
	for _, s := range spans {
		var spanIDBuf [8]byte
		_, _ = rand.Read(spanIDBuf[:])
		statusCode := 1
		if s.Status != "" && !strings.EqualFold(s.Status, "ok") {
			statusCode = 2
		}
		startNs := s.StartTime.UnixNano()
		otlpSpans = append(otlpSpans, map[string]any{
			"traceId":           s.TraceID,
			"spanId":            hex.EncodeToString(spanIDBuf[:]),
			"name":              s.Name,
			"startTimeUnixNano": strconv.FormatInt(startNs, 10),
			"endTimeUnixNano":   strconv.FormatInt(startNs+s.DurationNs, 10),
			"status":            map[string]any{"code": statusCode, "message": s.Status},
		})
	}
	raw, err := json.Marshal(map[string]any{
		"resourceSpans": []map[string]any{{
			"resource": map[string]any{
				"attributes": []map[string]any{{
					"key":   "service.name",
					"value": map[string]any{"stringValue": e.cfg.ServiceName},
				}},
			},
			"scopeSpans": []map[string]any{{
				"scope": map[string]any{"name": "elenktis.runtime.telemetry"},
				"spans": otlpSpans,
			}},
		}},
	})
	if err != nil {
		e.cfg.Spans.Prepend(spans)
		return err
	}
	ep := strings.TrimRight(strings.TrimSpace(e.cfg.Endpoint), "/")
	ep = strings.TrimSuffix(ep, "/v1/metrics")
	if !strings.HasSuffix(ep, "/v1/traces") {
		ep += "/v1/traces"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(raw))
	if err != nil {
		e.cfg.Spans.Prepend(spans)
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.cfg.Spans.Prepend(spans)
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e.cfg.Spans.Prepend(spans)
		return fmt.Errorf("OTLP traces export failed with status %d", resp.StatusCode)
	}
	return nil
}

func (e *OTLPExporter) buildPayload(now time.Time) map[string]any {
	nowUnix := strconv.FormatInt(now.UnixNano(), 10)
	metrics := make([]map[string]any, 0, 24)

	e.reg.mu.RLock()
	for name, ctr := range e.reg.counters {
		metrics = append(metrics, map[string]any{
			"name":        name,
			"description": e.reg.help[name],
			"sum": map[string]any{
				"aggregationTemporality": 2,
				"isMonotonic":            true,
				"dataPoints": []map[string]any{{
					"timeUnixNano": nowUnix,
					"asInt":        strconv.FormatUint(ctr.Load(), 10),
				}},
			},
		})
	}
	for name, g := range e.reg.gauges {
		metrics = append(metrics, map[string]any{
			"name":        name,
			"description": e.reg.help[name],
			"gauge": map[string]any{
				"dataPoints": []map[string]any{{
					"timeUnixNano": nowUnix,
					"asInt":        strconv.FormatInt(g.Load(), 10),
				}},
			},
		})
	}
	for name, h := range e.reg.histograms {
		snap := h.Snapshot()
		bucketCounts := make([]string, len(snap.Buckets)+1)
		var prev uint64
		for i, cum := range snap.Buckets {
			delta := uint64(0)
			if cum >= prev {
				delta = cum - prev
			}
			bucketCounts[i] = strconv.FormatUint(delta, 10)
			prev = cum
		}
		infDelta := uint64(0)
		if snap.Count >= prev {
			infDelta = snap.Count - prev
		}
		bucketCounts[len(snap.Buckets)] = strconv.FormatUint(infDelta, 10)
		metrics = append(metrics, map[string]any{
			"name":        name,
			"description": e.reg.help[name],
			"histogram": map[string]any{
				"aggregationTemporality": 2,
				"dataPoints": []map[string]any{{
					"timeUnixNano":   nowUnix,
					"count":          strconv.FormatUint(snap.Count, 10),
					"sum":            snap.Sum,
					"explicitBounds": snap.Bounds,
					"bucketCounts":   bucketCounts,
				}},
			},
		})
	}
	e.reg.mu.RUnlock()

	return map[string]any{
		"resourceMetrics": []map[string]any{{
			"resource": map[string]any{
				"attributes": []map[string]any{{
					"key":   "service.name",
					"value": map[string]any{"stringValue": e.cfg.ServiceName},
				}},
			},
			"scopeMetrics": []map[string]any{{
				"scope":   map[string]any{"name": "elenktis.runtime.telemetry"},
				"metrics": metrics,
			}},
		}},
	}
}
