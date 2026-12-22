package telemetry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOTLPFlushIndependenceAndSpanRequeue(t *testing.T) {
	var failMetrics atomic.Bool
	var failTraces atomic.Bool
	var traceHits atomic.Int32
	failMetrics.Store(true)
	failTraces.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/metrics":
			if failMetrics.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/v1/traces":
			traceHits.Add(1)
			if failTraces.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	reg := NewRegistry()
	spans := NewSpanRecorder(8)
	spans.Record("trace-1", "request", time.Now(), "ok")

	exp := &OTLPExporter{
		cfg: OTLPConfig{
			Endpoint:    srv.URL,
			ServiceName: "test-proxy",
			Spans:       spans,
		},
		reg:    reg,
		client: srv.Client(),
	}

	// Metrics failing must NOT prevent trace attempt; trace failing must requeue spans.
	if err := exp.Flush(context.Background()); err == nil {
		t.Fatalf("expected Flush error when both endpoints fail")
	}
	if traceHits.Load() != 1 {
		t.Fatalf("expected traces attempted even when metrics failed, got %d hits", traceHits.Load())
	}
	if got := spans.Recent(8); len(got) != 1 || got[0].TraceID != "trace-1" {
		t.Fatalf("expected failed spans requeued, got %+v", got)
	}

	// On retry, traces succeed and drain permanently.
	failMetrics.Store(false)
	failTraces.Store(false)
	if err := exp.Flush(context.Background()); err != nil {
		t.Fatalf("expected Flush recovery, got %v", err)
	}
	if traceHits.Load() != 2 {
		t.Fatalf("expected second trace attempt, got %d", traceHits.Load())
	}
	if got := spans.Recent(8); len(got) != 0 {
		t.Fatalf("expected spans cleared after successful export, got %+v", got)
	}
}
