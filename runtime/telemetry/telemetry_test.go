package telemetry

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestLoggerRedactsSecretsAndPseudonymizesSubjects(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger("proxy", &buf, 16)

	rec := log.Emit("info", "request", "req_1", "abcd", "1234",
		"Authorization: Bearer super_secret_token_99 and https://alice:s3cr3t@example.com",
		map[string]string{
			"cookie":        "session=topsecret",
			"set-cookie":    "sid=secret",
			"signature":     "sig1=:abcdef:",
			"body":          `{"ssn":"123-45-6789"}`,
			"safe_header":   "ok",
			"nested_secret": "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abcd1234",
		})

	raw := buf.String()
	for _, forbidden := range []string{"super_secret_token_99", "s3cr3t", "topsecret", "sid=secret", "abcdef", "123-45-6789", "eyJhbGciOiJFUzI1NiJ9"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("redacted log leaked secret %q in output:\n%s", forbidden, raw)
		}
	}
	if rec.Fields["safe_header"] != "ok" || rec.Fields["cookie"] != "[REDACTED]" {
		t.Fatalf("unexpected field redaction result: %+v", rec.Fields)
	}

	p1 := PseudonymizeSubject("user-42", "prod-salt")
	p2 := PseudonymizeSubject("user-42", "prod-salt")
	p3 := PseudonymizeSubject("user-43", "prod-salt")
	if p1 == "" || p1 != p2 || p1 == p3 || strings.Contains(p1, "user-42") {
		t.Fatalf("unexpected subject pseudonymization: %q vs %q vs %q", p1, p2, p3)
	}
}

func TestRegistryConcurrencyAndPrometheusOutput(t *testing.T) {
	reg := NewRegistry()
	c := reg.Counter("elenktis_test_total", "Total test events")
	lc := reg.LabeledCounter("elenktis_rejects_total", "category", "Rejections by category")
	g := reg.Gauge("elenktis_inflight", "Active requests")
	h := reg.Histogram("elenktis_latency_ms", "Request latency ms", []float64{5, 25, 100})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				g.Add(1)
				c.Add(1)
				lc.Add("auth", 1)
				h.Observe(float64((j % 30) + 1))
				g.Add(-1)
			}
		}(i)
	}
	wg.Wait()

	if c.Load() != 160 || g.Load() != 0 {
		t.Fatalf("unexpected counter/gauge totals: counter=%d gauge=%d", c.Load(), g.Load())
	}

	var out bytes.Buffer
	if err := reg.WritePrometheus(&out); err != nil {
		t.Fatalf("WritePrometheus failed: %v", err)
	}
	txt := out.String()
	for _, want := range []string{
		"# TYPE elenktis_test_total counter",
		"elenktis_test_total 160",
		`elenktis_rejects_total{category="auth"} 160`,
		`elenktis_latency_ms_bucket{le="25"}`,
		`elenktis_latency_ms_count 160`,
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("missing Prometheus line %q in:\n%s", want, txt)
		}
	}
}

func TestTraceparentExtractAndPropagate(t *testing.T) {
	in := make(http.Header)
	parentTrace := "4bf92f3577b34da6a3ce929d0e0e4736"
	parentSpan := "00f067aa0ba902b7"
	in.Set("Traceparent", "00-"+parentTrace+"-"+parentSpan+"-01")

	tc := ExtractOrNewTrace(in)
	if tc.TraceID != parentTrace || tc.SpanID == parentSpan || len(tc.SpanID) != 16 {
		t.Fatalf("unexpected derived trace context: %+v", tc)
	}

	ctx := WithTrace(context.Background(), tc)
	got, ok := TraceFromContext(ctx)
	if !ok || got.TraceID != parentTrace {
		t.Fatalf("TraceFromContext failed: %+v ok=%v", got, ok)
	}

	out := make(http.Header)
	InjectHeaders(out, tc)
	if _, ok := ParseTraceparent(out.Get("Traceparent")); !ok {
		t.Fatalf("injected invalid traceparent %q", out.Get("Traceparent"))
	}

	bad := make(http.Header)
	bad.Set("Traceparent", "00-00000000000000000000000000000000-0000000000000000-01")
	fresh := ExtractOrNewTrace(bad)
	if fresh.TraceID == "" || strings.Count(fresh.TraceID, "0") == 32 {
		t.Fatalf("expected fresh non-zero trace ID on malformed header, got %+v", fresh)
	}
}
