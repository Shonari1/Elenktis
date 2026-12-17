package observability

import (
	"bytes"
	"context"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecorderMetricsAuditAndRedaction(t *testing.T) {
	var logs bytes.Buffer
	rec := NewRecorder(&logs, "salt-test-1")
	done := rec.BeginRequest()
	defer done()

	rec.RecordHookStats(1450, 8192, 2, 1)
	rec.RecordPoolStats(3, 12)
	rec.RecordPolicyReload("admin@ops", "activate", "AccountProxy", "v2", true, "verified")

	rec.FinishRequest(AuditRecord{
		RequestID:        "req_101",
		TraceID:          "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:           "00f067aa0ba902b7",
		ProxyID:          "AccountProxy",
		RouteID:          "getAccount",
		BlueprintVersion: "abc123",
		Decision:         DecisionAllow,
		Method:           "GET",
		Path:             "/accounts/123?access_token=secret_val_99",
		Status:           200,
		DurationMs:       12,
		UpstreamMs:       8,
		BytesIn:          120,
		BytesOut:         512,
	}, "alice-raw-subject")

	rec.FinishRequest(AuditRecord{
		RequestID: "req_102",
		ProxyID:   "AccountProxy",
		RouteID:   "updateAccount",
		Decision:  DecisionReject,
		Method:    "POST",
		Path:      "/accounts/123",
		Status:    409,
		ErrorCode: "ELEN_PROXY_REPLAY_DETECTED",
	}, "")

	logTxt := logs.String()
	for _, secret := range []string{"secret_val_99", "alice-raw-subject"} {
		if strings.Contains(logTxt, secret) {
			t.Fatalf("audit log leaked raw sensitive string %q:\n%s", secret, logTxt)
		}
	}
	if !strings.Contains(logTxt, `"subject_pseudonym":"sub_`) {
		t.Fatalf("expected pseudonymized subject in audit log, got:\n%s", logTxt)
	}

	snap := rec.Snapshot()
	if snap.RequestsAccepted != 1 || snap.RequestsRejected != 1 || snap.ReplayDetections != 1 {
		t.Fatalf("unexpected metrics snapshot: %+v", snap)
	}
	if snap.HookFuelTotal != 1450 || snap.HookMemoryMaxBytes != 8192 || snap.BackendPoolUtilPct != 25 {
		t.Fatalf("unexpected hook/pool metrics: %+v", snap)
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	rec.MetricsHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "elenktis_proxy_replay_detections_total 1") {
		t.Fatalf("unexpected /metrics output (%d):\n%s", rr.Code, rr.Body.String())
	}
}

func TestReadinessFailsClosedWithoutSnapshotOrHealthyDeps(t *testing.T) {
	rec := NewRecorder(nil, "")

	// Livez is 200 even before policy snapshot is ready.
	liveRR := httptest.NewRecorder()
	rec.LivezHandler().ServeHTTP(liveRR, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if liveRR.Code != http.StatusOK {
		t.Fatalf("expected /livez 200, got %d", liveRR.Code)
	}

	// Readyz must fail closed (503) before policy snapshot loads.
	readyRR := httptest.NewRecorder()
	rec.ReadyzHandler().ServeHTTP(readyRR, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 before snapshot ready, got %d", readyRR.Code)
	}

	// Healthy snapshot + failing probe (containing internal secret DSN) must fail 503 WITHOUT leaking the DSN!
	rec.SetSnapshotReady(true)
	rec.RegisterProbe("replay_store", func(context.Context) error {
		return stderrors.New("dial tcp 10.24.0.8:6379 password=db_super_secret refused")
	})

	readyFailRR := httptest.NewRecorder()
	rec.ReadyzHandler().ServeHTTP(readyFailRR, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyFailRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 on failing dependency, got %d", readyFailRR.Code)
	}
	if strings.Contains(readyFailRR.Body.String(), "10.24.0.8") || strings.Contains(readyFailRR.Body.String(), "db_super_secret") {
		t.Fatalf("/readyz leaked internal dependency details: %s", readyFailRR.Body.String())
	}

	// Passing probe flips /readyz to 200; draining flips it right back to 503.
	rec.RegisterProbe("replay_store", func(context.Context) error { return nil })
	readyOK := httptest.NewRecorder()
	rec.ReadyzHandler().ServeHTTP(readyOK, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyOK.Code != http.StatusOK {
		t.Fatalf("expected /readyz 200 when healthy, got %d", readyOK.Code)
	}

	rec.SetDraining(true)
	drainRR := httptest.NewRecorder()
	rec.ReadyzHandler().ServeHTTP(drainRR, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if drainRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 while draining, got %d", drainRR.Code)
	}
}
