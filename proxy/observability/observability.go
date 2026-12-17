package observability

import (
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/runtime/errors"
	"elenktis/runtime/telemetry"
)

// Decision constants matching Section 12.1 request outcomes.
const (
	DecisionAllow  = "allow"
	DecisionReject = "reject"
)

// AuditRecord captures the full Section 12.1 structured redacted proxy access/security event.
type AuditRecord struct {
	Timestamp         string `json:"timestamp"`
	RequestID         string `json:"request_id"`
	TraceID           string `json:"trace_id,omitempty"`
	SpanID            string `json:"span_id,omitempty"`
	ProxyID           string `json:"proxy_id"`
	RouteID           string `json:"route_id,omitempty"`
	BlueprintVersion  string `json:"blueprint_version,omitempty"`
	Decision          string `json:"decision"`
	Method            string `json:"method"`
	Path              string `json:"path"`
	Status            int    `json:"status"`
	DurationMs        int64  `json:"duration_ms"`
	UpstreamMs        int64  `json:"upstream_duration_ms,omitempty"`
	RejectionCategory string `json:"rejection_category,omitempty"`
	ErrorCode         string `json:"error_code,omitempty"`
	SubjectPseudonym  string `json:"subject_pseudonym,omitempty"`
	BytesIn           int64  `json:"bytes_in,omitempty"`
	BytesOut          int64  `json:"bytes_out,omitempty"`
}

// Recorder aggregates thread-safe Request Proxy metrics and emits redacted structured logs.
type Recorder struct {
	reg         *telemetry.Registry
	logger      *telemetry.Logger
	subjectSalt string

	requestsAccepted    *atomic.Uint64
	requestsRejected    *atomic.Uint64
	rejectionCategories *telemetry.LabeledCounter
	requestsInFlight    *atomic.Int64
	routeLatencyMs      *telemetry.Histogram
	upstreamLatencyMs   *telemetry.Histogram
	bytesInTotal        *atomic.Uint64
	bytesOutTotal       *atomic.Uint64

	sigFailures     *atomic.Uint64
	replayDetects   *atomic.Uint64
	authFailures    *atomic.Uint64
	rateLimitEvents *atomic.Uint64

	hookFuelTotal       *atomic.Uint64
	hookMemoryMaxBytes  *atomic.Int64
	vmTasksActive       *atomic.Int64
	schedulerQueueDepth *atomic.Int64

	poolInFlight   *atomic.Int64
	poolCapacity   *atomic.Int64
	poolUtilPct    *atomic.Int64
	reloadSuccess  *atomic.Uint64
	reloadFailure  *atomic.Uint64
	policyRollback *atomic.Uint64

	readyMu       sync.RWMutex
	snapshotReady atomic.Bool
	draining      atomic.Bool
	probes        map[string]ProbeFunc
}

// SnapshotStats holds a JSON-friendly point-in-time summary of Section 12.2 metrics.
type SnapshotStats struct {
	RequestsAccepted    uint64                      `json:"requests_accepted"`
	RequestsRejected    uint64                      `json:"requests_rejected"`
	RejectionCategories map[string]uint64           `json:"rejection_categories"`
	RequestsInFlight    int64                       `json:"requests_in_flight"`
	RouteLatency        telemetry.HistogramSnapshot `json:"route_latency_ms"`
	UpstreamLatency     telemetry.HistogramSnapshot `json:"upstream_latency_ms"`
	BytesInTotal        uint64                      `json:"bytes_in_total"`
	BytesOutTotal       uint64                      `json:"bytes_out_total"`
	SignatureFailures   uint64                      `json:"signature_failures_total"`
	ReplayDetections    uint64                      `json:"replay_detections_total"`
	AuthFailures        uint64                      `json:"auth_failures_total"`
	RateLimitEvents     uint64                      `json:"rate_limit_events_total"`
	HookFuelTotal       uint64                      `json:"hook_fuel_total"`
	HookMemoryMaxBytes  int64                       `json:"hook_memory_max_bytes"`
	VMTasksActive       int64                       `json:"vm_tasks_active"`
	SchedulerQueueDepth int64                       `json:"scheduler_queue_depth"`
	BackendPoolInFlight int64                       `json:"backend_pool_inflight"`
	BackendPoolCapacity int64                       `json:"backend_pool_capacity"`
	BackendPoolUtilPct  int64                       `json:"backend_pool_utilization_pct"`
	PolicyReloadSuccess uint64                      `json:"policy_reload_success_total"`
	PolicyReloadFailure uint64                      `json:"policy_reload_failure_total"`
	PolicyRollbackTotal uint64                      `json:"policy_rollback_total"`
}

// NewRecorder builds a complete Request Proxy observability recorder.
func NewRecorder(logWriter io.Writer, subjectSalt string) *Recorder {
	reg := telemetry.NewRegistry()
	r := &Recorder{
		reg:                 reg,
		logger:              telemetry.NewLogger("elenktis-proxy", logWriter, 256),
		subjectSalt:         subjectSalt,
		requestsAccepted:    reg.Counter("elenktis_proxy_requests_accepted_total", "Total accepted proxy requests"),
		requestsRejected:    reg.Counter("elenktis_proxy_requests_rejected_total", "Total rejected proxy requests"),
		rejectionCategories: reg.LabeledCounter("elenktis_proxy_rejections_total", "category", "Proxy request rejections by security category"),
		requestsInFlight:    reg.Gauge("elenktis_proxy_requests_in_flight", "Active proxy requests in flight"),
		routeLatencyMs:      reg.Histogram("elenktis_proxy_route_duration_ms", "End-to-end route latency in milliseconds", telemetry.DefaultLatencyBucketsMs),
		upstreamLatencyMs:   reg.Histogram("elenktis_proxy_upstream_duration_ms", "Upstream backend forwarding latency in milliseconds", telemetry.DefaultLatencyBucketsMs),
		bytesInTotal:        reg.Counter("elenktis_proxy_bytes_in_total", "Total validated inbound payload bytes"),
		bytesOutTotal:       reg.Counter("elenktis_proxy_bytes_out_total", "Total sanitized outbound response bytes"),
		sigFailures:         reg.Counter("elenktis_proxy_signature_failures_total", "RFC 9421 signature verification failures"),
		replayDetects:       reg.Counter("elenktis_proxy_replay_detections_total", "Detected and rejected replay attempts"),
		authFailures:        reg.Counter("elenktis_proxy_auth_failures_total", "Authentication enforcement failures"),
		rateLimitEvents:     reg.Counter("elenktis_proxy_rate_limit_events_total", "Rate-limited request rejections"),
		hookFuelTotal:       reg.Counter("elenktis_proxy_hook_fuel_total", "Total VM fuel consumed across proxy hooks"),
		hookMemoryMaxBytes:  reg.Gauge("elenktis_proxy_hook_memory_max_bytes", "Peak hook VM heap allocation observed in bytes"),
		vmTasksActive:       reg.Gauge("elenktis_proxy_vm_tasks_active", "Active VM scheduler tasks during hook execution"),
		schedulerQueueDepth: reg.Gauge("elenktis_proxy_scheduler_queue_depth", "VM scheduler ready queue depth"),
		poolInFlight:        reg.Gauge("elenktis_proxy_backend_pool_inflight", "Active concurrent connections across backend pools"),
		poolCapacity:        reg.Gauge("elenktis_proxy_backend_pool_capacity", "Configured total backend pool connection capacity"),
		poolUtilPct:         reg.Gauge("elenktis_proxy_backend_pool_utilization_pct", "Backend connection pool utilization percentage"),
		reloadSuccess:       reg.Counter("elenktis_proxy_policy_reload_success_total", "Successful atomic policy reloads"),
		reloadFailure:       reg.Counter("elenktis_proxy_policy_reload_failure_total", "Rejected policy reload attempts"),
		policyRollback:      reg.Counter("elenktis_proxy_policy_rollback_total", "Policy rollback operations"),
		probes:              make(map[string]ProbeFunc),
	}
	return r
}

// Registry returns the underlying telemetry metrics registry.
func (r *Recorder) Registry() *telemetry.Registry {
	if r == nil {
		return nil
	}
	return r.reg
}

// Logger returns the structured redacted logger.
func (r *Recorder) Logger() *telemetry.Logger {
	if r == nil {
		return nil
	}
	return r.logger
}

// BeginRequest increments the in-flight request gauge and returns a finish callback.
func (r *Recorder) BeginRequest() func() {
	if r == nil {
		return func() {}
	}
	r.requestsInFlight.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			r.requestsInFlight.Add(-1)
		})
	}
}

// RecordHookStats updates VM fuel, heap peak, task count, and scheduler queue depth metrics.
func (r *Recorder) RecordHookStats(fuel, heapBytes uint64, activeTasks, queueDepth int) {
	if r == nil {
		return
	}
	r.hookFuelTotal.Add(fuel)
	for {
		cur := r.hookMemoryMaxBytes.Load()
		if int64(heapBytes) <= cur || r.hookMemoryMaxBytes.CompareAndSwap(cur, int64(heapBytes)) {
			break
		}
	}
	r.vmTasksActive.Store(int64(activeTasks))
	r.schedulerQueueDepth.Store(int64(queueDepth))
}

// RecordPoolStats records backend connection pool utilization metrics.
func (r *Recorder) RecordPoolStats(inFlight int64, maxConns int) {
	if r == nil {
		return
	}
	r.poolInFlight.Store(inFlight)
	r.poolCapacity.Store(int64(maxConns))
	if maxConns > 0 {
		r.poolUtilPct.Store((inFlight * 100) / int64(maxConns))
	} else {
		r.poolUtilPct.Store(0)
	}
}

// RecordPolicyReload records policy activation outcomes and emits a redacted lifecycle audit event.
func (r *Recorder) RecordPolicyReload(actor, action, proxyID, version string, success bool, reason string) {
	if r == nil {
		return
	}
	if action == "rollback" {
		if success {
			r.policyRollback.Add(1)
		} else {
			r.reloadFailure.Add(1)
		}
	} else if success {
		r.reloadSuccess.Add(1)
	} else {
		r.reloadFailure.Add(1)
	}
	level := "INFO"
	if !success {
		level = "WARN"
	}
	r.logger.Emit(level, "policy_"+action, "", "", "", reason, map[string]string{
		"actor":             actor,
		"proxy_id":          proxyID,
		"blueprint_version": version,
		"success":           boolStr(success),
	})
}

// FinishRequest records final outcome metrics and writes one redacted structured audit record.
func (r *Recorder) FinishRequest(ev AuditRecord, rawSubject string) {
	if r == nil {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if rawSubject != "" && ev.SubjectPseudonym == "" {
		ev.SubjectPseudonym = telemetry.PseudonymizeSubject(rawSubject, r.subjectSalt)
	}
	ev.Path = telemetry.RedactText(ev.Path)
	r.routeLatencyMs.Observe(float64(ev.DurationMs))
	if ev.UpstreamMs > 0 {
		r.upstreamLatencyMs.Observe(float64(ev.UpstreamMs))
	}
	if ev.BytesIn > 0 {
		r.bytesInTotal.Add(uint64(ev.BytesIn))
	}
	if ev.BytesOut > 0 {
		r.bytesOutTotal.Add(uint64(ev.BytesOut))
	}

	if ev.Decision == DecisionAllow {
		r.requestsAccepted.Add(1)
	} else {
		r.requestsRejected.Add(1)
		cat := ev.RejectionCategory
		if cat == "" {
			cat = CategoryForErrorCode(ev.ErrorCode)
			ev.RejectionCategory = cat
		}
		r.rejectionCategories.Add(cat, 1)
		switch cat {
		case "signature":
			r.sigFailures.Add(1)
		case "replay":
			r.replayDetects.Add(1)
		case "authentication":
			r.authFailures.Add(1)
		case "rate_limit":
			r.rateLimitEvents.Add(1)
		}
	}
	_ = r.logger.EmitStruct(ev)
}

// Snapshot returns a thread-safe JSON summary of all tracked proxy metrics.
func (r *Recorder) Snapshot() SnapshotStats {
	if r == nil {
		return SnapshotStats{}
	}
	return SnapshotStats{
		RequestsAccepted:    r.requestsAccepted.Load(),
		RequestsRejected:    r.requestsRejected.Load(),
		RejectionCategories: r.rejectionCategories.Snapshot(),
		RequestsInFlight:    r.requestsInFlight.Load(),
		RouteLatency:        r.routeLatencyMs.Snapshot(),
		UpstreamLatency:     r.upstreamLatencyMs.Snapshot(),
		BytesInTotal:        r.bytesInTotal.Load(),
		BytesOutTotal:       r.bytesOutTotal.Load(),
		SignatureFailures:   r.sigFailures.Load(),
		ReplayDetections:    r.replayDetects.Load(),
		AuthFailures:        r.authFailures.Load(),
		RateLimitEvents:     r.rateLimitEvents.Load(),
		HookFuelTotal:       r.hookFuelTotal.Load(),
		HookMemoryMaxBytes:  r.hookMemoryMaxBytes.Load(),
		VMTasksActive:       r.vmTasksActive.Load(),
		SchedulerQueueDepth: r.schedulerQueueDepth.Load(),
		BackendPoolInFlight: r.poolInFlight.Load(),
		BackendPoolCapacity: r.poolCapacity.Load(),
		BackendPoolUtilPct:  r.poolUtilPct.Load(),
		PolicyReloadSuccess: r.reloadSuccess.Load(),
		PolicyReloadFailure: r.reloadFailure.Load(),
		PolicyRollbackTotal: r.policyRollback.Load(),
	}
}

// CategoryForErrorCode maps an Elenktis runtime error code to a Section 12.1 rejection category.
func CategoryForErrorCode(code string) string {
	switch code {
	case errors.CodeMalformedRequest:
		return "malformed_request"
	case errors.CodeAuthFailed:
		return "authentication"
	case errors.CodeSignatureInvalid:
		return "signature"
	case errors.CodeReplayDetected:
		return "replay"
	case errors.CodeForbidden, errors.CodeHookRejected:
		return "authorization"
	case errors.CodeRouteNotFound:
		return "routing"
	case errors.CodeSchemaInvalid, errors.CodePayloadTooLarge, errors.CodeUnsupportedMedia:
		return "validation"
	case errors.CodeRateLimited:
		return "rate_limit"
	case errors.CodeUpstreamTimeout, errors.CodeBadUpstream:
		return "upstream"
	case errors.CodeServiceUnavail:
		return "availability"
	case errors.CodeVMResourceLimit, errors.CodeVMTrap:
		return "sandbox"
	default:
		if code == "" {
			return ""
		}
		return "policy"
	}
}

// ClassifyHTTPStatus maps a status and optional error code into DecisionAllow vs DecisionReject.
func ClassifyHTTPStatus(status int, errCode string) string {
	if status >= 200 && status < 400 && errCode == "" {
		return DecisionAllow
	}
	if status == http.StatusNotFound && errCode == "" {
		return DecisionAllow
	}
	return DecisionReject
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
