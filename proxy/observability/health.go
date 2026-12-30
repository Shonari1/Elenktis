package observability

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// ProbeFunc checks whether a critical runtime dependency is healthy.
// Probe errors are intentionally not serialized into HTTP responses to prevent information leakage.
type ProbeFunc func(ctx context.Context) error

// RegisterProbe registers a named readiness dependency check (e.g. "replay_store", "idp").
func (r *Recorder) RegisterProbe(name string, fn ProbeFunc) {
	if r == nil || name == "" || fn == nil {
		return
	}
	r.readyMu.Lock()
	r.probes[name] = fn
	r.readyMu.Unlock()
}

// SetSnapshotReady records whether a verified policy snapshot is active.
func (r *Recorder) SetSnapshotReady(ready bool) {
	if r != nil {
		r.snapshotReady.Store(ready)
	}
}

// SetDraining switches readiness to unready immediately during graceful shutdown.
func (r *Recorder) SetDraining(draining bool) {
	if r != nil {
		r.draining.Store(draining)
	}
}

// ReadinessReport contains strictly boolean/non-secret readiness indicators per Section 12.3.
type ReadinessReport struct {
	Status       string          `json:"status"`
	PolicyLoaded bool            `json:"policy_loaded"`
	Draining     bool            `json:"draining,omitempty"`
	Dependencies map[string]bool `json:"dependencies,omitempty"`
}

// CheckReadiness evaluates snapshot activation, drain state, and all registered dependency probes.
func (r *Recorder) CheckReadiness(ctx context.Context) (ReadinessReport, bool) {
	if r == nil {
		return ReadinessReport{Status: "unavailable", PolicyLoaded: false}, false
	}
	rep := ReadinessReport{
		Status:       "ready",
		PolicyLoaded: r.snapshotReady.Load(),
		Draining:     r.draining.Load(),
	}
	ok := rep.PolicyLoaded && !rep.Draining

	r.readyMu.RLock()
	names := make([]string, 0, len(r.probes))
	probes := make(map[string]ProbeFunc, len(r.probes))
	for k, fn := range r.probes {
		names = append(names, k)
		probes[k] = fn
	}
	r.readyMu.RUnlock()

	if len(names) > 0 {
		sort.Strings(names)
		results := make([]bool, len(names))
		var wg sync.WaitGroup
		wg.Add(len(names))
		for i, name := range names {
			go func(idx int, fn ProbeFunc) {
				defer wg.Done()
				pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				err := fn(pctx)
				cancel()
				results[idx] = err == nil
			}(i, probes[name])
		}
		wg.Wait()
		rep.Dependencies = make(map[string]bool, len(names))
		for i, name := range names {
			rep.Dependencies[name] = results[i]
			if !results[i] {
				ok = false
			}
		}
	}
	if !ok {
		rep.Status = "unavailable"
	}
	return rep, ok
}

// LivezHandler serves HTTP 200 when the core runtime process is alive, revealing zero secrets/config.
func (r *Recorder) LivezHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeSanitizedJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}

// ReadyzHandler serves HTTP 200 when verified policy is active and required dependencies are healthy,
// or fail-closed HTTP 503 without leaking internal hostnames, keys, or error details.
func (r *Recorder) ReadyzHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rep, ready := r.CheckReadiness(req.Context())
		code := http.StatusOK
		if !ready {
			code = http.StatusServiceUnavailable
		}
		writeSanitizedJSON(w, code, rep)
	})
}

// MetricsHandler serves Prometheus v0.0.4 text by default, or JSON if requested via format=json / Accept.
func (r *Recorder) MetricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if req.URL.Query().Get("format") == "json" || strings.Contains(req.Header.Get("Accept"), "application/json") {
			writeSanitizedJSON(w, http.StatusOK, r.Snapshot())
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if req.Method != http.MethodHead && r != nil && r.reg != nil {
			_ = r.reg.WritePrometheus(w)
		}
	})
}

func writeSanitizedJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
