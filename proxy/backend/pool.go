package backend

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/stdlib/network"
)

// PoolOrigin wraps one SSRF-validated Destination with health, region, canary, and EWMA metrics.
type PoolOrigin struct {
	Dest       *Destination
	Weight     int
	Region     string
	HealthPath string
	Canary     bool

	healthy  atomic.Bool
	inFlight atomic.Int64
	ewmaNs   atomic.Int64
}

// PoolStatus summarizes one origin's live health and latency for /admin/inspect.
type PoolStatus struct {
	Origin    string  `json:"origin"`
	Region    string  `json:"region,omitempty"`
	Canary    bool    `json:"canary,omitempty"`
	Healthy   bool    `json:"healthy"`
	InFlight  int64   `json:"in_flight"`
	LatencyMs float64 `json:"latency_ms"`
}

// Pool balances requests across multiple validated backend origins with active
// health probes, region affinity, cross-region failover, and canary splitting.
type Pool struct {
	Name    string
	Config  blueprint.LoadBalanceSpec
	Origins []*PoolOrigin
	rr      atomic.Uint64
	stopCh  chan struct{}
	once    sync.Once
}

// NewPool validates every origin via ResolveDestination so SSRF pinning rules stay uniform.
func NewPool(base blueprint.BackendSpec, allowPrivate bool) (*Pool, error) {
	var cfg blueprint.LoadBalanceSpec
	if base.LoadBalance != nil {
		cfg = *base.LoadBalance
	}
	if cfg.Strategy == "" {
		cfg.Strategy = "round_robin"
	}
	if cfg.HealthIntervalNs <= 0 {
		cfg.HealthIntervalNs = int64(10 * time.Second)
	}
	if cfg.HealthTimeoutNs <= 0 {
		cfg.HealthTimeoutNs = int64(2 * time.Second)
	}

	specs := base.Origins
	if len(specs) == 0 {
		dest, err := ResolveDestination(base, allowPrivate)
		if err != nil {
			return nil, err
		}
		po := &PoolOrigin{Dest: dest, Weight: 1}
		po.healthy.Store(true)
		return &Pool{Name: base.Name, Config: cfg, Origins: []*PoolOrigin{po}, stopCh: make(chan struct{})}, nil
	}

	origins := make([]*PoolOrigin, 0, len(specs))
	for _, os := range specs {
		b := base
		b.Origin = os.Origin
		b.InsecureAllowHTTP = os.InsecureAllowHTTP || base.InsecureAllowHTTP
		dest, err := ResolveDestination(b, allowPrivate)
		if err != nil {
			return nil, err
		}
		w := os.Weight
		if w <= 0 {
			w = 1
		}
		po := &PoolOrigin{
			Dest:       dest,
			Weight:     w,
			Region:     os.Region,
			HealthPath: os.HealthPath,
			Canary:     os.Canary,
		}
		po.healthy.Store(true)
		origins = append(origins, po)
	}
	return &Pool{Name: base.Name, Config: cfg, Origins: origins, stopCh: make(chan struct{})}, nil
}

// Select picks a healthy origin honoring canary %, local region affinity, and LB strategy.
func (p *Pool) Select(seed uint64) *PoolOrigin {
	if p == nil || len(p.Origins) == 0 {
		return nil
	}
	useCanary := p.Config.CanaryPercent > 0 && int(seed%100) < p.Config.CanaryPercent
	var primary, local, anyHealthy []*PoolOrigin
	for _, o := range p.Origins {
		if !o.healthy.Load() {
			continue
		}
		anyHealthy = append(anyHealthy, o)
		if useCanary && o.Canary {
			primary = append(primary, o)
			continue
		}
		if !o.Canary && p.Config.LocalRegion != "" && o.Region == p.Config.LocalRegion {
			local = append(local, o)
		}
	}
	cands := primary
	if len(cands) == 0 {
		cands = local
	}
	if len(cands) == 0 {
		cands = anyHealthy
	}
	if len(cands) == 0 {
		// All origins unhealthy: distribute probes/fallback across all origins rather than hot-spotting index 0.
		idx := p.rr.Add(1) - 1
		return p.Origins[idx%uint64(len(p.Origins))]
	}
	switch p.Config.Strategy {
	case "least_connections":
		best := cands[0]
		for _, c := range cands[1:] {
			if c.inFlight.Load() < best.inFlight.Load() {
				best = c
			}
		}
		return best
	case "latency":
		best := cands[0]
		for _, c := range cands[1:] {
			if c.ewmaNs.Load() < best.ewmaNs.Load() {
				best = c
			}
		}
		return best
	default:
		idx := p.rr.Add(1) - 1
		totalW := 0
		for _, c := range cands {
			totalW += c.Weight
		}
		slot := int(idx % uint64(totalW))
		for _, c := range cands {
			slot -= c.Weight
			if slot < 0 {
				return c
			}
		}
		return cands[0]
	}
}

// Acquire marks an in-flight request against o and returns a release callback recording latency.
func (o *PoolOrigin) Acquire() func(time.Duration) {
	if o == nil {
		return func(time.Duration) {}
	}
	o.inFlight.Add(1)
	return func(lat time.Duration) {
		o.inFlight.Add(-1)
		o.recordLatency(lat)
	}
}

func (o *PoolOrigin) recordLatency(lat time.Duration) {
	if o == nil || lat <= 0 {
		return
	}
	ns := lat.Nanoseconds()
	for {
		prev := o.ewmaNs.Load()
		next := ns
		if prev != 0 {
			next = (prev*7 + ns*3) / 10
		}
		if o.ewmaNs.CompareAndSwap(prev, next) {
			return
		}
	}
}

// SetHealthy updates origin health status (used by probes and tests).
func (o *PoolOrigin) SetHealthy(h bool) {
	if o != nil {
		o.healthy.Store(h)
	}
}

// StartProbes launches background active HTTP health checks until Stop or ctx cancelation.
func (p *Pool) StartProbes(ctx context.Context, client *http.Client) {
	if p == nil || len(p.Origins) <= 1 {
		return
	}
	timeout := time.Duration(p.Config.HealthTimeoutNs)
	probeClients := make([]*http.Client, len(p.Origins))
	if client == nil {
		for i, o := range p.Origins {
			if o.HealthPath == "" {
				continue
			}
			tlsCfg := network.NewTLSConfig()
			tlsCfg.SetServerName(o.Dest.Host)
			dest := o.Dest
			probeClients[i] = &http.Client{
				Timeout: timeout,
				Transport: &http.Transport{
					DialContext: func(dctx context.Context, netw, addr string) (net.Conn, error) {
						return SafeDialPinned(dctx, netw, addr, dest)
					},
					TLSClientConfig:     tlsCfg.GoTLSConfig(),
					MaxIdleConnsPerHost: 2,
					IdleConnTimeout:     60 * time.Second,
				},
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
	}

	ticker := time.NewTicker(time.Duration(p.Config.HealthIntervalNs))
	go func() {
		defer ticker.Stop()
		defer func() {
			for _, c := range probeClients {
				if c != nil {
					c.CloseIdleConnections()
				}
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-p.stopCh:
				return
			case <-ticker.C:
				for i, o := range p.Origins {
					if o.HealthPath == "" {
						continue
					}
					cli := client
					if cli == nil {
						cli = probeClients[i]
					}
					probeURL := BuildUpstreamURL(o.Dest, o.HealthPath, "")
					pctx, cancel := context.WithTimeout(ctx, timeout)
					req, err := http.NewRequestWithContext(pctx, http.MethodGet, probeURL, nil)
					if err != nil {
						cancel()
						o.SetHealthy(false)
						continue
					}
					start := time.Now()
					resp, err := cli.Do(req)
					if err != nil {
						cancel()
						o.SetHealthy(false)
						continue
					}
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					_ = resp.Body.Close()
					cancel()
					o.SetHealthy(resp.StatusCode >= 200 && resp.StatusCode < 400)
					o.recordLatency(time.Since(start))
				}
			}
		}
	}()
}

// Stop terminates background health probes cleanly.
func (p *Pool) Stop() {
	if p == nil {
		return
	}
	p.once.Do(func() { close(p.stopCh) })
}

// Snapshot returns live pool origin states for /admin/inspect.
func (p *Pool) Snapshot() []PoolStatus {
	if p == nil {
		return nil
	}
	out := make([]PoolStatus, 0, len(p.Origins))
	for _, o := range p.Origins {
		out = append(out, PoolStatus{
			Origin:    o.Dest.Spec.Origin,
			Region:    o.Region,
			Canary:    o.Canary,
			Healthy:   o.healthy.Load(),
			InFlight:  o.inFlight.Load(),
			LatencyMs: float64(o.ewmaNs.Load()) / 1e6,
		})
	}
	return out
}
