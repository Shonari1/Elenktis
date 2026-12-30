package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	stderrors "errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/proxy/backend"
	"elenktis/proxy/response"
	"elenktis/runtime/errors"
	"elenktis/stdlib/network"
)

// PoolConfig configures outbound TLS verification, bounded connection pooling, and circuit breaking.
type PoolConfig struct {
	RootCAs                *x509.CertPool
	TLSMinVersion          uint16
	AllowPrivateInTests    bool
	CircuitBreakerFailures int
	CircuitBreakerCooldown time.Duration
	NowFunc                func() time.Time
}

// ForwardRequest carries sanitized request data from the security pipeline to upstream transport.
type ForwardRequest struct {
	Method        string
	CanonicalPath string
	RawQuery      string
	Headers       http.Header
	Body          []byte
	RequestID     string
	SubjectID     string
	Authenticated bool
}

// StreamResult holds either a buffered sanitized response or a live SSE stream handle.
type StreamResult struct {
	Buffered *response.UpstreamResponse
	Stream   *http.Response
	Headers  http.Header
	Release  func()
}

type poolEntry struct {
	dest         *backend.Destination
	client       *http.Client
	streamClient *http.Client
	breaker      *circuitBreaker
	retryBudget  *retryBudget
}

// PoolStats reports live upstream pool concurrency and capacity.
type PoolStats struct {
	InFlight int64
	MaxConns int
	Pools    int
}

// Pool manages bounded, SSRF-pinned HTTP client pools keyed by static backend name.
type Pool struct {
	mu       sync.RWMutex
	cfg      PoolConfig
	clients  map[string]*poolEntry
	inFlight atomic.Int64
}

// NewPool creates an initialized reverse-proxy transport pool.
func NewPool(cfg PoolConfig) *Pool {
	return &Pool{
		cfg:     cfg,
		clients: make(map[string]*poolEntry),
	}
}

// Stats returns live active upstream requests and total configured MaxConns across backend pools.
func (p *Pool) Stats() PoolStats {
	if p == nil {
		return PoolStats{}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	maxC := 0
	for _, e := range p.clients {
		maxC += e.dest.MaxConnections
	}
	return PoolStats{
		InFlight: p.inFlight.Load(),
		MaxConns: maxC,
		Pools:    len(p.clients),
	}
}

// Forward sends a verified request to its pinned backend destination and returns a bounded sanitized response.
func (p *Pool) Forward(ctx context.Context, dest *backend.Destination, req *ForwardRequest, maxRespBytes uint64) (*response.UpstreamResponse, error) {
	if p == nil || dest == nil || req == nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "invalid transport request")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	nowFn := p.nowFunc()
	entry := p.getOrCreate(dest)
	if !entry.breaker.allow(nowFn()) {
		return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "upstream circuit breaker open")
	}

	rctx, cancel := context.WithTimeout(ctx, dest.RequestTimeout)
	defer cancel()

	httpReq, err := buildHTTPRequest(rctx, dest, req)
	if err != nil {
		return nil, err
	}

	p.inFlight.Add(1)
	defer p.inFlight.Add(-1)

	resp, err := entry.client.Do(httpReq)
	if err != nil {
		entry.breaker.recordFailure(nowFn())
		return nil, classifyTransportErr(err)
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		entry.breaker.recordFailure(nowFn())
	} else {
		entry.breaker.recordSuccess()
	}
	return response.ReadAndSanitize(resp, maxRespBytes, req.Authenticated)
}

// ForwardOrStream executes a verified upstream request, returning either a buffered response or live SSE stream.
func (p *Pool) ForwardOrStream(ctx context.Context, dest *backend.Destination, req *ForwardRequest, maxRespBytes uint64) (*StreamResult, error) {
	if p == nil || dest == nil || req == nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "invalid transport request")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := p.nowFunc()
	entry := p.getOrCreate(dest)
	if !entry.breaker.allow(nowFn()) {
		return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "upstream circuit breaker open")
	}

	httpReq, err := buildHTTPRequest(ctx, dest, req)
	if err != nil {
		return nil, err
	}

	p.inFlight.Add(1)
	resp, err := entry.streamClient.Do(httpReq)
	if err != nil {
		p.inFlight.Add(-1)
		entry.breaker.recordFailure(nowFn())
		return nil, classifyTransportErr(err)
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		entry.breaker.recordFailure(nowFn())
	} else {
		entry.breaker.recordSuccess()
	}

	if response.IsStreamingResponse(resp) {
		return &StreamResult{
			Stream:  resp,
			Headers: response.SanitizeHeaders(resp, req.Authenticated),
			Release: func() { p.inFlight.Add(-1) },
		}, nil
	}
	defer p.inFlight.Add(-1)
	up, err := response.ReadAndSanitize(resp, maxRespBytes, req.Authenticated)
	if err != nil {
		return nil, err
	}
	return &StreamResult{Buffered: up}, nil
}

// Close releases all idle pooled connections on shutdown.
func (p *Pool) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.clients {
		entry.client.CloseIdleConnections()
	}
}

func (p *Pool) nowFunc() func() time.Time {
	if p != nil && p.cfg.NowFunc != nil {
		return p.cfg.NowFunc
	}
	return time.Now
}

func buildHTTPRequest(ctx context.Context, dest *backend.Destination, req *ForwardRequest) (*http.Request, error) {
	targetURL := backend.BuildUpstreamURL(dest, req.CanonicalPath, req.RawQuery)
	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, targetURL, bodyReader)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, errors.StatusMalformedProtocol, "invalid upstream request").WithCause(err)
	}
	for k, vals := range req.Headers {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "content-length" || lk == "transfer-encoding" || strings.HasPrefix(lk, "x-elenktis-internal-") {
			continue
		}
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	if req.RequestID != "" {
		httpReq.Header.Set("X-Request-Id", req.RequestID)
	}
	if req.Authenticated && req.SubjectID != "" {
		httpReq.Header.Set("X-Elenktis-Subject", req.SubjectID)
	}
	return httpReq, nil
}

func classifyTransportErr(err error) error {
	var netErr net.Error
	if stderrors.Is(err, context.DeadlineExceeded) || (stderrors.As(err, &netErr) && netErr.Timeout()) {
		return errors.New(errors.CodeUpstreamTimeout, errors.StatusUpstreamTimeout, "upstream backend timed out").WithCause(err)
	}
	return errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream backend unavailable").WithCause(err)
}

func (p *Pool) getOrCreate(dest *backend.Destination) *poolEntry {
	key := dest.Spec.Module + "." + dest.Spec.Name + "|" + dest.Scheme + "://" + dest.HostPort
	p.mu.RLock()
	if e, ok := p.clients[key]; ok {
		p.mu.RUnlock()
		return e
	}
	p.mu.RUnlock()

	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.clients[key]; ok {
		return e
	}

	tlsCfg := network.NewTLSConfig()
	if p.cfg.TLSMinVersion >= tls.VersionTLS13 {
		tlsCfg.MinVersion = p.cfg.TLSMinVersion
	}
	if p.cfg.RootCAs != nil {
		tlsCfg.RootCAs = p.cfg.RootCAs
	}
	tlsCfg.SetServerName(dest.Host)

	tr := &http.Transport{
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			return backend.SafeDialPinned(ctx, netw, addr, dest)
		},
		TLSClientConfig:       tlsCfg.GoTLSConfig(),
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   dest.ConnectTimeout,
		ResponseHeaderTimeout: dest.RequestTimeout,
		MaxIdleConns:          256,
		MaxConnsPerHost:       dest.MaxConnections,
		MaxIdleConnsPerHost:   minInt(dest.MaxConnections, 32),
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    false,
	}
	noRedirects := func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	e := &poolEntry{
		dest:         dest,
		client:       &http.Client{Transport: tr, Timeout: dest.RequestTimeout, CheckRedirect: noRedirects},
		streamClient: &http.Client{Transport: tr, CheckRedirect: noRedirects},
		breaker:      newCircuitBreaker(p.cfg.CircuitBreakerFailures, p.cfg.CircuitBreakerCooldown),
		retryBudget:  &retryBudget{},
	}
	p.clients[key] = e
	return e
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
