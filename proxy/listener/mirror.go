package listener

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/stdlib/network"
)

const (
	mirrorQueueCap    = 64
	mirrorWorkers     = 2
	mirrorMaxReadBody = 64 << 10
)

var strippedMirrorHeaders = map[string]bool{
	"host":                  true,
	"content-length":        true,
	"transfer-encoding":     true,
	"connection":            true,
	"upgrade":               true,
	"te":                    true,
	"trailer":               true,
	"keep-alive":            true,
	"proxy-connection":      true,
	"proxy-authenticate":    true,
	"proxy-authorization":   true,
	"authorization":         true,
	"cookie":                true,
	"set-cookie":            true,
	"x-api-key":             true,
	"x-auth-token":          true,
	"x-elenktis-session":    true,
	"x-elenktis-nonce":      true,
	"x-elenktis-timestamp":  true,
	"x-elenktis-request-id": true,
	"signature":             true,
	"signature-input":       true,
	"forwarded":             true,
	"x-forwarded-for":       true,
	"x-forwarded-host":      true,
	"x-forwarded-proto":     true,
	"x-forwarded-port":      true,
	"x-real-ip":             true,
}

type mirrorJob struct {
	target            string
	method            string
	path              string
	rawQuery          string
	headers           http.Header
	timeout           time.Duration
	insecureAllowHTTP bool
}

// MirrorPool asynchronously fires bounded, non-blocking read-only traffic copies to staging backends.
type MirrorPool struct {
	jobs         chan mirrorJob
	allowPrivate bool
	client       *http.Client
	wg           sync.WaitGroup
	mu           sync.Mutex
	closed       bool
}

// NewMirrorPool starts a bounded worker pool for SSRF-checked GET/HEAD traffic mirroring.
func NewMirrorPool(allowPrivate bool) *MirrorPool {
	netCfg := network.DefaultConfig()
	netCfg.AllowPrivateIPs = allowPrivate
	tr := &http.Transport{
		DialContext: func(dCtx context.Context, netw, addr string) (net.Conn, error) {
			return network.SafeDialContext(dCtx, netw, addr, netCfg)
		},
		TLSClientConfig:     network.NewTLSConfig().GoTLSConfig(),
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
	}
	mp := &MirrorPool{
		jobs:         make(chan mirrorJob, mirrorQueueCap),
		allowPrivate: allowPrivate,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	for i := 0; i < mirrorWorkers; i++ {
		mp.wg.Add(1)
		go mp.worker()
	}
	return mp
}

// Enqueue schedules a mirror copy if the request is read-only (GET/HEAD) and passes sampling.
// Returns true if enqueued, false if skipped or queue full (never blocks the primary request).
func (mp *MirrorPool) Enqueue(spec *blueprint.MirrorPolicySpec, method, path, rawQuery string, srcHdrs http.Header) bool {
	if mp == nil || spec == nil || !spec.Enabled || strings.TrimSpace(spec.Target) == "" {
		return false
	}
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	if srcHdrs != nil && strings.EqualFold(strings.TrimSpace(srcHdrs.Get("X-Elenktis-Mirror")), "true") {
		return false
	}
	if spec.SamplePercent <= 0 {
		return false
	}
	if spec.SamplePercent < 100 && !sampleHit(spec.SamplePercent) {
		return false
	}
	timeout := time.Duration(spec.TimeoutNs)
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	hdrs := make(http.Header)
	for k, vals := range srcHdrs {
		lk := strings.ToLower(k)
		// Strip credentials, signatures, session tokens, forwarding, internal, and hop-by-hop headers before mirroring.
		if strippedMirrorHeaders[lk] || strings.HasPrefix(lk, "x-elenktis-internal-") {
			continue
		}
		for _, v := range vals {
			hdrs.Add(k, v)
		}
	}
	hdrs.Set("X-Elenktis-Mirror", "true")

	mp.mu.Lock()
	if mp.closed {
		mp.mu.Unlock()
		return false
	}
	select {
	case mp.jobs <- mirrorJob{
		target:            spec.Target,
		method:            method,
		path:              path,
		rawQuery:          rawQuery,
		headers:           hdrs,
		timeout:           timeout,
		insecureAllowHTTP: spec.InsecureAllowHTTP,
	}:
		mp.mu.Unlock()
		return true
	default:
		mp.mu.Unlock()
		return false
	}
}

// Close stops accepting mirror jobs, waits for in-flight workers to finish, and releases idle sockets.
func (mp *MirrorPool) Close() {
	if mp == nil {
		return
	}
	mp.mu.Lock()
	if mp.closed {
		mp.mu.Unlock()
		return
	}
	mp.closed = true
	close(mp.jobs)
	mp.mu.Unlock()
	mp.wg.Wait()
	if mp.client != nil {
		mp.client.CloseIdleConnections()
	}
}

func (mp *MirrorPool) worker() {
	defer mp.wg.Done()
	for job := range mp.jobs {
		mp.sendOne(job)
	}
}

func (mp *MirrorPool) sendOne(job mirrorJob) {
	base, err := url.Parse(strings.TrimSpace(job.target))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Hostname() == "" || base.User != nil {
		return
	}
	// Plaintext HTTP requires explicit InsecureAllowHTTP independently of allowPrivate.
	if base.Scheme == "http" && !job.insecureAllowHTTP {
		return
	}
	joinedPath := strings.TrimRight(base.Path, "/") + "/" + strings.TrimLeft(job.path, "/")
	if base.Path == "" || base.Path == "/" {
		joinedPath = job.path
	}
	targetURL := strings.TrimRight(base.Scheme+"://"+base.Host, "/") + joinedPath
	if job.rawQuery != "" {
		targetURL += "?" + job.rawQuery
	}
	ctx, cancel := context.WithTimeout(context.Background(), job.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, job.method, targetURL, nil)
	if err != nil {
		return
	}
	req.Header = job.headers
	resp, err := mp.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, mirrorMaxReadBody))
	_ = resp.Body.Close()
}

func sampleHit(pct int) bool {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:])%100) < pct
}
