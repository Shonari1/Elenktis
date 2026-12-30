package listener

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/ca"
	"elenktis/proxy/cache"
	"elenktis/proxy/hooks"
	"elenktis/proxy/idempotency"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/normalize"
	"elenktis/proxy/observability"
	"elenktis/proxy/ratelimit"
	"elenktis/proxy/replay"
	"elenktis/proxy/response"
	"elenktis/proxy/security"
	"elenktis/proxy/signatures"
	"elenktis/proxy/transport"
	"elenktis/proxy/tunnel"
	"elenktis/proxy/validation"
	"elenktis/runtime/telemetry"
)

// HookInput passes immutable context into a Stage 13 sandboxed hook executor.
type HookInput struct {
	RequestID string
	Method    string
	Path      string
	Headers   http.Header
	Query     map[string][]string
	Route     *blueprint.CompiledRoute
	Identity  *authentication.Identity
	Validated *validation.ValidatedPayload
	Response  *response.UpstreamResponse
}

// HookRunner executes registered Elenktis hook functions without exposing runtime internals.
type HookRunner interface {
	RunHook(ctx context.Context, stage string, hook blueprint.HookBinding, in HookInput) error
}

// ResourceLoader resolves trusted authoritative resource attributes for policy evaluation.
type ResourceLoader interface {
	LoadResource(ctx context.Context, route *blueprint.CompiledRoute, id *authentication.Identity, pathParams map[string]string) (map[string]any, error)
}

// AuditEvent captures structured, redacted security and operational request outcomes.
type AuditEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	RequestID  string    `json:"request_id"`
	TraceID    string    `json:"trace_id,omitempty"`
	SpanID     string    `json:"span_id,omitempty"`
	Proxy      string    `json:"proxy"`
	RouteID    string    `json:"route_id,omitempty"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	ClientIP   string    `json:"client_ip"`
	SubjectID  string    `json:"subject_id,omitempty"`
	Status     int       `json:"status"`
	ErrorCode  string    `json:"error_code,omitempty"`
	DurationMs int64     `json:"duration_ms"`
}

// Config configures the Request Proxy HTTP/TLS listener, atomic lifecycle, observability, and admin ops listener.
type Config struct {
	Bundle                  *artifacts.VerifiedBundle
	Manager                 *lifecycle.Manager
	ProxyName               string
	ListenAddr              string
	DevHTTP                 bool
	AllowInsecurePublicHTTP bool
	TLSConfig               *tls.Config
	AllowPrivateBackend     bool
	PublisherPubKey         []byte
	AllowUnsignedArtifacts  bool
	Authenticator           *authentication.Authenticator
	SignatureVerifier       *signatures.Verifier
	ReplayStore             replay.Store
	RateLimiter             *ratelimit.Limiter
	TransportPool           *transport.Pool
	ResourceLoader          ResourceLoader
	HookRunner              HookRunner
	NonSecurityHookStages   map[string]bool
	AuditLogger             func(AuditEvent)
	Observability           *observability.Recorder
	SubjectSalt             string
	TrustedProxies          []string
	DrainTimeout            time.Duration

	// Isolated Admin / Operations endpoint configuration (Section 13.3: never on public listener).
	AdminListenAddr        string
	AdminTLSConfig         *tls.Config
	AdminAuth              lifecycle.AdminAuthenticator
	AdminRequireClientCert bool

	// Optional OpenTelemetry OTLP/HTTP collector endpoint.
	OTLPEndpoint string
	OTLPClient   *http.Client

	// Optional zero-trust, tunnel, CA, and app-security extensions.
	FieldCrypto         *security.FieldCrypto
	IdempotencyStore    idempotency.Store
	EdgeHub             *tunnel.EdgeHub
	CA                  *ca.Authority
	Spans               *telemetry.SpanRecorder
	ThreatBackend       security.ThreatBackend
	AdminFailureBackend lifecycle.AdminFailureBackend
	CacheStore          *cache.Store
}

// Server serves one Request Proxy with atomic snapshot policy swaps and optional isolated admin endpoints.
type Server struct {
	cfg            Config
	manager        *lifecycle.Manager
	obs            *observability.Recorder
	auth           *authentication.Authenticator
	sigs           *signatures.Verifier
	replay         replay.Store
	limiter        *ratelimit.Limiter
	pool           *transport.Pool
	extMu          sync.RWMutex
	policyGen      atomic.Uint64
	probeCtx       context.Context
	probeCancel    context.CancelFunc
	pools          map[string]*backend.Pool
	lbSeq          uint64
	threat         *security.ThreatScorer
	fieldCrypto    *security.FieldCrypto
	idem           idempotency.Store
	respCache      *cache.Store
	mirrors        *MirrorPool
	spans          *telemetry.SpanRecorder
	trustedProxies []*net.IPNet

	mu          sync.Mutex
	ln          net.Listener
	httpServer  *http.Server
	listenAddr  string
	adminLn     net.Listener
	adminServer *http.Server
	adminAddr   string
}

// NewServer builds and validates a ready-to-serve Request Proxy Server.
func NewServer(cfg Config) (*Server, error) {
	obs := cfg.Observability
	if obs == nil {
		obs = observability.NewRecorder(nil, cfg.SubjectSalt)
	}

	hookStatsCb := func(st hooks.ExecutionStats) {
		obs.RecordHookStats(st.FuelUsed, st.HeapBytes, st.ActiveTasks, st.QueueDepth)
	}

	mgr := cfg.Manager
	if mgr == nil {
		if cfg.Bundle == nil || cfg.Bundle.Registry == nil {
			return nil, fmt.Errorf("verified .elrp bundle or lifecycle.Manager required")
		}
		snap, err := lifecycle.BuildSnapshot(context.Background(), 1, cfg.Bundle, lifecycle.SnapshotOptions{
			ProxyName:             cfg.ProxyName,
			AllowPrivateBackend:   cfg.AllowPrivateBackend,
			NonSecurityHookStages: cfg.NonSecurityHookStages,
			OnHookStats:           hookStatsCb,
		})
		if err != nil {
			return nil, err
		}
		mgr = lifecycle.NewManager(snap, lifecycle.ManagerConfig{
			PublisherPubKey:        cfg.PublisherPubKey,
			AllowUnsignedArtifacts: cfg.AllowUnsignedArtifacts,
			SnapshotOptions: lifecycle.SnapshotOptions{
				ProxyName:             snap.Proxy.Name,
				AllowPrivateBackend:   cfg.AllowPrivateBackend,
				NonSecurityHookStages: cfg.NonSecurityHookStages,
				OnHookStats:           hookStatsCb,
			},
			Observability: obs,
		})
	} else {
		if snap := mgr.Active(); snap != nil {
			obs.SetSnapshotReady(true)
		}
	}

	active := mgr.Active()
	if active == nil {
		return nil, fmt.Errorf("lifecycle manager has no active policy snapshot")
	}

	if cfg.Manager == nil {
		if len(cfg.PublisherPubKey) > 0 {
			if err := lifecycle.VerifyPublisherSignature(cfg.Bundle.RawBytes, cfg.Bundle.Header.DigestHex, cfg.PublisherPubKey); err != nil {
				return nil, fmt.Errorf("verify initial .elrp publisher signature: %w", err)
			}
		} else if !cfg.AllowUnsignedArtifacts {
			return nil, fmt.Errorf("production server requires PublisherPubKey (or explicit AllowUnsignedArtifacts for development)")
		}
	} else if !cfg.AllowUnsignedArtifacts && !mgr.HasPublisherTrust() {
		return nil, fmt.Errorf("production lifecycle manager requires PublisherPubKey (or explicit AllowUnsignedArtifacts for development)")
	}

	addr := cfg.ListenAddr
	if addr == "" {
		addr = active.Proxy.Listen
	}
	if cfg.DevHTTP && cfg.TLSConfig != nil {
		return nil, fmt.Errorf("contradictory configuration: DevHTTP=true cannot be combined with TLSConfig")
	}
	if cfg.TLSConfig == nil {
		if !cfg.DevHTTP {
			return nil, fmt.Errorf("HTTPS TLSConfig is required unless DevHTTP=true")
		}
		if !IsLoopbackListenAddr(addr) && !cfg.AllowInsecurePublicHTTP {
			return nil, fmt.Errorf("plaintext DevHTTP is restricted to loopback addresses unless AllowInsecurePublicHTTP=true")
		}
	}
	if cfg.AdminListenAddr != "" && cfg.AdminTLSConfig == nil && !IsLoopbackListenAddr(cfg.AdminListenAddr) {
		return nil, fmt.Errorf("admin listener requires AdminTLSConfig on non-loopback address %q", cfg.AdminListenAddr)
	}

	auth := cfg.Authenticator
	if auth == nil {
		authCfg := authentication.Config{}
		if cfg.CA != nil {
			authCfg.RevokedChecker = func(ctx context.Context, serialHex string) bool {
				return cfg.CA.IsRevoked(ctx, serialHex)
			}
		}
		auth = authentication.New(authCfg)
	}
	if auth.HasDistributedSessions() {
		obs.RegisterProbe("session_store", auth.PingSessions)
	}
	sigs := cfg.SignatureVerifier
	if sigs == nil {
		sigs = signatures.NewVerifier(nil, nil)
	}
	rep := cfg.ReplayStore
	if rep == nil {
		rep = replay.NewMemoryStore(100000, nil)
	}
	if pinger, ok := rep.(interface{ Ping(context.Context) error }); ok {
		obs.RegisterProbe("replay_store", pinger.Ping)
	}
	lim := cfg.RateLimiter
	if lim == nil {
		lim = ratelimit.New(65536, nil)
	}
	if lim.HasDistributedBackend() {
		obs.RegisterProbe("rate_limiter", lim.Ping)
	}
	pool := cfg.TransportPool
	if pool == nil {
		pool = transport.NewPool(transport.PoolConfig{AllowPrivateInTests: cfg.AllowPrivateBackend})
	}
	trustedNets, err := normalize.ParseTrustedProxyCIDRs(cfg.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("invalid trusted proxy CIDR: %w", err)
	}

	spans := cfg.Spans
	if spans == nil {
		spans = telemetry.NewSpanRecorder(1024)
	}
	idem := cfg.IdempotencyStore
	if idem == nil {
		idem = idempotency.NewMemoryStore(16384, nil)
	}
	var threat *security.ThreatScorer
	if active.Proxy.Threat != nil && active.Proxy.Threat.Enabled {
		threat = security.NewThreatScorer(*active.Proxy.Threat, nil)
		threat.SetBackend(cfg.ThreatBackend)
	}

	respCache := cfg.CacheStore
	if respCache == nil {
		respCache = cache.New(0, nil, nil)
	}
	srv := &Server{
		cfg:            cfg,
		manager:        mgr,
		obs:            obs,
		auth:           auth,
		sigs:           sigs,
		replay:         rep,
		limiter:        lim,
		pool:           pool,
		threat:         threat,
		fieldCrypto:    cfg.FieldCrypto,
		idem:           idem,
		respCache:      respCache,
		mirrors:        NewMirrorPool(cfg.AllowPrivateBackend),
		spans:          spans,
		trustedProxies: trustedNets,
		listenAddr:     addr,
		adminAddr:      cfg.AdminListenAddr,
	}
	srv.initBackendPools(active)
	srv.policyGen.Store(active.Generation)

	reqTO := time.Duration(active.Proxy.Limits.RequestTimeoutNs)
	if reqTO <= 0 {
		reqTO = 10 * time.Second
	}
	maxHdr := int(active.Proxy.Limits.MaxHeaderBytes)
	if maxHdr <= 0 {
		maxHdr = 16384
	}
	srv.httpServer = &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       reqTO,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHdr,
	}
	if cfg.AdminListenAddr != "" {
		srv.adminServer = &http.Server{
			Addr: cfg.AdminListenAddr,
			Handler: lifecycle.NewAdminHandler(lifecycle.AdminHandlerConfig{
				Manager:           mgr,
				Observability:     obs,
				Authenticator:     cfg.AdminAuth,
				RequireClientCert: cfg.AdminRequireClientCert,
				FailureBackend:    cfg.AdminFailureBackend,
				Inspector:         srv.InspectSnapshot,
			}),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    maxHdr,
		}
	}
	return srv, nil
}

// IsLoopbackListenAddr reports whether host:port binds strictly to a loopback interface.
func IsLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
