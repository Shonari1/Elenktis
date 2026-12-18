package listener

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"elenktis/proxy/artifacts"
	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/hooks"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/normalize"
	"elenktis/proxy/observability"
	"elenktis/proxy/ratelimit"
	"elenktis/proxy/replay"
	"elenktis/proxy/response"
	"elenktis/proxy/signatures"
	"elenktis/proxy/transport"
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
	Bundle                *artifacts.VerifiedBundle
	Manager               *lifecycle.Manager
	ProxyName             string
	ListenAddr            string
	DevHTTP               bool
	TLSConfig             *tls.Config
	AllowPrivateBackend   bool
	PublisherPubKey       []byte
	Authenticator         *authentication.Authenticator
	SignatureVerifier     *signatures.Verifier
	ReplayStore           replay.Store
	RateLimiter           *ratelimit.Limiter
	TransportPool         *transport.Pool
	ResourceLoader        ResourceLoader
	HookRunner            HookRunner
	NonSecurityHookStages map[string]bool
	AuditLogger           func(AuditEvent)
	Observability         *observability.Recorder
	SubjectSalt           string
	TrustedProxies        []string
	DrainTimeout          time.Duration

	// Isolated Admin / Operations endpoint configuration (Section 13.3: never on public listener).
	AdminListenAddr        string
	AdminTLSConfig         *tls.Config
	AdminAuth              lifecycle.AdminAuthenticator
	AdminRequireClientCert bool

	// Optional OpenTelemetry OTLP/HTTP collector endpoint.
	OTLPEndpoint string
	OTLPClient   *http.Client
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
			PublisherPubKey: cfg.PublisherPubKey,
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

	addr := cfg.ListenAddr
	if addr == "" {
		addr = active.Proxy.Listen
	}
	if !cfg.DevHTTP && cfg.TLSConfig == nil {
		return nil, fmt.Errorf("HTTPS TLSConfig is required unless DevHTTP=true")
	}

	auth := cfg.Authenticator
	if auth == nil {
		auth = authentication.New(authentication.Config{})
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

	srv := &Server{
		cfg:            cfg,
		manager:        mgr,
		obs:            obs,
		auth:           auth,
		sigs:           sigs,
		replay:         rep,
		limiter:        lim,
		pool:           pool,
		trustedProxies: trustedNets,
		listenAddr:     addr,
		adminAddr:      cfg.AdminListenAddr,
	}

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
		WriteTimeout:      reqTO,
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
			}),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
		}
	}
	return srv, nil
}

// Manager returns the atomic policy lifecycle Manager driving this server.
func (s *Server) Manager() *lifecycle.Manager { return s.manager }

// Observability returns the server's telemetry Recorder.
func (s *Server) Observability() *observability.Recorder { return s.obs }

// Handler returns the public HTTP handler enforcing only declared routes (no admin endpoints).
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// Addr returns the bound public listener address once Start binds the socket.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.listenAddr
}

// AdminAddr returns the bound isolated admin listener address if AdminListenAddr was configured.
func (s *Server) AdminAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.adminLn != nil {
		return s.adminLn.Addr().String()
	}
	return s.adminAddr
}

// Start binds public and optional admin listeners and serves until ctx cancels, then drains gracefully.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	if !s.cfg.DevHTTP && s.cfg.TLSConfig != nil {
		tlsCfg := s.cfg.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS13 {
			tlsCfg.MinVersion = tls.VersionTLS13
		}
		if len(tlsCfg.CurvePreferences) == 0 {
			tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		}
		ln = tls.NewListener(ln, tlsCfg)
	}

	var adminLn net.Listener
	if s.adminServer != nil {
		adminLn, err = net.Listen("tcp", s.adminAddr)
		if err != nil {
			_ = ln.Close()
			return err
		}
		if s.cfg.AdminTLSConfig != nil {
			tlsCfg := s.cfg.AdminTLSConfig.Clone()
			if tlsCfg.MinVersion < tls.VersionTLS13 {
				tlsCfg.MinVersion = tls.VersionTLS13
			}
			if len(tlsCfg.CurvePreferences) == 0 {
				tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			}
			adminLn = tls.NewListener(adminLn, tlsCfg)
		}
	}

	s.mu.Lock()
	s.ln = ln
	s.adminLn = adminLn
	s.mu.Unlock()

	errCh := make(chan error, 2)
	go func() {
		if sErr := s.httpServer.Serve(ln); sErr != nil && sErr != http.ErrServerClosed {
			errCh <- sErr
			return
		}
		errCh <- nil
	}()
	if s.adminServer != nil && adminLn != nil {
		go func() {
			if aErr := s.adminServer.Serve(adminLn); aErr != nil && aErr != http.ErrServerClosed {
				errCh <- aErr
			}
		}()
	}

	var otlpExp *telemetry.OTLPExporter
	if s.cfg.OTLPEndpoint != "" {
		otlpExp = telemetry.StartOTLPExporter(s.obs.Registry(), telemetry.OTLPConfig{
			Endpoint:    s.cfg.OTLPEndpoint,
			ServiceName: activeServiceName(s),
			Client:      s.cfg.OTLPClient,
		})
	}

	select {
	case <-ctx.Done():
		s.obs.SetDraining(true)
		drainTimeout := s.cfg.DrainTimeout
		if drainTimeout <= 0 {
			drainTimeout = 5 * time.Second
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		_ = s.httpServer.Shutdown(shutCtx)
		if s.adminServer != nil {
			_ = s.adminServer.Shutdown(shutCtx)
		}
		otlpExp.Close()
		s.pool.Close()
		return <-errCh
	case sErr := <-errCh:
		s.obs.SetDraining(true)
		if s.adminServer != nil {
			_ = s.adminServer.Close()
		}
		_ = s.httpServer.Close()
		otlpExp.Close()
		s.pool.Close()
		return sErr
	}
}

func activeServiceName(s *Server) string {
	if snap := s.manager.Active(); snap != nil && snap.Proxy.Name != "" {
		return "elenktis-proxy-" + snap.Proxy.Name
	}
	return "elenktis-proxy"
}

func newRequestID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

type hookRunnerAdapter struct {
	r *hooks.Runner
}

func (a *hookRunnerAdapter) RunHook(ctx context.Context, stage string, hook blueprint.HookBinding, in HookInput) error {
	return a.r.RunHook(ctx, stage, hook, hooks.Input{
		RequestID: in.RequestID,
		Method:    in.Method,
		Path:      in.Path,
		Headers:   in.Headers,
		Query:     in.Query,
		Route:     in.Route,
		Identity:  in.Identity,
		Validated: in.Validated,
		Response:  in.Response,
	})
}
