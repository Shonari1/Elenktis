package listener

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/proxy/ca"
	"elenktis/proxy/hooks"
	"elenktis/proxy/observability"
	"elenktis/runtime/telemetry"
)

// Start binds public and optional admin listeners and serves until ctx cancels, then drains gracefully.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	if !s.cfg.DevHTTP && s.cfg.TLSConfig != nil {
		ln = tls.NewListener(ln, hardenTLSWithCA(s.cfg.TLSConfig, s.cfg.CA))
	}

	var adminLn net.Listener
	if s.adminServer != nil {
		adminLn, err = net.Listen("tcp", s.adminAddr)
		if err != nil {
			_ = ln.Close()
			return err
		}
		if s.cfg.AdminTLSConfig != nil {
			adminLn = tls.NewListener(adminLn, hardenTLSWithCA(s.cfg.AdminTLSConfig, s.cfg.CA))
		}
	}

	s.mu.Lock()
	s.ln = ln
	s.adminLn = adminLn
	s.mu.Unlock()
	s.startPoolProbes(ctx)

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
			Spans:       s.spans,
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
		s.mirrors.Close()
		s.stopPools()
		s.pool.Close()
		return <-errCh
	case sErr := <-errCh:
		s.obs.SetDraining(true)
		if s.adminServer != nil {
			_ = s.adminServer.Close()
		}
		_ = s.httpServer.Close()
		otlpExp.Close()
		s.mirrors.Close()
		s.stopPools()
		s.pool.Close()
		return sErr
	}
}

func hardenTLS(base *tls.Config) *tls.Config {
	tlsCfg := base.Clone()
	if tlsCfg.MinVersion < tls.VersionTLS13 {
		tlsCfg.MinVersion = tls.VersionTLS13
	}
	if len(tlsCfg.CurvePreferences) == 0 {
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return tlsCfg
}

func hardenTLSWithCA(base *tls.Config, authority *ca.Authority) *tls.Config {
	tlsCfg := hardenTLS(base)
	if authority == nil {
		return tlsCfg
	}
	prevVerify := tlsCfg.VerifyPeerCertificate
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if prevVerify != nil {
			if err := prevVerify(rawCerts, verifiedChains); err != nil {
				return err
			}
		}
		if len(verifiedChains) > 0 && len(verifiedChains[0]) > 0 {
			leaf := verifiedChains[0][0]
			if leaf.SerialNumber != nil {
				serialHex := strings.ToLower(hex.EncodeToString(leaf.SerialNumber.Bytes()))
				revCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				revoked := authority.IsRevoked(revCtx, serialHex)
				cancel()
				if revoked {
					return fmt.Errorf("client certificate %s revoked", serialHex)
				}
			}
		}
		return nil
	}
	return tlsCfg
}

// Manager returns the atomic policy lifecycle Manager driving this server.
func (s *Server) Manager() *lifecycleManagerAlias { return s.manager }

// Observability returns the server's telemetry Recorder.
func (s *Server) Observability() *observability.Recorder { return s.obs }

// Handler returns the public HTTP handler enforcing only declared routes (no admin endpoints).
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serveHTTP) }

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
