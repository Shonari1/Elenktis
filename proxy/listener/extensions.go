package listener

import (
	"context"
	stderrors "errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/grpcguard"
	"elenktis/proxy/idempotency"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/normalize"
	"elenktis/proxy/response"
	"elenktis/proxy/security"
	"elenktis/proxy/validation"
	"elenktis/proxy/websocket"
	"elenktis/runtime/errors"
)

type lifecycleManagerAlias = lifecycle.Manager

func (s *Server) buildBackendPools(snap *lifecycle.Snapshot) map[string]*backend.Pool {
	if snap == nil || snap.Bundle == nil || snap.Bundle.Manifest == nil {
		return nil
	}
	pools := make(map[string]*backend.Pool, len(snap.Bundle.Manifest.Backends))
	for _, b := range snap.Bundle.Manifest.Backends {
		if len(b.Origins) == 0 {
			continue
		}
		p, err := backend.NewPool(b, s.cfg.AllowPrivateBackend)
		if err != nil {
			continue
		}
		pools[b.Name] = p
		if b.Module != "" {
			pools[b.Module+"."+b.Name] = p
		}
	}
	return pools
}

func (s *Server) initBackendPools(snap *lifecycle.Snapshot) {
	s.pools = s.buildBackendPools(snap)
}

func (s *Server) startPoolProbes(ctx context.Context) {
	s.extMu.Lock()
	defer s.extMu.Unlock()
	if s.probeCancel != nil {
		s.probeCancel()
	}
	pCtx, pCancel := context.WithCancel(ctx)
	s.probeCtx = pCtx
	s.probeCancel = pCancel
	seen := make(map[*backend.Pool]bool, len(s.pools))
	for _, p := range s.pools {
		if p != nil && !seen[p] {
			seen[p] = true
			p.StartProbes(pCtx, nil)
		}
	}
}

func (s *Server) stopPools() {
	s.extMu.Lock()
	cancel := s.probeCancel
	s.probeCancel = nil
	s.probeCtx = nil
	pools := s.pools
	s.extMu.Unlock()
	if cancel != nil {
		cancel()
	}
	seen := make(map[*backend.Pool]bool, len(pools))
	for _, p := range pools {
		if p != nil && !seen[p] {
			seen[p] = true
			p.Stop()
		}
	}
}

func (s *Server) ensurePolicyExtensions(snap *lifecycle.Snapshot) {
	if snap == nil || snap.Generation == s.policyGen.Load() {
		return
	}
	s.extMu.Lock()
	defer s.extMu.Unlock()
	if snap.Generation == s.policyGen.Load() {
		return
	}
	oldPools := s.pools
	seen := make(map[*backend.Pool]bool, len(oldPools))
	for _, p := range oldPools {
		if p != nil && !seen[p] {
			seen[p] = true
			p.Stop()
		}
	}
	s.pools = s.buildBackendPools(snap)
	if s.probeCtx != nil {
		started := make(map[*backend.Pool]bool, len(s.pools))
		for _, p := range s.pools {
			if p != nil && !started[p] {
				started[p] = true
				p.StartProbes(s.probeCtx, nil)
			}
		}
	}
	if snap.Proxy.Threat != nil && snap.Proxy.Threat.Enabled {
		if s.threat == nil {
			ts := security.NewThreatScorer(*snap.Proxy.Threat, nil)
			ts.SetBackend(s.cfg.ThreatBackend)
			s.threat = ts
		} else {
			s.threat.SetBackend(s.cfg.ThreatBackend)
		}
	} else {
		s.threat = nil
	}
	s.policyGen.Store(snap.Generation)
}

func (s *Server) selectDestination(snap *lifecycle.Snapshot, b blueprint.BackendSpec) (*backend.Destination, func(time.Duration)) {
	s.extMu.RLock()
	p := s.pools[b.Module+"."+b.Name]
	if p == nil {
		p = s.pools[b.Name]
	}
	s.extMu.RUnlock()
	if p != nil {
		if o := p.Select(atomic.AddUint64(&s.lbSeq, 1)); o != nil {
			return o.Dest, o.Acquire()
		}
	}
	dest, _ := lookupDestination(snap, b)
	return dest, func(time.Duration) {}
}

func (s *Server) handleCORSAndThreat(ctx context.Context, w http.ResponseWriter, r *http.Request, snap *lifecycle.Snapshot, clientIP string) (handled bool, status int, err error) {
	response.ApplySecurityHeaders(w.Header(), snap.Proxy.SecurityHeaders)
	if handled, corsStatus := response.HandleCORSWithStatus(w, r, snap.Proxy.CORS); handled {
		return true, corsStatus, nil
	}
	s.extMu.RLock()
	threat := s.threat
	s.extMu.RUnlock()
	if threat != nil {
		action, delay := threat.EvaluateContext(ctx, clientIP)
		switch action {
		case security.ThreatBlock:
			return false, http.StatusTooManyRequests, errors.New(errors.CodeRateLimited, http.StatusTooManyRequests, "client temporarily blocked due to repeated violations")
		case security.ThreatTarpit:
			security.SleepTarpit(ctx, delay)
		}
	}
	return false, 0, nil
}

func (s *Server) recordThreatForCode(ctx context.Context, ip, errCode string) {
	s.extMu.RLock()
	threat := s.threat
	s.extMu.RUnlock()
	if threat == nil || ip == "" {
		return
	}
	switch errCode {
	case errors.CodeAuthFailed:
		threat.RecordContext(ctx, ip, "auth_fail")
	case errors.CodeSignatureInvalid:
		threat.RecordContext(ctx, ip, "sig_fail")
	case errors.CodeReplayDetected:
		threat.RecordContext(ctx, ip, "replay")
	case errors.CodeMalformedRequest, errors.CodeSchemaInvalid:
		threat.RecordContext(ctx, ip, "schema_probe")
	}
}

func (s *Server) enforceRouteExtensions(ctx context.Context, r *http.Request, norm *normalize.NormalizedRequest, route *blueprint.CompiledRoute, id *authentication.Identity) (time.Duration, error) {
	tenantKey := norm.ClientIP
	if id != nil && id.Subject != "" {
		tenantKey = id.Subject
	}
	if err := s.limiter.AllowQuotaContext(ctx, route.Request.ID, tenantKey, route.Request.Quota); err != nil {
		return 0, err
	}
	if route.Request.Access != nil && route.Request.Access.Required {
		var role string
		var claims map[string]any
		if id != nil {
			role = id.Role
			claims = id.Claims
		}
		trustHdrs := normalize.IsTrustedPeer(r.RemoteAddr, s.trustedProxies)
		posture := security.ExtractPostureWithTrust(r, trustHdrs, role, claims)
		if id != nil {
			posture.Subject = id.Subject
		}
		if err := security.EvaluateAccessGate(route.Request.Access, posture, time.Now()); err != nil {
			return 0, err
		}
	}
	if route.Request.Upload != nil {
		if err := validation.InspectUpload(norm.Body, norm.ContentType, norm.Headers.Get("Content-Digest"), route.Request.Upload); err != nil {
			return 0, err
		}
	}
	if grpcguard.IsGRPC(r) || (route.Request.GRPC != nil && route.Request.GRPC.Enabled) {
		return grpcguard.Validate(r, norm.Body, route.Request.GRPC)
	}
	return 0, nil
}

func (s *Server) tryWebSocketProxy(ctx context.Context, w http.ResponseWriter, r *http.Request, snap *lifecycle.Snapshot, route *blueprint.CompiledRoute, norm *normalize.NormalizedRequest, fwdRawQuery, reqID string) (bool, int, string) {
	if !websocket.IsUpgradeRequest(r) {
		return false, 0, ""
	}
	dest, releaseOrigin := s.selectDestination(snap, route.Backend)
	if dest == nil {
		response.WriteError(w, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "backend unavailable"), reqID)
		return true, errors.StatusBadUpstream, errors.CodeBadUpstream
	}
	upStart := time.Now()
	defer func() { releaseOrigin(time.Since(upStart)) }()
	scheme := "ws"
	if dest.Scheme == "https" {
		scheme = "wss"
	}
	target := norm.CanonicalPath
	if fwdRawQuery != "" {
		target += "?" + fwdRawQuery
	}
	upstreamURL := scheme + "://" + dest.HostPort + target
	upgraded, err := websocket.ProxyWithClient(ctx, w, r, upstreamURL, s.cfg.AllowPrivateBackend, route.Request.WebSocket, s.limiter, route.Request.ID, norm.ClientIP)
	if err != nil {
		status := errors.StatusBadUpstream
		code := errors.CodeBadUpstream
		var rtErr *errors.RuntimeError
		if stderrors.As(err, &rtErr) && rtErr != nil {
			status = rtErr.HTTPStatus
			code = rtErr.Code
		}
		if !upgraded {
			response.WriteError(w, err, reqID)
		}
		return true, status, code
	}
	return true, http.StatusSwitchingProtocols, ""
}

type idemState struct {
	key         string
	fingerprint string
	ttl         time.Duration
}

func (s *Server) beginIdempotency(ctx context.Context, r *http.Request, norm *normalize.NormalizedRequest, route *blueprint.CompiledRoute, id *authentication.Identity) (*idemState, *response.UpstreamResponse, error) {
	spec := route.Request.Idempotency
	if spec == nil || !spec.Required || s.idem == nil {
		return nil, nil, nil
	}
	if spec.Store == "distributed" && s.cfg.IdempotencyStore == nil {
		return nil, nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed idempotency store unconfigured")
	}
	if norm.Method != http.MethodPost && norm.Method != http.MethodPut && norm.Method != http.MethodPatch {
		return nil, nil, nil
	}
	hdr := spec.Header
	if hdr == "" {
		hdr = idempotency.DefaultHeader
	}
	vals := r.Header.Values(hdr)
	if len(vals) > 1 {
		return nil, nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "duplicate "+hdr+" header")
	}
	rawKey := ""
	if len(vals) == 1 {
		rawKey = vals[0]
	}
	if rawKey == "" {
		return nil, nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "missing required "+hdr+" header")
	}
	subject := ""
	if id != nil {
		subject = id.Subject
	}
	scope := encodeIdemScope(route.Request.ID, subject, rawKey)
	fp := idempotency.Fingerprint(norm.Method, norm.CanonicalPath, norm.Body)
	ttl := time.Duration(spec.TTLNs)
	existing, created, err := s.idem.Reserve(ctx, scope, fp, ttl)
	if err != nil {
		return nil, nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "idempotency store unavailable").WithCause(err)
	}
	if !created {
		replay, chkErr := idempotency.CheckReservation(existing, fp)
		if chkErr != nil {
			return nil, nil, chkErr
		}
		if replay && existing != nil {
			hdrs := make(http.Header)
			if existing.ContentType != "" {
				hdrs.Set("Content-Type", existing.ContentType)
			}
			for k, v := range existing.Headers {
				hdrs.Set(k, v)
			}
			hdrs.Set("Idempotency-Replayed", "true")
			return nil, &response.UpstreamResponse{StatusCode: existing.StatusCode, Headers: hdrs, Body: existing.Body}, nil
		}
	}
	return &idemState{key: scope, fingerprint: fp, ttl: ttl}, nil, nil
}

func (s *Server) finishIdempotency(ctx context.Context, st *idemState, up *response.UpstreamResponse) {
	if st == nil || s.idem == nil {
		return
	}
	if up == nil || up.StatusCode >= http.StatusInternalServerError {
		_ = s.idem.Release(ctx, st.key)
		return
	}
	safeHdrs := make(map[string]string)
	for k, vals := range up.Headers {
		if len(vals) == 0 {
			continue
		}
		lk := strings.ToLower(k)
		switch lk {
		case "content-type", "content-length", "transfer-encoding", "connection",
			"keep-alive", "set-cookie", "idempotency-replayed", "upgrade", "te", "trailer":
			continue
		}
		if strings.HasPrefix(lk, "x-elenktis-internal-") {
			continue
		}
		safeHdrs[k] = vals[len(vals)-1]
	}
	_ = s.idem.Complete(ctx, st.key, idempotency.Record{
		Fingerprint: st.fingerprint,
		StatusCode:  up.StatusCode,
		ContentType: up.Headers.Get("Content-Type"),
		Headers:     safeHdrs,
		Body:        up.Body,
	}, st.ttl)
}

func encodeIdemScope(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
		b.WriteByte('|')
	}
	return b.String()
}

func (s *Server) applyFieldCryptoReq(body []byte, route *blueprint.CompiledRoute) ([]byte, error) {
	if s.fieldCrypto == nil || route.Request.FieldCrypto == nil || len(body) == 0 {
		return body, nil
	}
	return s.fieldCrypto.TransformRequestJSON(body, route.Request.FieldCrypto)
}

func (s *Server) applyResponseGuards(up *response.UpstreamResponse, route *blueprint.CompiledRoute, snap *lifecycle.Snapshot) error {
	if up == nil {
		return nil
	}
	response.ApplySecurityHeaders(up.Headers, snap.Proxy.SecurityHeaders)
	if snap.Proxy.CORS != nil {
		response.StripUpstreamCORS(up.Headers)
	}
	if s.fieldCrypto != nil && route.Request.FieldCrypto != nil && len(up.Body) > 0 {
		detok, err := s.fieldCrypto.DetokenizeResponseJSON(up.Body, route.Request.FieldCrypto)
		if err != nil {
			return err
		}
		up.Body = detok
	}
	return response.ApplyResponseDLP(up, route.Request.ResponsePolicy)
}
