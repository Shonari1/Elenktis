package listener

import (
	"context"
	stderrors "errors"
	"net/http"
	"time"

	"elenktis/proxy/cache"
	"elenktis/proxy/normalize"
	"elenktis/proxy/observability"
	"elenktis/proxy/response"
	"elenktis/proxy/router"
	"elenktis/proxy/transport"
	"elenktis/proxy/validation"
	"elenktis/runtime/errors"
	"elenktis/runtime/telemetry"
)

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := newRequestID()
	traceCtx := telemetry.ExtractOrNewTrace(r.Header)
	doneInFlight := s.obs.BeginRequest()
	defer doneInFlight()

	snap := s.manager.Active()
	proxyName := s.cfg.ProxyName
	snapVer := ""
	if snap != nil {
		proxyName = snap.Proxy.Name
		snapVer = snap.Version
	}

	ev := AuditEvent{
		Timestamp: start.UTC(),
		RequestID: reqID,
		TraceID:   traceCtx.TraceID,
		SpanID:    traceCtx.SpanID,
		Proxy:     proxyName,
		Method:    r.Method,
		Path:      r.URL.Path,
	}
	var upstreamMs, bytesIn, bytesOut int64
	var rawSubject string

	defer func() {
		durMs := time.Since(start).Milliseconds()
		ev.DurationMs = durMs
		if s.cfg.AuditLogger != nil {
			s.cfg.AuditLogger(ev)
		}
		decision := observability.ClassifyHTTPStatus(ev.Status, ev.ErrorCode)
		s.obs.FinishRequest(observability.AuditRecord{
			Timestamp:         ev.Timestamp.Format(time.RFC3339Nano),
			RequestID:         reqID,
			TraceID:           traceCtx.TraceID,
			SpanID:            traceCtx.SpanID,
			ProxyID:           ev.Proxy,
			RouteID:           ev.RouteID,
			BlueprintVersion:  snapVer,
			Decision:          decision,
			Method:            ev.Method,
			Path:              ev.Path,
			Status:            ev.Status,
			DurationMs:        durMs,
			UpstreamMs:        upstreamMs,
			RejectionCategory: observability.CategoryForErrorCode(ev.ErrorCode),
			ErrorCode:         ev.ErrorCode,
			BytesIn:           bytesIn,
			BytesOut:          bytesOut,
		}, rawSubject)
	}()

	reject := func(err error) {
		var rtErr *errors.RuntimeError
		if stderrors.As(err, &rtErr) && rtErr != nil {
			ev.Status = rtErr.HTTPStatus
			ev.ErrorCode = rtErr.Code
		} else {
			ev.Status = http.StatusServiceUnavailable
			ev.ErrorCode = errors.CodeServiceUnavail
		}
		s.recordThreatForCode(r.Context(), ev.ClientIP, ev.ErrorCode)
		s.spans.Record(traceCtx.TraceID, "request", start, ev.ErrorCode)
		response.WriteError(w, err, reqID)
	}

	if snap == nil {
		reject(errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "proxy policy snapshot unavailable"))
		return
	}
	s.ensurePolicyExtensions(snap)

	timeout := time.Duration(snap.Proxy.Limits.RequestTimeoutNs)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(telemetry.WithTrace(r.Context(), traceCtx), timeout)
	defer cancel()

	// 1. Admission control (bounded concurrency + bounded queue).
	release, err := snap.Admission.Acquire(ctx)
	if err != nil {
		reject(err)
		return
	}
	defer release()

	// 2. Strict HTTP normalization and smuggling prevention.
	norm, err := normalize.NormalizeRequestWithConfig(r, normalize.Limits{
		MaxHeaderBytes: snap.Proxy.Limits.MaxHeaderBytes,
		MaxQueryBytes:  snap.Proxy.Limits.MaxQueryBytes,
		MaxBodyBytes:   snap.Proxy.Limits.MaxBodyBytes,
	}, s.trustedProxies)
	if err != nil {
		reject(err)
		return
	}
	bytesIn = int64(len(norm.Body))
	ev.Method = norm.Method
	ev.Path = norm.CanonicalPath
	ev.ClientIP = norm.ClientIP
	if handled, corsStatus, tErr := s.handleCORSAndThreat(ctx, w, r, snap, norm.ClientIP); handled {
		ev.Status = corsStatus
		return
	} else if tErr != nil {
		reject(tErr)
		return
	}
	// 3. Canonical method+path routing against immutable snapshot.
	match, err := router.Match(snap.Bundle.Registry, snap.Proxy.Name, norm.Method, norm.CanonicalPath)
	if err != nil {
		s.evalShadow(r, norm, nil)
		reject(err)
		return
	}
	route := match.Route
	ev.RouteID = route.Request.ID

	// 4. Per-IP rate limit prior to heavy crypto.
	if err := s.limiter.AllowIPContext(ctx, route.Request.ID, norm.ClientIP, snap.Proxy.Limits.RateLimitRPM); err != nil {
		reject(err)
		return
	}

	// 5. Authentication enforcement using normalized request headers and canonical path.
	authReq := r.Clone(ctx)
	authReq.Method = norm.Method
	authReq.Host = norm.Host
	authReq.Header = norm.Headers.Clone()
	authReq.URL.Path = norm.CanonicalPath
	id, err := s.auth.Authenticate(ctx, route.Request.Authentication, authReq)
	if err != nil {
		reject(err)
		return
	}
	if id != nil && id.Subject != "" {
		rawSubject = id.Subject
		ev.SubjectID = id.Subject
		if err := s.limiter.AllowSubjectContext(ctx, route.Request.ID, id.Subject, snap.Proxy.Limits.RateLimitRPM); err != nil {
			reject(err)
			return
		}
	}
	s.evalShadow(r, norm, id)

	// 6. RFC 9421 Signature verification + atomic replay prevention.
	if err := s.enforceSignatureAndReplay(ctx, norm, route, id); err != nil {
		reject(err)
		return
	}

	// Optional hook stage: after_authentication.
	if err := s.runHookIfPresent(ctx, snap, "after_authentication", HookInput{
		RequestID: reqID, Method: norm.Method, Path: norm.CanonicalPath, Headers: norm.Headers, Query: norm.QueryParams,
		Route: route, Identity: id,
	}); err != nil {
		reject(err)
		return
	}

	// 7. Strict single-pass JSON/header/query schema validation.
	validated, err := validation.ValidateRequest(norm, route.Request, snap.Proxy.Limits)
	if err != nil {
		reject(err)
		return
	}

	// Optional hook stage: after_schema_validation.
	if err := s.runHookIfPresent(ctx, snap, "after_schema_validation", HookInput{
		RequestID: reqID, Method: norm.Method, Path: norm.CanonicalPath, Headers: norm.Headers, Query: norm.QueryParams,
		Route: route, Identity: id, Validated: validated,
	}); err != nil {
		reject(err)
		return
	}

	// 8. Pure deterministic object/property policy authorization.
	if err := s.enforceAuthorization(ctx, norm, route, id, match.Params); err != nil {
		reject(err)
		return
	}

	// 8b. Route quotas, access gateway, upload inspection, and gRPC guard.
	grpcTO, err := s.enforceRouteExtensions(ctx, r, norm, route, id)
	if err != nil {
		reject(err)
		return
	}
	if grpcTO > 0 {
		var gCancel context.CancelFunc
		ctx, gCancel = context.WithTimeout(ctx, grpcTO)
		defer gCancel()
	}

	// Optional hook stage: before_forward.
	if err := s.runHookIfPresent(ctx, snap, "before_forward", HookInput{
		RequestID: reqID, Method: norm.Method, Path: norm.CanonicalPath, Headers: norm.Headers, Query: norm.QueryParams,
		Route: route, Identity: id, Validated: validated,
	}); err != nil {
		reject(err)
		return
	}
	fwdRawQuery := buildForwardQuery(route.Request, norm)
	if wsHandled, wsStatus, wsErrCode := s.tryWebSocketProxy(ctx, w, r, snap, route, norm, fwdRawQuery, reqID); wsHandled {
		ev.Status, ev.ErrorCode = wsStatus, wsErrCode
		return
	}

	// 8c. Idempotency replay/reservation for mutations.
	idemSt, replayResp, err := s.beginIdempotency(ctx, r, norm, route, id)
	if err != nil {
		reject(err)
		return
	}
	if replayResp != nil {
		ev.Status = replayResp.StatusCode
		bytesOut = int64(len(replayResp.Body))
		response.WriteUpstream(w, replayResp, reqID)
		return
	}

	// 9. Pinned static/pooled backend egress forwarding with traceparent injection.
	dest, releaseOrigin := s.selectDestination(snap, route.Backend)
	if dest == nil {
		s.finishIdempotency(ctx, idemSt, nil)
		reject(errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "backend destination unavailable"))
		return
	}
	var fwdBody []byte
	switch {
	case len(validated.NormalizedJSON) > 0:
		fwdBody = validated.NormalizedJSON
	case len(validated.CanonicalBody) > 0:
		fwdBody = validated.CanonicalBody
	}
	fwdBody, err = s.applyFieldCryptoReq(fwdBody, route)
	if err != nil {
		s.finishIdempotency(ctx, idemSt, nil)
		reject(err)
		return
	}
	fwdPath, fwdQuery := norm.CanonicalPath, fwdRawQuery
	fwdHeaders := buildForwardHeaders(route.Request, norm, validated, len(fwdBody) > 0)
	fwdPath, fwdQuery = ApplyRewrite(route.Request.Rewrite, fwdPath, fwdQuery, fwdHeaders)
	telemetry.InjectHeaders(fwdHeaders, traceCtx)

	cacheSpec := route.Request.Cache
	if cacheSpec == nil {
		cacheSpec = snap.Proxy.Cache
	}
	cacheKey := ""
	if cache.IsCacheableRequest(cacheSpec, norm.Method, route.Request.Authentication, norm.Headers) {
		cacheKey = cache.BuildKeyWithHost(route.Request.ID, norm.Host, fwdPath, fwdQuery, cacheSpec, norm.Headers)
		if hit, ok := s.respCache.Lookup(ctx, cacheKey); ok {
			releaseOrigin(0)
			if cacheSpec.RespectETag && cache.MatchETag(norm.Headers.Get("If-None-Match"), hit.ETag) {
				ev.Status = http.StatusNotModified
				w.Header().Set("ETag", hit.ETag)
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("X-Elenktis-Cache", "REVALIDATED")
				w.WriteHeader(http.StatusNotModified)
				return
			}
			hdrs := make(http.Header)
			if hit.ContentType != "" {
				hdrs.Set("Content-Type", hit.ContentType)
			}
			if hit.ETag != "" {
				hdrs.Set("ETag", hit.ETag)
			}
			for k, v := range hit.Headers {
				hdrs.Set(k, v)
			}
			hdrs.Set("X-Content-Type-Options", "nosniff")
			hdrs.Set("X-Elenktis-Cache", "HIT")
			ev.Status = hit.StatusCode
			bytesOut = int64(len(hit.Body))
			response.WriteUpstream(w, &response.UpstreamResponse{StatusCode: hit.StatusCode, Headers: hdrs, Body: hit.Body}, reqID)
			return
		}
	}

	mirrorSpec := route.Request.Mirror
	if mirrorSpec == nil {
		mirrorSpec = snap.Proxy.Mirror
	}
	s.mirrors.Enqueue(mirrorSpec, norm.Method, fwdPath, fwdQuery, fwdHeaders)

	upStart := time.Now()
	res, err := s.pool.ForwardOrStreamWithRetry(ctx, dest, &transport.ForwardRequest{
		Method:        norm.Method,
		CanonicalPath: fwdPath,
		RawQuery:      fwdQuery,
		Headers:       fwdHeaders,
		Body:          fwdBody,
		RequestID:     reqID,
		SubjectID:     ev.SubjectID,
		Authenticated: id != nil && id.Authenticated,
	}, snap.Proxy.Limits.MaxResponseBytes, route.Request.Retry)
	upDur := time.Since(upStart)
	releaseOrigin(upDur)
	upstreamMs = upDur.Milliseconds()
	ps := s.pool.Stats()
	s.obs.RecordPoolStats(ps.InFlight, ps.MaxConns)
	if err != nil {
		upCode := errors.CodeBadUpstream
		var rtErr *errors.RuntimeError
		if stderrors.As(err, &rtErr) && rtErr != nil {
			upCode = rtErr.Code
		}
		s.spans.Record(traceCtx.TraceID, "upstream", upStart, upCode)
		s.finishIdempotency(ctx, idemSt, nil)
		reject(err)
		return
	}
	s.spans.Record(traceCtx.TraceID, "upstream", upStart, "ok")
	if res.Release != nil {
		defer res.Release()
	}
	if res.Stream != nil {
		wBytes, st, ok := s.handleStreamingResponse(ctx, w, snap, route, norm, id, validated, res, idemSt, reqID, traceCtx.TraceID, start, reject)
		if !ok {
			return
		}
		bytesOut = wBytes
		ev.Status = st
		return
	}

	upResp := res.Buffered
	// Optional hook stage: after_response.
	if err := s.runHookIfPresent(ctx, snap, "after_response", HookInput{
		RequestID: reqID, Method: norm.Method, Path: norm.CanonicalPath, Headers: norm.Headers, Query: norm.QueryParams,
		Route: route, Identity: id, Validated: validated, Response: upResp,
	}); err != nil {
		s.finishIdempotency(ctx, idemSt, nil)
		reject(err)
		return
	}
	if err := s.applyResponseGuards(upResp, route, snap); err != nil {
		s.finishIdempotency(ctx, idemSt, nil)
		reject(err)
		return
	}
	s.finishIdempotency(ctx, idemSt, upResp)
	if cacheKey != "" {
		s.respCache.Store(ctx, cacheKey, cacheSpec, upResp.StatusCode, upResp.Headers, upResp.Body)
	}
	s.spans.Record(traceCtx.TraceID, "request", start, "ok")

	bytesOut = int64(len(upResp.Body))
	ev.Status = upResp.StatusCode
	response.WriteUpstream(w, upResp, reqID)
}
