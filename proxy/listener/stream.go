package listener

import (
	"context"
	"net/http"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/grpcguard"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/normalize"
	"elenktis/proxy/response"
	"elenktis/proxy/transport"
	"elenktis/proxy/validation"
)

func (s *Server) handleStreamingResponse(
	ctx context.Context,
	w http.ResponseWriter,
	snap *lifecycle.Snapshot,
	route *blueprint.CompiledRoute,
	norm *normalize.NormalizedRequest,
	id *authentication.Identity,
	validated *validation.ValidatedPayload,
	res *transport.StreamResult,
	idemSt *idemState,
	reqID string,
	traceID string,
	start time.Time,
	reject func(error),
) (bytesOut int64, status int, handled bool) {
	response.ApplySecurityHeaders(res.Headers, snap.Proxy.SecurityHeaders)
	if snap.Proxy.CORS != nil {
		response.StripUpstreamCORS(res.Headers)
	}
	hookResp := &response.UpstreamResponse{StatusCode: res.Stream.StatusCode, Headers: res.Headers}
	if err := s.runHookIfPresent(ctx, snap, "after_response", HookInput{
		RequestID: reqID, Method: norm.Method, Path: norm.CanonicalPath, Headers: norm.Headers, Query: norm.QueryParams,
		Route: route, Identity: id, Validated: validated, Response: hookResp,
	}); err != nil {
		_ = res.Stream.Body.Close()
		s.finishIdempotency(ctx, idemSt, nil)
		reject(err)
		return 0, 0, false
	}
	var scrub func([]byte) []byte
	if route.Request.ResponsePolicy != nil && route.Request.ResponsePolicy.RedactPatterns {
		pol := route.Request.ResponsePolicy
		scrub = func(chunk []byte) []byte {
			return response.ScrubStreamBytes(chunk, pol)
		}
	}
	written, streamErr := response.WriteStreamingWithPolicy(
		ctx,
		w,
		res.Stream.StatusCode,
		res.Headers,
		res.Stream.Body,
		reqID,
		snap.Proxy.Limits.MaxResponseBytes,
		scrub,
		func() {
			grpcguard.ForwardTrailers(w, res.Stream.Trailer)
		},
	)
	if streamErr != nil {
		s.finishIdempotency(ctx, idemSt, nil)
		s.spans.Record(traceID, "stream", start, "stream_error")
	} else {
		s.finishIdempotency(ctx, idemSt, &response.UpstreamResponse{
			StatusCode: res.Stream.StatusCode,
			Headers:    res.Headers,
		})
		s.spans.Record(traceID, "request", start, "ok")
	}
	return written, res.Stream.StatusCode, true
}
