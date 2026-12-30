package response

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"io"
	"math"
	"net/http"
	"strings"

	"elenktis/runtime/errors"
)

// UpstreamResponse holds a bounded, header-sanitized upstream HTTP response.
type UpstreamResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

var strippedResponseHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"server":              true,
	"x-powered-by":        true,
}

// IsStreamingResponse returns true for Server-Sent Events (text/event-stream) responses.
func IsStreamingResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "text/event-stream")
}

// SanitizeHeaders clones upstream response headers with hop-by-hop and internal headers stripped.
func SanitizeHeaders(resp *http.Response, authenticated bool) http.Header {
	connDrop := make(map[string]bool)
	for _, v := range resp.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connDrop[t] = true
			}
		}
	}
	clean := make(http.Header, len(resp.Header)+3)
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if strippedResponseHeaders[lk] || connDrop[lk] || strings.HasPrefix(lk, "x-elenktis-internal-") {
			continue
		}
		clean[k] = append([]string(nil), vals...)
	}
	clean.Set("X-Content-Type-Options", "nosniff")
	if authenticated && clean.Get("Cache-Control") == "" {
		clean.Set("Cache-Control", "no-store")
	}
	return clean
}

// ReadAndSanitize reads up to maxBytes of upstream response body and strips unsafe headers.
func ReadAndSanitize(resp *http.Response, maxBytes uint64, authenticated bool) (*UpstreamResponse, error) {
	if resp == nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "empty upstream response")
	}
	defer resp.Body.Close()

	if maxBytes == 0 {
		maxBytes = 262144
	}
	if maxBytes > uint64(math.MaxInt64-1) {
		maxBytes = uint64(math.MaxInt64 - 1)
	}
	if resp.ContentLength > int64(maxBytes) {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response exceeds size limit")
	}
	lr := io.LimitReader(resp.Body, int64(maxBytes)+1)
	body, err := io.ReadAll(lr)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "failed reading upstream response").WithCause(err)
	}
	if uint64(len(body)) > maxBytes {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream response exceeds size limit")
	}

	return &UpstreamResponse{
		StatusCode: resp.StatusCode,
		Headers:    SanitizeHeaders(resp, authenticated),
		Body:       body,
	}, nil
}

var singletonResponseHeaders = map[string]bool{
	"content-security-policy":          true,
	"strict-transport-security":        true,
	"permissions-policy":               true,
	"referrer-policy":                  true,
	"x-frame-options":                  true,
	"x-content-type-options":           true,
	"cache-control":                    true,
	"access-control-allow-origin":      true,
	"access-control-allow-credentials": true,
	"access-control-expose-headers":    true,
}

// StripUpstreamCORS removes upstream Access-Control-* headers when Elenktis enforces declarative CORS.
func StripUpstreamCORS(h http.Header) {
	if h == nil {
		return
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			delete(h, k)
		}
	}
}

func copyHeadersSafe(dst, src http.Header) {
	for k, vals := range src {
		if len(vals) == 0 {
			continue
		}
		if singletonResponseHeaders[strings.ToLower(k)] {
			dst.Set(k, vals[len(vals)-1])
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// WriteUpstream writes a sanitized upstream response to the client ResponseWriter.
func WriteUpstream(w http.ResponseWriter, up *UpstreamResponse, requestID string) {
	if up == nil {
		WriteError(w, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "missing upstream response"), requestID)
		return
	}
	copyHeadersSafe(w.Header(), up.Headers)
	if requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	w.WriteHeader(up.StatusCode)
	if len(up.Body) > 0 {
		_, _ = w.Write(up.Body)
	}
}

// WriteStreaming relays sanitized SSE/streaming chunks while flushing incrementally within maxBytes.
func WriteStreaming(ctx context.Context, w http.ResponseWriter, statusCode int, headers http.Header, body io.ReadCloser, requestID string, maxBytes uint64) (int64, error) {
	return WriteStreamingWithPolicy(ctx, w, statusCode, headers, body, requestID, maxBytes, nil, nil)
}

// WriteStreamingWithPolicy relays streaming chunks with optional line-bounded chunk transform
// (for DLP redaction across read boundaries) and an optional post-EOF callback (for trailers).
func WriteStreamingWithPolicy(ctx context.Context, w http.ResponseWriter, statusCode int, headers http.Header, body io.ReadCloser, requestID string, maxBytes uint64, transform func([]byte) []byte, onDone func()) (int64, error) {
	if body != nil {
		defer body.Close()
	}
	copyHeadersSafe(w.Header(), headers)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	if requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	w.WriteHeader(statusCode)
	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}
	if body == nil {
		if onDone != nil {
			onDone()
		}
		return 0, nil
	}

	const maxLineBuf = 64 << 10
	buf := make([]byte, 8192)
	var pending []byte
	var total int64
	emit := func(chunk []byte) error {
		if len(chunk) == 0 {
			return nil
		}
		if transform != nil {
			chunk = transform(chunk)
		}
		wn, wErr := w.Write(chunk)
		total += int64(wn)
		if canFlush {
			flusher.Flush()
		}
		return wErr
	}

	for {
		if ctx != nil && ctx.Err() != nil {
			return total, ctx.Err()
		}
		n, err := body.Read(buf)
		if n > 0 {
			if maxBytes > 0 && uint64(total)+uint64(len(pending))+uint64(n) > maxBytes {
				return total, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "upstream stream exceeds size limit")
			}
			if transform == nil {
				if wErr := emit(buf[:n]); wErr != nil {
					return total, wErr
				}
			} else {
				pending = append(pending, buf[:n]...)
				if nl := bytes.LastIndexByte(pending, '\n'); nl >= 0 {
					if wErr := emit(pending[:nl+1]); wErr != nil {
						return total, wErr
					}
					pending = append(pending[:0], pending[nl+1:]...)
				} else if len(pending) >= maxLineBuf {
					if wErr := emit(pending); wErr != nil {
						return total, wErr
					}
					pending = pending[:0]
				}
			}
		}
		if err != nil {
			if transform != nil && len(pending) > 0 {
				if wErr := emit(pending); wErr != nil {
					return total, wErr
				}
			}
			if err == io.EOF {
				if onDone != nil {
					onDone()
				}
				return total, nil
			}
			return total, err
		}
	}
}

// WriteError emits a redacted Section 11 JSON error envelope without leaking internal details.
func WriteError(w http.ResponseWriter, err error, requestID string) {
	var rtErr *errors.RuntimeError
	if !stderrors.As(err, &rtErr) || rtErr == nil {
		rtErr = errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "request rejected")
	}
	if requestID != "" && rtErr.RequestID == "" {
		rtErr = rtErr.WithRequestID(requestID)
	}
	status := rtErr.HTTPStatus
	if status < 400 || status > 599 {
		status = errors.StatusForCode(rtErr.Code)
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if rtErr.RequestID != "" {
		w.Header().Set("X-Request-Id", rtErr.RequestID)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rtErr.PublicPayload())
}
