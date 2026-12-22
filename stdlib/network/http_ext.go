package network

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

const maxStreamLineBytes = 1 << 20 // 1 MiB per streamed line

// Put executes a bounded HTTP PUT request cleanly.
func (c *HTTPClient) Put(ctx context.Context, rawURL string, body []byte) (*HTTPResponse, error) {
	return c.Do(ctx, &HTTPRequest{Method: http.MethodPut, URL: rawURL, Body: body})
}

// Patch executes a bounded HTTP PATCH request cleanly.
func (c *HTTPClient) Patch(ctx context.Context, rawURL string, body []byte) (*HTTPResponse, error) {
	return c.Do(ctx, &HTTPRequest{Method: http.MethodPatch, URL: rawURL, Body: body})
}

// Delete executes a bounded HTTP DELETE request cleanly.
func (c *HTTPClient) Delete(ctx context.Context, rawURL string) (*HTTPResponse, error) {
	return c.Do(ctx, &HTTPRequest{Method: http.MethodDelete, URL: rawURL})
}

// PropagateTraceparent returns a shallow copy of headers carrying a valid W3C traceparent.
func PropagateTraceparent(headers map[string]string, traceparent string) map[string]string {
	out := make(map[string]string, len(headers)+1)
	for k, v := range headers {
		out[k] = v
	}
	tp := strings.TrimSpace(traceparent)
	if len(tp) == 55 && !strings.ContainsAny(tp, "\r\n\x00") {
		parts := strings.Split(tp, "-")
		if len(parts) == 4 && len(parts[0]) == 2 && len(parts[1]) == 32 && len(parts[2]) == 16 && len(parts[3]) == 2 {
			out["traceparent"] = tp
		}
	}
	return out
}

// StreamResponse wraps an active HTTP streaming body (SSE or chunked transfer).
type StreamResponse struct {
	mu      sync.Mutex
	Status  int
	Headers map[string]string
	body    io.ReadCloser
	reader  *bufio.Reader
	closed  bool
}

// ReadLine reads the next newline-delimited chunk bounded by maxStreamLineBytes.
func (s *StreamResponse) ReadLine() (string, error) {
	if s == nil {
		return "", io.EOF
	}
	s.mu.Lock()
	if s.closed || s.reader == nil {
		s.mu.Unlock()
		return "", io.EOF
	}
	r := s.reader
	s.mu.Unlock()

	var buf []byte
	for {
		part, isPrefix, err := r.ReadLine()
		if len(buf)+len(part) > maxStreamLineBytes {
			return "", errors.New(errors.CodePayloadTooLarge, http.StatusBadGateway, "stream line exceeded 1 MiB limit")
		}
		buf = append(buf, part...)
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				return string(buf), nil
			}
			return "", err
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// Close closes the underlying HTTP response stream idempotently.
func (s *StreamResponse) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed || s.body == nil {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	b := s.body
	s.body = nil
	s.reader = nil
	s.mu.Unlock()
	return b.Close()
}

// DoStream executes an HTTP request and returns an open streaming response reader.
// Callers must invoke Close() when finished.
func (c *HTTPClient) DoStream(ctx context.Context, reqSpec *HTTPRequest) (*StreamResponse, error) {
	if c == nil || c.client == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "HTTPClient is uninitialized")
	}
	httpReq, err := c.prepareRequest(ctx, reqSpec)
	if err != nil {
		return nil, err
	}
	// Copy transport without global client Timeout so long-lived streams are governed by ctx.
	streamClient := &http.Client{
		Transport:     c.client.Transport,
		CheckRedirect: c.client.CheckRedirect,
	}
	resp, err := streamClient.Do(httpReq)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "HTTP stream failed").WithCause(err)
	}
	hdrs := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(hdrs) >= c.cfg.MaxHeaders {
			break
		}
		if len(vals) > 0 {
			hdrs[k] = vals[0]
		}
	}
	return &StreamResponse{
		Status:  resp.StatusCode,
		Headers: hdrs,
		body:    resp.Body,
		reader:  bufio.NewReaderSize(resp.Body, 8192),
	}, nil
}

// DoWithRetry executes an idempotent GET/HEAD request with bounded jittered exponential backoff.
// Mutating methods (POST, PUT, PATCH, DELETE) are executed at most once.
func (c *HTTPClient) DoWithRetry(ctx context.Context, reqSpec *HTTPRequest, maxAttempts int, baseDelay time.Duration) (*HTTPResponse, error) {
	if reqSpec == nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "nil HTTPRequest")
	}
	method := strings.ToUpper(strings.TrimSpace(reqSpec.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return c.Do(ctx, reqSpec)
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if maxAttempts > 5 {
		maxAttempts = 5
	}
	if baseDelay <= 0 {
		baseDelay = 50 * time.Millisecond
	}
	var lastResp *HTTPResponse
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := c.Do(ctx, reqSpec)
		if err == nil && !isRetryableHTTPStatus(resp.Status) {
			return resp, nil
		}
		lastResp, lastErr = resp, err
		if attempt == maxAttempts {
			break
		}
		wait := jitteredBackoff(baseDelay, attempt)
		if resp != nil {
			if ra := parseRetryAfter(resp.Header("Retry-After"), baseDelay*8); ra > wait {
				wait = ra
			}
		}
		if ctx == nil {
			ctx = context.Background()
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "HTTP retry cancelled").WithCause(ctx.Err())
		case <-timer.C:
		}
	}
	return lastResp, lastErr
}

func (c *HTTPClient) prepareRequest(ctx context.Context, reqSpec *HTTPRequest) (*http.Request, error) {
	if reqSpec == nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "nil HTTPRequest")
	}
	parsed, err := ParseURL(reqSpec.URL)
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "HTTP client requires http/https scheme")
	}
	if int64(len(reqSpec.Body)) > c.cfg.MaxBodyBytes {
		return nil, errors.New(errors.CodePayloadTooLarge, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("request body size %d exceeds limit %d", len(reqSpec.Body), c.cfg.MaxBodyBytes))
	}
	if len(reqSpec.Headers) > c.cfg.MaxHeaders {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "request header count exceeds limit")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	method := strings.ToUpper(strings.TrimSpace(reqSpec.Method))
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if len(reqSpec.Body) > 0 {
		bodyReader = bytes.NewReader(reqSpec.Body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, parsed.Raw, bodyReader)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid HTTP request").WithCause(err)
	}
	for k, v := range reqSpec.Headers {
		if strings.ContainsAny(k+v, "\r\n\x00") {
			return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "CRLF header injection blocked")
		}
		httpReq.Header.Set(k, v)
	}
	return httpReq, nil
}

func isRetryableHTTPStatus(status int) bool {
	return status == http.StatusTooManyRequests ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func parseRetryAfter(val string, capDur time.Duration) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil || secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d > capDur {
		return capDur
	}
	return d
}

func jitteredBackoff(base time.Duration, attempt int) time.Duration {
	d := base << uint(attempt-1)
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	frac := float64(binary.BigEndian.Uint64(rnd[:])) / float64(^uint64(0))
	return time.Duration(float64(d) * (0.5 + 0.5*frac))
}
