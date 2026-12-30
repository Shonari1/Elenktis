package network

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"elenktis/runtime/errors"
)

// HTTPRequest represents an outbound HTTP request configured by Elenktis code.
type HTTPRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    []byte
}

// HTTPResponse represents a bounded, verified HTTP response.
type HTTPResponse struct {
	mu      sync.Mutex
	Status  int
	Headers map[string]string
	Body    []byte
	closed  bool
}

// Header returns the first header value matching name (case-insensitive) cleanly.
func (r *HTTPResponse) Header(name string) string {
	if r == nil {
		return ""
	}
	for k, v := range r.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

// Text returns the response body as a string cleanly.
func (r *HTTPResponse) Text() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// Close releases response resources idempotently.
func (r *HTTPResponse) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	r.Body = nil
	return nil
}

// HTTPClient performs SSRF-protected, payload-bounded outbound HTTP requests.
type HTTPClient struct {
	cfg    Config
	client *http.Client
}

// NewHTTPClient creates an HTTP client enforcing SSRF checks, timeouts, TLS 1.2+, and explicit no-redirect safety.
func NewHTTPClient(cfg Config, tlsCfg *TLSConfig) *HTTPClient {
	cfg = cfg.normalized()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			return SafeDialContext(ctx, netw, addr, cfg)
		},
		TLSClientConfig:       tlsCfg.GoTLSConfig(),
		TLSHandshakeTimeout:   cfg.DialTimeout,
		ResponseHeaderTimeout: cfg.RequestTimeout,
		MaxIdleConns:          16,
	}
	cli := &http.Client{
		Transport: tr,
		Timeout:   cfg.RequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &HTTPClient{cfg: cfg, client: cli}
}

// CloseIdleConnections releases idle pooled HTTP connections cleanly.
func (c *HTTPClient) CloseIdleConnections() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

// Get executes a bounded HTTP GET request cleanly.
func (c *HTTPClient) Get(ctx context.Context, rawURL string) (*HTTPResponse, error) {
	return c.Do(ctx, &HTTPRequest{Method: http.MethodGet, URL: rawURL})
}

// Post executes a bounded HTTP POST request cleanly.
func (c *HTTPClient) Post(ctx context.Context, rawURL string, body []byte) (*HTTPResponse, error) {
	return c.Do(ctx, &HTTPRequest{Method: http.MethodPost, URL: rawURL, Body: body})
}

// Do validates, dials, and reads a bounded HTTP response without following unverified redirects.
func (c *HTTPClient) Do(ctx context.Context, reqSpec *HTTPRequest) (*HTTPResponse, error) {
	if c == nil || c.client == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "HTTPClient is uninitialized")
	}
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
	rctx, cancel := context.WithTimeout(ctx, c.cfg.RequestTimeout)
	defer cancel()

	method := strings.ToUpper(strings.TrimSpace(reqSpec.Method))
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if len(reqSpec.Body) > 0 {
		bodyReader = bytes.NewReader(reqSpec.Body)
	}
	httpReq, err := http.NewRequestWithContext(rctx, method, parsed.Raw, bodyReader)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid HTTP request").WithCause(err)
	}
	for k, v := range reqSpec.Headers {
		if strings.ContainsAny(k+v, "\r\n\x00") {
			return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "CRLF header injection blocked")
		}
		httpReq.Header.Set(k, v)
	}

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "HTTP request failed").WithCause(err)
	}
	defer resp.Body.Close()

	if resp.ContentLength > c.cfg.MaxBodyBytes {
		return nil, errors.New(errors.CodePayloadTooLarge, http.StatusBadGateway,
			fmt.Sprintf("HTTP response body exceeded max limit %d bytes", c.cfg.MaxBodyBytes))
	}
	limited := io.LimitReader(resp.Body, c.cfg.MaxBodyBytes+1)
	rawBody, err := io.ReadAll(limited)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "failed to read HTTP response").WithCause(err)
	}
	if int64(len(rawBody)) > c.cfg.MaxBodyBytes {
		return nil, errors.New(errors.CodePayloadTooLarge, http.StatusBadGateway,
			fmt.Sprintf("HTTP response body exceeded max limit %d bytes", c.cfg.MaxBodyBytes))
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
	return &HTTPResponse{
		Status:  resp.StatusCode,
		Headers: hdrs,
		Body:    rawBody,
	}, nil
}
