package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
)

type traceCtxKey struct{}

// TraceContext carries lightweight W3C traceparent correlation identifiers.
type TraceContext struct {
	TraceID string
	SpanID  string
	Flags   string
}

// String formats TraceContext as a canonical W3C traceparent header value.
func (tc TraceContext) String() string {
	if tc.TraceID == "" || tc.SpanID == "" {
		return ""
	}
	flags := tc.Flags
	if len(flags) != 2 {
		flags = "01"
	}
	return "00-" + tc.TraceID + "-" + tc.SpanID + "-" + flags
}

// ExtractOrNewTrace validates an inbound W3C traceparent header or issues a fresh root TraceContext.
// Malformed or all-zero trace headers are discarded safely.
func ExtractOrNewTrace(h http.Header) TraceContext {
	if h != nil {
		if raw := strings.TrimSpace(h.Get("Traceparent")); raw != "" {
			if parsed, ok := ParseTraceparent(raw); ok {
				// Mint a child span for this proxy hop while keeping upstream trace ID.
				parsed.SpanID = randomHexBytes(8)
				return parsed
			}
		}
	}
	return TraceContext{
		TraceID: randomHexBytes(16),
		SpanID:  randomHexBytes(8),
		Flags:   "01",
	}
}

// ParseTraceparent parses and strictly validates W3C traceparent "00-<32hex>-<16hex>-<2hex>".
func ParseTraceparent(raw string) (TraceContext, bool) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(raw)), "-")
	if len(parts) != 4 {
		return TraceContext{}, false
	}
	if parts[0] != "00" || len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return TraceContext{}, false
	}
	if !isLowerHex(parts[1]) || !isLowerHex(parts[2]) || !isLowerHex(parts[3]) {
		return TraceContext{}, false
	}
	if strings.Count(parts[1], "0") == 32 || strings.Count(parts[2], "0") == 16 {
		return TraceContext{}, false
	}
	return TraceContext{
		TraceID: parts[1],
		SpanID:  parts[2],
		Flags:   parts[3],
	}, true
}

// WithTrace binds tc into ctx.
func WithTrace(ctx context.Context, tc TraceContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, traceCtxKey{}, tc)
}

// TraceFromContext extracts TraceContext from ctx if set.
func TraceFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceCtxKey{}).(TraceContext)
	return tc, ok && tc.TraceID != ""
}

// InjectHeaders sets W3C traceparent on outbound headers when tc is valid.
func InjectHeaders(h http.Header, tc TraceContext) {
	if h == nil || tc.TraceID == "" || tc.SpanID == "" {
		return
	}
	h.Set("Traceparent", tc.String())
}

func randomHexBytes(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
