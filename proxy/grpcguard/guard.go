// Package grpcguard enforces method allowlists, frame size limits, timeout caps,
// and safe trailer forwarding for gRPC/HTTP2 proxy routes.
package grpcguard

import (
	"encoding/binary"
	"net/http"
	"strconv"
	"strings"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
)

// SafeTrailers lists standard gRPC response trailers preserved across the proxy.
var SafeTrailers = []string{"Grpc-Status", "Grpc-Message", "Grpc-Status-Details-Bin"}

// IsGRPC reports whether r carries an application/grpc Content-Type.
func IsGRPC(r *http.Request) bool {
	if r == nil {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/grpc")
}

// Validate checks gRPC method allowlist, optional 5-byte frame header length limit,
// and returns an effective capped timeout duration.
func Validate(r *http.Request, body []byte, spec *blueprint.GRPCPolicySpec) (time.Duration, error) {
	if spec == nil || !spec.Enabled {
		return 0, errors.New(errors.CodeForbidden, http.StatusForbidden, "gRPC traffic not enabled on route")
	}
	if len(spec.AllowedMethods) > 0 {
		ok := false
		for _, m := range spec.AllowedMethods {
			if r.URL.Path == strings.TrimSpace(m) {
				ok = true
				break
			}
		}
		if !ok {
			return 0, errors.New(errors.CodeForbidden, http.StatusForbidden, "gRPC method not allowlisted")
		}
	}
	if spec.MaxMessageBytes > 0 && len(body) >= 5 {
		msgLen := int(binary.BigEndian.Uint32(body[1:5]))
		if msgLen < 0 || msgLen > spec.MaxMessageBytes {
			return 0, errors.New(errors.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "gRPC message exceeds maximum frame size")
		}
	}
	var timeout time.Duration
	if raw := strings.TrimSpace(r.Header.Get("Grpc-Timeout")); raw != "" {
		parsed, err := ParseTimeout(raw)
		if err != nil {
			return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid grpc-timeout header")
		}
		timeout = parsed
	}
	if spec.MaxTimeoutNs > 0 {
		maxTO := time.Duration(spec.MaxTimeoutNs)
		if timeout == 0 || timeout > maxTO {
			timeout = maxTO
		}
	}
	return timeout, nil
}

// ParseTimeout parses the gRPC HTTP/2 timeout header format (e.g. "500m", "10S", "2M").
func ParseTimeout(v string) (time.Duration, error) {
	if len(v) < 2 {
		return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "short grpc-timeout")
	}
	unit := v[len(v)-1]
	n, err := strconv.ParseInt(v[:len(v)-1], 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "bad grpc-timeout value")
	}
	switch unit {
	case 'H':
		return time.Duration(n) * time.Hour, nil
	case 'M':
		return time.Duration(n) * time.Minute, nil
	case 'S':
		return time.Duration(n) * time.Second, nil
	case 'm':
		return time.Duration(n) * time.Millisecond, nil
	case 'u':
		return time.Duration(n) * time.Microsecond, nil
	case 'n':
		return time.Duration(n) * time.Nanosecond, nil
	default:
		return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "unknown grpc-timeout unit")
	}
}

// ForwardTrailers copies only safe gRPC trailers from upstream response to client ResponseWriter.
func ForwardTrailers(dst http.ResponseWriter, src http.Header) {
	if dst == nil || len(src) == 0 {
		return
	}
	for _, k := range SafeTrailers {
		if vals := src.Values(k); len(vals) > 0 {
			dst.Header().Add(http.TrailerPrefix+k, vals[0])
		}
	}
}
