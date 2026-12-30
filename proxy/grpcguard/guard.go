// Package grpcguard enforces method allowlists, frame size limits, timeout caps,
// and safe trailer forwarding for gRPC/HTTP2 proxy routes.
package grpcguard

import (
	"encoding/binary"
	"math"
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
	if len(body) >= 5 {
		if body[0] != 0 && body[0] != 1 {
			return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid gRPC frame compression flag")
		}
		if spec.MaxMessageBytes > 0 {
			msgLen := uint64(binary.BigEndian.Uint32(body[1:5]))
			if msgLen > uint64(spec.MaxMessageBytes) {
				return 0, errors.New(errors.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "gRPC message exceeds maximum frame size")
			}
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
	var mult time.Duration
	switch unit {
	case 'H':
		mult = time.Hour
	case 'M':
		mult = time.Minute
	case 'S':
		mult = time.Second
	case 'm':
		mult = time.Millisecond
	case 'u':
		mult = time.Microsecond
	case 'n':
		mult = time.Nanosecond
	default:
		return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "unknown grpc-timeout unit")
	}
	if n > math.MaxInt64/int64(mult) {
		return 0, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "grpc-timeout overflows duration")
	}
	return time.Duration(n) * mult, nil
}

// ForwardTrailers copies only safe gRPC trailers from upstream response to client ResponseWriter.
func ForwardTrailers(dst http.ResponseWriter, src http.Header) {
	if dst == nil || len(src) == 0 {
		return
	}
	for _, k := range SafeTrailers {
		if vals := src.Values(k); len(vals) > 0 {
			v := vals[0]
			if strings.ContainsAny(v, "\r\n") {
				continue
			}
			dst.Header().Set(http.TrailerPrefix+k, v)
		}
	}
}
