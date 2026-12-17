// Package errors defines Elenktis runtime errors, stable error codes, safe
// client-facing error envelopes, and normative Section 11 HTTP status mappings.
package errors

import (
	"fmt"
	"net/http"
)

// Normative HTTP status codes mapped by Section 11 of the specification.
const (
	StatusMalformedProtocol   = http.StatusBadRequest            // 400
	StatusAuthOrSigFailure    = http.StatusUnauthorized          // 401
	StatusUnauthorized        = http.StatusForbidden             // 403
	StatusNotFound            = http.StatusNotFound              // 404
	StatusReplayOrIdempotency = http.StatusConflict              // 409
	StatusPayloadTooLarge     = http.StatusRequestEntityTooLarge // 413
	StatusUnsupportedMedia    = http.StatusUnsupportedMediaType  // 415
	StatusSchemaInvalid       = http.StatusUnprocessableEntity   // 422
	StatusRateLimited         = http.StatusTooManyRequests       // 429
	StatusBadUpstream         = http.StatusBadGateway            // 502
	StatusUnavailable         = http.StatusServiceUnavailable    // 503
	StatusUpstreamTimeout     = http.StatusGatewayTimeout        // 504
)

// Stable runtime error codes.
const (
	CodeMalformedRequest  = "ELEN_PROXY_MALFORMED_REQUEST"
	CodeAuthFailed        = "ELEN_PROXY_AUTH_FAILED"
	CodeSignatureInvalid  = "ELEN_PROXY_SIGNATURE_INVALID"
	CodeForbidden         = "ELEN_PROXY_FORBIDDEN"
	CodeRouteNotFound     = "ELEN_PROXY_ROUTE_NOT_FOUND"
	CodeReplayDetected    = "ELEN_PROXY_REPLAY_DETECTED"
	CodePayloadTooLarge   = "ELEN_PROXY_PAYLOAD_TOO_LARGE"
	CodeUnsupportedMedia  = "ELEN_PROXY_UNSUPPORTED_MEDIA"
	CodeSchemaInvalid     = "ELEN_PROXY_SCHEMA_INVALID"
	CodeRateLimited       = "ELEN_PROXY_RATE_LIMITED"
	CodeBadUpstream       = "ELEN_PROXY_BAD_UPSTREAM"
	CodeServiceUnavail    = "ELEN_PROXY_UNAVAILABLE"
	CodeUpstreamTimeout   = "ELEN_PROXY_UPSTREAM_TIMEOUT"
	CodeVMResourceLimit   = "ELEN_VM_RESOURCE_LIMIT"
	CodeVMTrap            = "ELEN_VM_TRAP"
	CodeHookRejected      = "ELEN_PROXY_HOOK_REJECTED"
	CodeArtifactCorrupted = "ELEN_ARTIFACT_CORRUPTED"
)

// PublicEnvelope is the only representation safe to return to untrusted HTTP clients.
// It explicitly omits stack traces, internal file paths, and underlying causes.
type PublicEnvelope struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

// RuntimeError captures structured runtime failure metadata while separating
// safe client messages from internal diagnostic context.
type RuntimeError struct {
	Code        string
	SafeMessage string
	HTTPStatus  int
	RequestID   string
	File        string
	Line        uint
	Column      uint
	Cause       error
}

// New constructs a RuntimeError with a safe client-facing message and HTTP status.
func New(code string, httpStatus int, safeMessage string) *RuntimeError {
	return &RuntimeError{
		Code:        code,
		SafeMessage: safeMessage,
		HTTPStatus:  httpStatus,
	}
}

// WithLocation attaches optional internal source location context.
func (e *RuntimeError) WithLocation(file string, line, column uint) *RuntimeError {
	cp := *e
	cp.File = file
	cp.Line = line
	cp.Column = column
	return &cp
}

// WithRequestID attaches correlation ID for operational troubleshooting.
func (e *RuntimeError) WithRequestID(requestID string) *RuntimeError {
	cp := *e
	cp.RequestID = requestID
	return &cp
}

// WithCause attaches an internal error cause (never serialized publicly).
func (e *RuntimeError) WithCause(cause error) *RuntimeError {
	cp := *e
	cp.Cause = cause
	return &cp
}

// Error implements the Go error interface for internal logging/handling.
func (e *RuntimeError) Error() string {
	if e.File != "" && e.Line > 0 {
		if e.Cause != nil {
			return fmt.Sprintf("%s (%s:%d:%d): %s: %v", e.Code, e.File, e.Line, e.Column, e.SafeMessage, e.Cause)
		}
		return fmt.Sprintf("%s (%s:%d:%d): %s", e.Code, e.File, e.Line, e.Column, e.SafeMessage)
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s: %v", e.Code, e.SafeMessage, e.Cause)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.SafeMessage)
}

// Unwrap supports Go errors.Is / errors.As on the internal cause.
func (e *RuntimeError) Unwrap() error {
	return e.Cause
}

// PublicPayload returns the redacted error payload safe for external HTTP clients.
func (e *RuntimeError) PublicPayload() PublicEnvelope {
	msg := e.SafeMessage
	if msg == "" {
		msg = "request rejected"
	}
	return PublicEnvelope{
		Code:      e.Code,
		Message:   msg,
		RequestID: e.RequestID,
	}
}

// StatusForCode returns the normative Section 11 HTTP status code for known proxy error codes.
func StatusForCode(code string) int {
	switch code {
	case CodeMalformedRequest:
		return StatusMalformedProtocol
	case CodeAuthFailed, CodeSignatureInvalid:
		return StatusAuthOrSigFailure
	case CodeForbidden, CodeHookRejected:
		return StatusUnauthorized
	case CodeRouteNotFound:
		return StatusNotFound
	case CodeReplayDetected:
		return StatusReplayOrIdempotency
	case CodePayloadTooLarge:
		return StatusPayloadTooLarge
	case CodeUnsupportedMedia:
		return StatusUnsupportedMedia
	case CodeSchemaInvalid:
		return StatusSchemaInvalid
	case CodeRateLimited:
		return StatusRateLimited
	case CodeBadUpstream:
		return StatusBadUpstream
	case CodeServiceUnavail:
		return StatusUnavailable
	case CodeUpstreamTimeout:
		return StatusUpstreamTimeout
	default:
		return StatusUnavailable
	}
}
