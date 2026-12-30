package hooks

import (
	"io"
	"net/http"
	"strings"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/response"
	"elenktis/proxy/validation"
)

const (
	StageAfterAuthentication   = "after_authentication"
	StageAfterSchemaValidation = "after_schema_validation"
	StageBeforeForward         = "before_forward"
	StageAfterResponse         = "after_response"
)

var securityCriticalStages = map[string]bool{
	StageAfterAuthentication:   true,
	StageAfterSchemaValidation: true,
	StageBeforeForward:         true,
}

// IsSecurityCriticalStage reports whether stage must always fail closed and may never
// be opted into fail-open NonSecurityStages handling.
func IsSecurityCriticalStage(stage string) bool {
	return securityCriticalStages[stage]
}

// ExecutionStats records sandboxed hook resource consumption for Stage 12 observability.
type ExecutionStats struct {
	Stage       string
	FuelUsed    uint64
	HeapBytes   uint64
	ActiveTasks int
	QueueDepth  int
	Duration    time.Duration
	Failed      bool
}

// Options configures hook sandbox execution and optional non-security telemetry mode.
type Options struct {
	// NonSecurityStages marks specific non-security telemetry/logging stages that
	// are allowed to log errors and fail-open if explicitly opted in. Default is strictly fail-closed.
	NonSecurityStages map[string]bool
	LogWriter         io.Writer
	// Deadline overrides the default per-hook wall-clock deadline when > 0, still bounded by sandbox max.
	Deadline time.Duration
	// OnStats optionally receives per-invocation VM fuel, heap, task, and duration telemetry.
	OnStats func(ExecutionStats)
}

// Input passes immutable request, identity, validated body, and optional upstream response into a hook.
type Input struct {
	RequestID string
	Method    string
	Path      string
	Headers   http.Header
	Query     map[string][]string
	Route     *blueprint.CompiledRoute
	Identity  *authentication.Identity
	Validated *validation.ValidatedPayload
	Response  *response.UpstreamResponse
}

var redactedHeaderNames = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"cookie":              true,
	"set-cookie":          true,
	"x-api-key":           true,
	"x-auth-token":        true,
}

// SanitizeHeaders clones HTTP headers while stripping credential/secret headers before hook exposure.
func SanitizeHeaders(hdr http.Header) map[string]string {
	if len(hdr) == 0 {
		return nil
	}
	out := make(map[string]string, len(hdr))
	for k, vals := range hdr {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || redactedHeaderNames[lk] || strings.HasPrefix(lk, "x-elenktis-internal-") {
			continue
		}
		if len(vals) > 0 {
			out[lk] = vals[0]
		}
	}
	return out
}
