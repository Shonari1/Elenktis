// Package blueprint defines the canonical proxy manifest schema, public
// Frontman-safe manifest projection, route matching, and validation registry.
package blueprint

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

const (
	// ManifestSchemaVersion identifies full compiled .elrp runtime manifests.
	ManifestSchemaVersion = "elenktis.proxy.manifest/v1"
	// PublicManifestSchemaVersion identifies stripped Frontman-safe manifests.
	PublicManifestSchemaVersion = "elenktis.public.manifest/v1"
)

// Manifest is the canonical JSON proxy manifest embedded in .elrp SecProxyManifest.
type Manifest struct {
	SchemaVersion string        `json:"schema_version"`
	Module        string        `json:"module"`
	Backends      []BackendSpec `json:"backends,omitempty"`
	Proxies       []ProxySpec   `json:"proxies,omitempty"`
}

// BackendSpec describes a validated upstream service origin and transport policy.
type BackendSpec struct {
	Name              string              `json:"name"`
	Module            string              `json:"module"`
	Pub               bool                `json:"pub"`
	Origin            string              `json:"origin"`
	Scheme            string              `json:"scheme"`
	Host              string              `json:"host"`
	TLS               string              `json:"tls"`
	ConnectTimeoutNs  int64               `json:"connect_timeout_ns"`
	RequestTimeoutNs  int64               `json:"request_timeout_ns"`
	MaxConnections    int64               `json:"max_connections"`
	AllowRedirects    bool                `json:"allow_redirects"`
	InsecureAllowHTTP bool                `json:"insecure_allow_http,omitempty"`
	Origins           []BackendOriginSpec `json:"origins,omitempty"`
	LoadBalance       *LoadBalanceSpec    `json:"load_balance,omitempty"`
}

// ProxySpec describes an HTTP/HTTPS Request Proxy listener, resource limits, hooks, and routes.
type ProxySpec struct {
	Name            string               `json:"name"`
	Module          string               `json:"module"`
	Pub             bool                 `json:"pub"`
	Listen          string               `json:"listen"`
	UseBackend      string               `json:"use_backend,omitempty"`
	Limits          LimitsSpec           `json:"limits"`
	Hooks           []HookBinding        `json:"hooks,omitempty"`
	Requests        []RequestSpec        `json:"requests,omitempty"`
	CORS            *CORSPolicySpec      `json:"cors,omitempty"`
	SecurityHeaders *SecurityHeadersSpec `json:"security_headers,omitempty"`
	Threat          *ThreatPolicySpec    `json:"threat,omitempty"`
	Cache           *CachePolicySpec     `json:"cache,omitempty"`
	Mirror          *MirrorPolicySpec    `json:"mirror,omitempty"`
}

// LimitsSpec bounds admission, parsing, concurrency, and hook execution per proxy.
type LimitsSpec struct {
	MaxHeaderBytes        uint64 `json:"max_header_bytes"`
	MaxBodyBytes          uint64 `json:"max_body_bytes"`
	MaxResponseBytes      uint64 `json:"max_response_bytes"`
	MaxQueryBytes         uint64 `json:"max_query_bytes"`
	MaxConcurrentRequests int64  `json:"max_concurrent_requests"`
	MaxTasksPerRequest    int64  `json:"max_tasks_per_request"`
	MaxHookFuel           int64  `json:"max_hook_fuel"`
	MaxHookMemoryBytes    uint64 `json:"max_hook_memory_bytes"`
	RequestTimeoutNs      int64  `json:"request_timeout_ns"`
	QueueCapacity         int64  `json:"queue_capacity"`
	MaxJSONDepth          int64  `json:"max_json_depth"`
	MaxArrayItems         int64  `json:"max_array_items"`
	RateLimitRPM          int64  `json:"rate_limit_rpm,omitempty"`
}

// HookBinding links a proxy lifecycle stage to a compiled VM function ID.
type HookBinding struct {
	Stage       string `json:"stage"`
	Function    string `json:"function"`
	Module      string `json:"module"`
	FuncID      uint32 `json:"func_id"`
	ExpectsBody bool   `json:"expects_body"`
}

// RouteSegment classifies one segment in a canonicalized request path.
type RouteSegment struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// RequestSpec defines one explicit request blueprint, schema, security policy, and route.
type RequestSpec struct {
	Name             string               `json:"name"`
	ID               string               `json:"id"`
	Method           string               `json:"method"`
	Path             string               `json:"path"`
	CanonicalPath    string               `json:"canonical_path"`
	Segments         []RouteSegment       `json:"segments,omitempty"`
	ContentType      string               `json:"content_type,omitempty"`
	Authentication   string               `json:"authentication"`
	Signature        string               `json:"signature"`
	UnknownFields    string               `json:"unknown_fields"`
	DuplicateFields  string               `json:"duplicate_fields"`
	ForwardTo        string               `json:"forward_to"`
	Headers          []FieldSpec          `json:"headers,omitempty"`
	Query            []FieldSpec          `json:"query,omitempty"`
	Body             []FieldSpec          `json:"body,omitempty"`
	ReplayProtection *ReplaySpec          `json:"replay_protection,omitempty"`
	Authorize        *AuthorizeSpec       `json:"authorize,omitempty"`
	ResponsePolicy   *ResponsePolicySpec  `json:"response_policy,omitempty"`
	FieldCrypto      *FieldCryptoSpec     `json:"field_crypto,omitempty"`
	Idempotency      *IdempotencySpec     `json:"idempotency,omitempty"`
	Upload           *UploadPolicySpec    `json:"upload,omitempty"`
	Access           *AccessGatewaySpec   `json:"access,omitempty"`
	WebSocket        *WebSocketPolicySpec `json:"websocket,omitempty"`
	GRPC             *GRPCPolicySpec      `json:"grpc,omitempty"`
	Quota            *RateQuotaSpec       `json:"quota,omitempty"`
	Rewrite          *RewriteSpec         `json:"rewrite,omitempty"`
	Retry            *RetryPolicySpec     `json:"retry,omitempty"`
	Cache            *CachePolicySpec     `json:"cache,omitempty"`
	Mirror           *MirrorPolicySpec    `json:"mirror,omitempty"`
}

// FieldSpec describes one typed field and optional where constraint predicate.
type FieldSpec struct {
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Required   bool            `json:"required"`
	Constraint *ConstraintSpec `json:"constraint,omitempty"`
}

// ConstraintSpec holds a serialized field validation predicate.
type ConstraintSpec struct {
	Expr string         `json:"expr"`
	AST  *PredicateNode `json:"ast,omitempty"`
}

// ReplaySpec configures timestamp/nonce replay defense for a request blueprint.
type ReplaySpec struct {
	Enabled       bool   `json:"enabled"`
	NonceRequired bool   `json:"nonce_required"`
	MaxAgeNs      int64  `json:"max_age_ns"`
	ClockSkewNs   int64  `json:"clock_skew_ns"`
	HasClockSkew  bool   `json:"has_clock_skew,omitempty"`
	Store         string `json:"store"`
}

// AuthorizeSpec captures a pure authorization predicate expression.
type AuthorizeSpec struct {
	Required bool           `json:"required"`
	Expr     string         `json:"expr"`
	AST      *PredicateNode `json:"ast,omitempty"`
}

// PredicateNode is a deterministic AST tree for where constraints and authorize blocks.
type PredicateNode struct {
	Op    string           `json:"op"`
	Kind  string           `json:"kind,omitempty"`
	Str   string           `json:"str,omitempty"`
	Int   int64            `json:"int,omitempty"`
	UInt  uint64           `json:"uint,omitempty"`
	Float float64          `json:"float,omitempty"`
	Bool  bool             `json:"bool,omitempty"`
	Left  *PredicateNode   `json:"left,omitempty"`
	Right *PredicateNode   `json:"right,omitempty"`
	Arg   *PredicateNode   `json:"arg,omitempty"`
	Args  []*PredicateNode `json:"args,omitempty"`
}

// PublicManifest is the stripped client-facing manifest emitted for Frontman SDKs.
// It deliberately omits internal backend origins, forward_to, listen addresses,
// hook bindings, authorize expressions, and replay store internals.
type PublicManifest struct {
	SchemaVersion  string        `json:"schema_version"`
	Module         string        `json:"module"`
	ArtifactDigest string        `json:"artifact_digest,omitempty"`
	Routes         []PublicRoute `json:"routes"`
}

// PublicRoute describes the client contract for a single proxy request blueprint.
type PublicRoute struct {
	Proxy            string            `json:"proxy"`
	Name             string            `json:"name"`
	ID               string            `json:"id"`
	Method           string            `json:"method"`
	Path             string            `json:"path"`
	CanonicalPath    string            `json:"canonical_path"`
	Segments         []RouteSegment    `json:"segments,omitempty"`
	ContentType      string            `json:"content_type,omitempty"`
	Authentication   string            `json:"authentication"`
	Signature        string            `json:"signature"`
	UnknownFields    string            `json:"unknown_fields"`
	DuplicateFields  string            `json:"duplicate_fields"`
	Headers          []FieldSpec       `json:"headers,omitempty"`
	Query            []FieldSpec       `json:"query,omitempty"`
	Body             []FieldSpec       `json:"body,omitempty"`
	ReplayProtection *PublicReplaySpec `json:"replay_protection,omitempty"`
}

// PublicReplaySpec exposes only the client-relevant replay headers policy.
type PublicReplaySpec struct {
	Enabled       bool  `json:"enabled"`
	NonceRequired bool  `json:"nonce_required"`
	MaxAgeNs      int64 `json:"max_age_ns"`
}

// ParseManifest decodes raw JSON bytes into a Manifest and verifies its schema version.
func ParseManifest(data []byte) (*Manifest, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, &BlueprintError{Code: "ELEN-PRX-0014", Message: "empty proxy manifest"}
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, &BlueprintError{Code: "ELEN-PRX-0014", Message: fmt.Sprintf("invalid proxy manifest JSON: %v", err)}
	}
	if m.SchemaVersion != ManifestSchemaVersion {
		return nil, &BlueprintError{Code: "ELEN-PRX-0014", Message: fmt.Sprintf("unsupported manifest schema version %q", m.SchemaVersion)}
	}
	return &m, nil
}

// Public constructs a Frontman-safe PublicManifest with all internal server-only fields stripped.
func (m *Manifest) Public(digestHex string) *PublicManifest {
	pm := &PublicManifest{
		SchemaVersion:  PublicManifestSchemaVersion,
		Module:         m.Module,
		ArtifactDigest: digestHex,
		Routes:         make([]PublicRoute, 0),
	}
	for _, p := range m.Proxies {
		for _, r := range p.Requests {
			var rp *PublicReplaySpec
			if r.ReplayProtection != nil {
				rp = &PublicReplaySpec{
					Enabled:       r.ReplayProtection.Enabled,
					NonceRequired: r.ReplayProtection.NonceRequired,
					MaxAgeNs:      r.ReplayProtection.MaxAgeNs,
				}
			}
			pm.Routes = append(pm.Routes, PublicRoute{
				Proxy:            p.Name,
				Name:             r.Name,
				ID:               r.ID,
				Method:           r.Method,
				Path:             r.Path,
				CanonicalPath:    r.CanonicalPath,
				Segments:         append([]RouteSegment(nil), r.Segments...),
				ContentType:      r.ContentType,
				Authentication:   r.Authentication,
				Signature:        r.Signature,
				UnknownFields:    r.UnknownFields,
				DuplicateFields:  r.DuplicateFields,
				Headers:          append([]FieldSpec(nil), r.Headers...),
				Query:            append([]FieldSpec(nil), r.Query...),
				Body:             append([]FieldSpec(nil), r.Body...),
				ReplayProtection: rp,
			})
		}
	}
	sort.Slice(pm.Routes, func(i, j int) bool {
		if pm.Routes[i].ID != pm.Routes[j].ID {
			return pm.Routes[i].ID < pm.Routes[j].ID
		}
		if pm.Routes[i].Method != pm.Routes[j].Method {
			return pm.Routes[i].Method < pm.Routes[j].Method
		}
		return pm.Routes[i].CanonicalPath < pm.Routes[j].CanonicalPath
	})
	return pm
}

// MarshalCanonical serializes the full manifest deterministically.
func (m *Manifest) MarshalCanonical() ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}

// MarshalPublicCanonical serializes the Frontman-safe public manifest deterministically.
func (m *Manifest) MarshalPublicCanonical(digestHex string) ([]byte, error) {
	pub := m.Public(digestHex)
	b, err := json.MarshalIndent(pub, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
