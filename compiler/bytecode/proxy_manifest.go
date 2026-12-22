package bytecode

import (
	"encoding/json"
	"net/url"

	"elenktis/compiler/ast"
	"elenktis/compiler/mir"
	"elenktis/compiler/resolver"
)

const ProxyManifestSchemaVersion = "elenktis.proxy.manifest/v1"

// ProxyManifest describes the compiled runtime manifest embedded in .elrp SecProxyManifest.
type ProxyManifest struct {
	SchemaVersion string            `json:"schema_version"`
	Module        string            `json:"module"`
	Backends      []ManifestBackend `json:"backends,omitempty"`
	Proxies       []ManifestProxy   `json:"proxies,omitempty"`
}

type ManifestBackend struct {
	Name              string          `json:"name"`
	Module            string          `json:"module"`
	Pub               bool            `json:"pub"`
	Origin            string          `json:"origin"`
	Scheme            string          `json:"scheme"`
	Host              string          `json:"host"`
	TLS               string          `json:"tls"`
	ConnectTimeoutNs  int64           `json:"connect_timeout_ns"`
	RequestTimeoutNs  int64           `json:"request_timeout_ns"`
	MaxConnections    int64           `json:"max_connections"`
	AllowRedirects    bool            `json:"allow_redirects"`
	InsecureAllowHTTP bool            `json:"insecure_allow_http,omitempty"`
	Origins           json.RawMessage `json:"origins,omitempty"`
	LoadBalance       json.RawMessage `json:"load_balance,omitempty"`
}

type ManifestProxy struct {
	Name            string            `json:"name"`
	Module          string            `json:"module"`
	Pub             bool              `json:"pub"`
	Listen          string            `json:"listen"`
	UseBackend      string            `json:"use_backend,omitempty"`
	Limits          ManifestLimits    `json:"limits"`
	Hooks           []ManifestHook    `json:"hooks,omitempty"`
	Requests        []ManifestRequest `json:"requests,omitempty"`
	CORS            json.RawMessage   `json:"cors,omitempty"`
	SecurityHeaders json.RawMessage   `json:"security_headers,omitempty"`
	Threat          json.RawMessage   `json:"threat,omitempty"`
	Cache           json.RawMessage   `json:"cache,omitempty"`
	Mirror          json.RawMessage   `json:"mirror,omitempty"`
}

type ManifestLimits struct {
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

type ManifestHook struct {
	Stage       string `json:"stage"`
	Function    string `json:"function"`
	Module      string `json:"module"`
	FuncID      uint32 `json:"func_id"`
	ExpectsBody bool   `json:"expects_body"`
}

type ManifestSegment struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type ManifestRequest struct {
	Name             string             `json:"name"`
	ID               string             `json:"id"`
	Method           string             `json:"method"`
	Path             string             `json:"path"`
	CanonicalPath    string             `json:"canonical_path"`
	Segments         []ManifestSegment  `json:"segments,omitempty"`
	ContentType      string             `json:"content_type,omitempty"`
	Authentication   string             `json:"authentication"`
	Signature        string             `json:"signature"`
	UnknownFields    string             `json:"unknown_fields"`
	DuplicateFields  string             `json:"duplicate_fields"`
	ForwardTo        string             `json:"forward_to"`
	Headers          []ManifestField    `json:"headers,omitempty"`
	Query            []ManifestField    `json:"query,omitempty"`
	Body             []ManifestField    `json:"body,omitempty"`
	ReplayProtection *ManifestReplay    `json:"replay_protection,omitempty"`
	Authorize        *ManifestAuthorize `json:"authorize,omitempty"`
	ResponsePolicy   json.RawMessage    `json:"response_policy,omitempty"`
	FieldCrypto      json.RawMessage    `json:"field_crypto,omitempty"`
	Idempotency      json.RawMessage    `json:"idempotency,omitempty"`
	Upload           json.RawMessage    `json:"upload,omitempty"`
	Access           json.RawMessage    `json:"access,omitempty"`
	WebSocket        json.RawMessage    `json:"websocket,omitempty"`
	GRPC             json.RawMessage    `json:"grpc,omitempty"`
	Quota            json.RawMessage    `json:"quota,omitempty"`
	Rewrite          json.RawMessage    `json:"rewrite,omitempty"`
	Retry            json.RawMessage    `json:"retry,omitempty"`
	Cache            json.RawMessage    `json:"cache,omitempty"`
	Mirror           json.RawMessage    `json:"mirror,omitempty"`
}

type ManifestField struct {
	Name       string              `json:"name"`
	Type       string              `json:"type"`
	Required   bool                `json:"required"`
	Constraint *ManifestConstraint `json:"constraint,omitempty"`
}

type ManifestConstraint struct {
	Expr string         `json:"expr"`
	AST  *PredicateNode `json:"ast,omitempty"`
}

type ManifestReplay struct {
	Enabled       bool   `json:"enabled"`
	NonceRequired bool   `json:"nonce_required"`
	MaxAgeNs      int64  `json:"max_age_ns"`
	ClockSkewNs   int64  `json:"clock_skew_ns"`
	HasClockSkew  bool   `json:"has_clock_skew,omitempty"`
	Store         string `json:"store"`
}

type ManifestAuthorize struct {
	Required bool           `json:"required"`
	Expr     string         `json:"expr"`
	AST      *PredicateNode `json:"ast,omitempty"`
}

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

func buildProxyManifest(mp *mir.Program, modName string) []byte {
	doc := ProxyManifest{
		SchemaVersion: ProxyManifestSchemaVersion,
		Module:        modName,
	}
	if mp == nil || mp.HIR == nil {
		b, _ := json.Marshal(doc)
		return b
	}
	var res *resolver.ResolvedProgram
	if mp.HIR.Ownership != nil && mp.HIR.Ownership.Typed != nil {
		res = mp.HIR.Ownership.Typed.Resolved
	}

	for _, hm := range mp.HIR.Modules {
		for _, b := range hm.Backends {
			doc.Backends = append(doc.Backends, compileBackendSpec(hm.Name, b))
		}
		for _, p := range hm.Proxies {
			doc.Proxies = append(doc.Proxies, compileProxySpec(hm.Name, p, mp, res))
		}
	}
	data, _ := json.Marshal(doc)
	return data
}

func compileBackendSpec(modName string, b *ast.BackendDecl) ManifestBackend {
	mb := ManifestBackend{
		Name:   b.Name,
		Module: modName,
		Pub:    b.Pub,
		TLS:    "required",
	}
	for _, prop := range b.Properties {
		switch prop.Name {
		case "origin", "upstream":
			if s, ok := litString(prop.Value); ok {
				mb.Origin = s
				if u, err := url.Parse(s); err == nil {
					mb.Scheme = u.Scheme
					mb.Host = u.Host
				}
			}
		case "tls":
			if id, ok := prop.Value.(*ast.IdentExpr); ok {
				mb.TLS = id.Name
			} else if s, ok := litString(prop.Value); ok {
				mb.TLS = s
			}
		case "connect_timeout":
			if ns, ok := litDuration(prop.Value); ok {
				mb.ConnectTimeoutNs = ns
			}
		case "request_timeout", "timeout":
			if ns, ok := litDuration(prop.Value); ok {
				mb.RequestTimeoutNs = ns
			}
		case "max_connections":
			if n, ok := litInt(prop.Value); ok {
				mb.MaxConnections = n
			}
		case "allow_redirects":
			if v, ok := litBool(prop.Value); ok {
				mb.AllowRedirects = v
			}
		case "insecure_allow_http":
			if v, ok := litBool(prop.Value); ok {
				mb.InsecureAllowHTTP = v
			}
		}
	}
	applyBackendPolicies(&mb, b.Policies)
	return mb
}

func compileProxySpec(modName string, p *ast.ProxyDecl, mp *mir.Program, res *resolver.ResolvedProgram) ManifestProxy {
	mpSpec := ManifestProxy{
		Name:   p.Name,
		Module: modName,
		Pub:    p.Pub,
		Limits: ManifestLimits{
			MaxHeaderBytes:        16384,
			MaxBodyBytes:          65536,
			MaxResponseBytes:      262144,
			MaxQueryBytes:         8192,
			MaxConcurrentRequests: 1024,
			MaxTasksPerRequest:    8,
			MaxHookFuel:           100000,
			MaxHookMemoryBytes:    2097152,
			RequestTimeoutNs:      10_000_000_000,
			QueueCapacity:         256,
			MaxJSONDepth:          64,
			MaxArrayItems:         1024,
		},
	}
	for _, prop := range p.Properties {
		switch prop.Name {
		case "listen":
			if s, ok := litString(prop.Value); ok {
				mpSpec.Listen = s
			}
		case "use_backend":
			mpSpec.UseBackend = refName(prop.Value)
		case "timeout":
			if ns, ok := litDuration(prop.Value); ok {
				mpSpec.Limits.RequestTimeoutNs = ns
			}
		case "max_body":
			if sz, ok := litSizeOrUint(prop.Value); ok {
				mpSpec.Limits.MaxBodyBytes = sz
			}
		}
	}
	if p.Limits != nil {
		applyLimits(&mpSpec.Limits, p.Limits)
	}
	for _, hk := range p.Hooks {
		mpSpec.Hooks = append(mpSpec.Hooks, compileHookBinding(modName, hk, mp, res))
	}
	for _, req := range p.Requests {
		mpSpec.Requests = append(mpSpec.Requests, compileRequestSpec(req, mpSpec.UseBackend))
	}
	applyProxyPolicies(&mpSpec, p.Policies)
	return mpSpec
}

func applyLimits(dst *ManifestLimits, lim *ast.LimitsDecl) {
	for _, prop := range lim.Properties {
		switch prop.Name {
		case "max_header_bytes":
			if sz, ok := litSizeOrUint(prop.Value); ok {
				dst.MaxHeaderBytes = sz
			}
		case "max_body_bytes", "max_body":
			if sz, ok := litSizeOrUint(prop.Value); ok {
				dst.MaxBodyBytes = sz
			}
		case "max_response_bytes":
			if sz, ok := litSizeOrUint(prop.Value); ok {
				dst.MaxResponseBytes = sz
			}
		case "max_query_bytes":
			if sz, ok := litSizeOrUint(prop.Value); ok {
				dst.MaxQueryBytes = sz
			}
		case "max_hook_memory":
			if sz, ok := litSizeOrUint(prop.Value); ok {
				dst.MaxHookMemoryBytes = sz
			}
		case "max_concurrent_requests":
			if n, ok := litInt(prop.Value); ok {
				dst.MaxConcurrentRequests = n
			}
		case "max_tasks_per_request":
			if n, ok := litInt(prop.Value); ok {
				dst.MaxTasksPerRequest = n
			}
		case "max_hook_fuel":
			if n, ok := litInt(prop.Value); ok {
				dst.MaxHookFuel = n
			}
		case "queue_capacity":
			if n, ok := litInt(prop.Value); ok {
				dst.QueueCapacity = n
			}
		case "max_json_depth":
			if n, ok := litInt(prop.Value); ok {
				dst.MaxJSONDepth = n
			}
		case "max_array_items":
			if n, ok := litInt(prop.Value); ok {
				dst.MaxArrayItems = n
			}
		case "rate_limit_rpm":
			if n, ok := litInt(prop.Value); ok {
				dst.RateLimitRPM = n
			}
		case "request_timeout", "timeout":
			if ns, ok := litDuration(prop.Value); ok {
				dst.RequestTimeoutNs = ns
			}
		}
	}
}
