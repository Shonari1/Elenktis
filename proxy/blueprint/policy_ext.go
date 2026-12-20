package blueprint

// ResponsePolicySpec configures outbound response validation, field allowlisting,
// stripping, and sensitive-pattern redaction (DLP).
type ResponsePolicySpec struct {
	AllowFields    []string    `json:"allow_fields,omitempty"`
	StripFields    []string    `json:"strip_fields,omitempty"`
	RedactFields   []string    `json:"redact_fields,omitempty"`
	Schema         []FieldSpec `json:"schema,omitempty"`
	RedactPatterns bool        `json:"redact_patterns,omitempty"`
}

// FieldCryptoSpec configures per-field ML-KEM-768 envelope encryption and
// deterministic HMAC-SHA512 blind tokenization with authorized detokenization.
type FieldCryptoSpec struct {
	EncryptFields            []string `json:"encrypt_fields,omitempty"`
	TokenizeFields           []string `json:"tokenize_fields,omitempty"`
	DetokenizeResponseFields []string `json:"detokenize_response_fields,omitempty"`
}

// CORSPolicySpec defines declarative cross-origin policy enforcement.
// Wildcard origins ("*") are rejected when AllowCredentials is true.
type CORSPolicySpec struct {
	AllowOrigins     []string `json:"allow_origins,omitempty"`
	AllowMethods     []string `json:"allow_methods,omitempty"`
	AllowHeaders     []string `json:"allow_headers,omitempty"`
	ExposeHeaders    []string `json:"expose_headers,omitempty"`
	AllowCredentials bool     `json:"allow_credentials,omitempty"`
	MaxAgeSeconds    int      `json:"max_age_seconds,omitempty"`
}

// SecurityHeadersSpec declares outbound browser and transport security headers.
type SecurityHeadersSpec struct {
	CSP               string `json:"csp,omitempty"`
	HSTS              string `json:"hsts,omitempty"`
	PermissionsPolicy string `json:"permissions_policy,omitempty"`
	ReferrerPolicy    string `json:"referrer_policy,omitempty"`
	XFrameOptions     string `json:"x_frame_options,omitempty"`
}

// IdempotencySpec enforces idempotent mutation replay and payload-mismatch checks.
type IdempotencySpec struct {
	Required bool   `json:"required,omitempty"`
	Header   string `json:"header,omitempty"`
	TTLNs    int64  `json:"ttl_ns,omitempty"`
	Store    string `json:"store,omitempty"`
}

// UploadPolicySpec guards binary and multipart uploads with magic-byte checks,
// gzip decompression-ratio limits, and optional Content-Digest verification.
type UploadPolicySpec struct {
	AllowedMIME          []string `json:"allowed_mime,omitempty"`
	MaxGzipRatio         int      `json:"max_gzip_ratio,omitempty"`
	MaxDecompressedBytes uint64   `json:"max_decompressed_bytes,omitempty"`
	RequireDigest        bool     `json:"require_digest,omitempty"`
}

// ThreatPolicySpec enables adaptive per-IP/subnet anomaly scoring and tarpitting.
type ThreatPolicySpec struct {
	Enabled         bool  `json:"enabled,omitempty"`
	BlockThreshold  int   `json:"block_threshold,omitempty"`
	TarpitThreshold int   `json:"tarpit_threshold,omitempty"`
	TarpitDelayNs   int64 `json:"tarpit_delay_ns,omitempty"`
	CooldownNs      int64 `json:"cooldown_ns,omitempty"`
}

// AccessGatewaySpec configures identity-aware zero-trust device and cert gates.
type AccessGatewaySpec struct {
	Required             bool     `json:"required,omitempty"`
	RequireManagedDevice bool     `json:"require_managed_device,omitempty"`
	MinOSVersion         string   `json:"min_os_version,omitempty"`
	MaxCertAgeNs         int64    `json:"max_cert_age_ns,omitempty"`
	AllowedGroups        []string `json:"allowed_groups,omitempty"`
}

// WebSocketPolicySpec guards upgraded WebSocket sessions and relayed frames.
type WebSocketPolicySpec struct {
	Enabled           bool     `json:"enabled,omitempty"`
	AllowedOrigins    []string `json:"allowed_origins,omitempty"`
	MaxFrameBytes     int64    `json:"max_frame_bytes,omitempty"`
	MessagesPerMinute int64    `json:"messages_per_minute,omitempty"`
	AllowedJSONFields []string `json:"allowed_json_fields,omitempty"`
}

// GRPCPolicySpec guards gRPC/HTTP2 methods, frame sizes, and timeout deadlines.
type GRPCPolicySpec struct {
	Enabled         bool     `json:"enabled,omitempty"`
	AllowedMethods  []string `json:"allowed_methods,omitempty"`
	MaxMessageBytes int      `json:"max_message_bytes,omitempty"`
	MaxTimeoutNs    int64    `json:"max_timeout_ns,omitempty"`
}

// RateQuotaSpec defines per-route request cost and tiered burst/window quotas.
type RateQuotaSpec struct {
	Cost       int64  `json:"cost,omitempty"`
	Tier       string `json:"tier,omitempty"`
	Burst      int64  `json:"burst,omitempty"`
	WindowRPM  int64  `json:"window_rpm,omitempty"`
	DailyLimit int64  `json:"daily_limit,omitempty"`
}

// BackendOriginSpec describes one weighted upstream origin in a load-balanced pool.
type BackendOriginSpec struct {
	Origin            string `json:"origin"`
	Weight            int    `json:"weight,omitempty"`
	Region            string `json:"region,omitempty"`
	HealthPath        string `json:"health_path,omitempty"`
	Canary            bool   `json:"canary,omitempty"`
	InsecureAllowHTTP bool   `json:"insecure_allow_http,omitempty"`
}

// LoadBalanceSpec configures multi-origin selection, region affinity, and probes.
type LoadBalanceSpec struct {
	Strategy         string `json:"strategy,omitempty"`
	LocalRegion      string `json:"local_region,omitempty"`
	CanaryPercent    int    `json:"canary_percent,omitempty"`
	HealthIntervalNs int64  `json:"health_interval_ns,omitempty"`
	HealthTimeoutNs  int64  `json:"health_timeout_ns,omitempty"`
}
