package blueprint

// RewriteSpec defines declarative path, header, and query rewrite rules for a route.
type RewriteSpec struct {
	StripPrefix      string            `json:"strip_prefix,omitempty"`
	AddHeaders       map[string]string `json:"add_headers,omitempty"`
	StripHeaders     []string          `json:"strip_headers,omitempty"`
	RenameHeaders    map[string]string `json:"rename_headers,omitempty"`
	AllowQueryParams []string          `json:"allow_query_params,omitempty"`
}

// RetryPolicySpec configures opt-in idempotent upstream retries (GET/HEAD only).
type RetryPolicySpec struct {
	Enabled       bool  `json:"enabled,omitempty"`
	MaxAttempts   int   `json:"max_attempts,omitempty"`
	BaseDelayNs   int64 `json:"base_delay_ns,omitempty"`
	MaxDelayNs    int64 `json:"max_delay_ns,omitempty"`
	RetryOnStatus []int `json:"retry_on_status,omitempty"`
	BudgetPercent int   `json:"budget_percent,omitempty"`
}

// CachePolicySpec configures opt-in response caching for unauthenticated GET routes.
type CachePolicySpec struct {
	Enabled        bool     `json:"enabled,omitempty"`
	TTLNs          int64    `json:"ttl_ns,omitempty"`
	MaxEntries     int      `json:"max_entries,omitempty"`
	MaxObjectBytes uint64   `json:"max_object_bytes,omitempty"`
	VaryHeaders    []string `json:"vary_headers,omitempty"`
	RespectETag    bool     `json:"respect_etag,omitempty"`
}

// MirrorPolicySpec configures non-blocking read-only traffic mirroring to a staging target.
type MirrorPolicySpec struct {
	Enabled           bool   `json:"enabled,omitempty"`
	Target            string `json:"target,omitempty"`
	SamplePercent     int    `json:"sample_percent,omitempty"`
	TimeoutNs         int64  `json:"timeout_ns,omitempty"`
	InsecureAllowHTTP bool   `json:"insecure_allow_http,omitempty"`
}
