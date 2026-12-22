package blueprint

import (
	"fmt"
	"net/url"
	"strings"
)

var forbiddenRewriteHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"transfer-encoding": true,
	"connection":        true,
	"upgrade":           true,
	"te":                true,
	"trailer":           true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"proxy-auth":        true,
	"authorization":     true,
	"cookie":            true,
	"set-cookie":        true,
	"x-forwarded-for":   true,
	"x-real-ip":         true,
}

func validateRewriteHeader(header string) bool {
	h := strings.ToLower(strings.TrimSpace(header))
	if h == "" || strings.ContainsAny(h, "\r\n: ") {
		return false
	}
	return !forbiddenRewriteHeaders[h]
}

func validateCORS(proxyName string, c *CORSPolicySpec) error {
	if c == nil {
		return nil
	}
	if c.MaxAgeSeconds < 0 {
		return bpErr("ELEN-PRX-0012", fmt.Sprintf("proxy %q cors.max_age_seconds cannot be negative", proxyName))
	}
	if c.AllowCredentials {
		for _, o := range c.AllowOrigins {
			if strings.TrimSpace(o) == "*" {
				return bpErr("ELEN-PRX-0012", fmt.Sprintf("proxy %q cors cannot combine allow_origins '*' with allow_credentials=true", proxyName))
			}
		}
	}
	return nil
}

func validateCachePolicy(scope string, c *CachePolicySpec) error {
	if c == nil || !c.Enabled {
		return nil
	}
	if c.TTLNs < 0 || c.MaxEntries < 0 {
		return bpErr("ELEN-PRX-0012", fmt.Sprintf("%s cache ttl_ns and max_entries cannot be negative", scope))
	}
	return nil
}

func validateMirrorPolicy(scope string, m *MirrorPolicySpec) error {
	if m == nil || !m.Enabled {
		return nil
	}
	if strings.TrimSpace(m.Target) == "" {
		return bpErr("ELEN-PRX-0002", fmt.Sprintf("%s mirror.target is required when enabled", scope))
	}
	u, err := url.Parse(m.Target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return bpErr("ELEN-PRX-0002", fmt.Sprintf("%s invalid mirror.target %q", scope, m.Target))
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !m.InsecureAllowHTTP {
		return bpErr("ELEN-PRX-0003", fmt.Sprintf("%s mirror.target plaintext http:// forbidden for non-loopback host %q", scope, u.Hostname()))
	}
	if m.SamplePercent < 0 || m.SamplePercent > 100 {
		return bpErr("ELEN-PRX-0012", fmt.Sprintf("%s mirror.sample_percent must be between 0 and 100", scope))
	}
	if m.TimeoutNs < 0 {
		return bpErr("ELEN-PRX-0004", fmt.Sprintf("%s mirror.timeout_ns cannot be negative", scope))
	}
	return nil
}

func validateRequestTrafficPolicies(r RequestSpec) error {
	if r.Rewrite != nil {
		if r.Rewrite.StripPrefix != "" && !strings.HasPrefix(r.Rewrite.StripPrefix, "/") {
			return bpErr("ELEN-PRX-0008", fmt.Sprintf("request %q rewrite.strip_prefix must start with '/'", r.Name))
		}
		for k, v := range r.Rewrite.AddHeaders {
			if !validateRewriteHeader(k) || strings.ContainsAny(v, "\r\n") {
				return bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q rewrite.add_headers contains forbidden or unsafe header %q", r.Name, k))
			}
		}
		for from, to := range r.Rewrite.RenameHeaders {
			if !validateRewriteHeader(from) || !validateRewriteHeader(to) {
				return bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q rewrite.rename_headers contains forbidden header %q -> %q", r.Name, from, to))
			}
		}
	}
	if r.Retry != nil && r.Retry.Enabled {
		if r.Retry.MaxAttempts < 1 || r.Retry.MaxAttempts > 5 {
			return bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q retry.max_attempts must be between 1 and 5", r.Name))
		}
		if r.Retry.BaseDelayNs < 0 || r.Retry.MaxDelayNs < 0 {
			return bpErr("ELEN-PRX-0004", fmt.Sprintf("request %q retry delays cannot be negative", r.Name))
		}
		if r.Retry.BudgetPercent < 0 || r.Retry.BudgetPercent > 100 {
			return bpErr("ELEN-PRX-0012", fmt.Sprintf("request %q retry.budget_percent must be between 0 and 100", r.Name))
		}
	}
	if err := validateCachePolicy(fmt.Sprintf("request %q", r.Name), r.Cache); err != nil {
		return err
	}
	return validateMirrorPolicy(fmt.Sprintf("request %q", r.Name), r.Mirror)
}

func validateBackendPoolPolicies(b BackendSpec) error {
	if b.LoadBalance != nil {
		switch b.LoadBalance.Strategy {
		case "", "round_robin", "weighted", "least_latency", "region_affinity":
		default:
			return bpErr("ELEN-PRX-0012", fmt.Sprintf("backend %q invalid load_balance.strategy %q", b.Name, b.LoadBalance.Strategy))
		}
		if b.LoadBalance.CanaryPercent < 0 || b.LoadBalance.CanaryPercent > 100 {
			return bpErr("ELEN-PRX-0012", fmt.Sprintf("backend %q load_balance.canary_percent must be between 0 and 100", b.Name))
		}
	}
	for _, o := range b.Origins {
		u, err := url.Parse(o.Origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
			return bpErr("ELEN-PRX-0002", fmt.Sprintf("backend %q origin pool entry has invalid origin %q", b.Name, o.Origin))
		}
		if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) && !o.InsecureAllowHTTP {
			return bpErr("ELEN-PRX-0003", fmt.Sprintf("backend %q origin pool plaintext http:// forbidden for non-loopback host %q", b.Name, u.Hostname()))
		}
		if o.Weight < 0 {
			return bpErr("ELEN-PRX-0012", fmt.Sprintf("backend %q origin pool weight cannot be negative", b.Name))
		}
	}
	return nil
}
