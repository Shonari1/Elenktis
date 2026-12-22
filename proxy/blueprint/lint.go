package blueprint

import (
	"fmt"
	"strings"
	"time"
)

// LintSeverity classifies policy lint findings.
type LintSeverity string

const (
	LintInfo  LintSeverity = "info"
	LintWarn  LintSeverity = "warn"
	LintError LintSeverity = "error"
)

// LintFinding reports a single static security or reliability finding on a proxy manifest.
type LintFinding struct {
	Rule     string       `json:"rule"`
	Severity LintSeverity `json:"severity"`
	Scope    string       `json:"scope"`
	Message  string       `json:"message"`
}

var sensitiveWriteKeywords = []string{"payment", "pay", "transfer", "charge", "refund", "order", "checkout", "payout"}

// LintManifest analyzes a proxy manifest for common configuration risks and policy gaps.
func LintManifest(m *Manifest) []LintFinding {
	if m == nil {
		return nil
	}
	var findings []LintFinding
	for _, b := range m.Backends {
		if b.InsecureAllowHTTP {
			findings = append(findings, LintFinding{
				Rule:     "plaintext-backend",
				Severity: LintWarn,
				Scope:    "backend " + b.Name,
				Message:  "Backend enables plaintext HTTP outside loopback; prefer TLS 1.3.",
			})
		}
		if b.RequestTimeoutNs > int64(60*time.Second) {
			findings = append(findings, LintFinding{
				Rule:     "oversized-timeout",
				Severity: LintWarn,
				Scope:    "backend " + b.Name,
				Message:  fmt.Sprintf("Backend request_timeout (%s) exceeds 60s.", time.Duration(b.RequestTimeoutNs)),
			})
		}
	}
	for _, p := range m.Proxies {
		if p.Limits.RequestTimeoutNs > int64(60*time.Second) {
			findings = append(findings, LintFinding{
				Rule:     "oversized-timeout",
				Severity: LintWarn,
				Scope:    "proxy " + p.Name,
				Message:  fmt.Sprintf("Proxy request_timeout (%s) exceeds 60s.", time.Duration(p.Limits.RequestTimeoutNs)),
			})
		}
		if p.SecurityHeaders == nil {
			findings = append(findings, LintFinding{
				Rule:     "missing-security-headers",
				Severity: LintInfo,
				Scope:    "proxy " + p.Name,
				Message:  "Consider adding a security_headers block (HSTS, CSP, Referrer-Policy).",
			})
		}
		if p.CORS != nil {
			for _, o := range p.CORS.AllowOrigins {
				if strings.TrimSpace(o) == "*" {
					findings = append(findings, LintFinding{
						Rule:     "wildcard-cors",
						Severity: LintWarn,
						Scope:    "proxy " + p.Name,
						Message:  "CORS allows wildcard origin '*'; restrict to explicit trusted origins.",
					})
					break
				}
			}
		}
		hasSigned := false
		for _, r := range p.Requests {
			scope := p.Name + "." + r.Name
			isMutation := r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" || r.Method == "DELETE"
			if isMutation && r.Authentication == "none" {
				findings = append(findings, LintFinding{
					Rule:     "unauthenticated-mutation",
					Severity: LintWarn,
					Scope:    scope,
					Message:  fmt.Sprintf("%s %s allows unauthenticated access.", r.Method, r.Path),
				})
			}
			if r.Signature == "required" {
				hasSigned = true
			}
			if isMutation && (r.Idempotency == nil || !r.Idempotency.Required) && matchesSensitiveWrite(r.Name+" "+r.Path) {
				findings = append(findings, LintFinding{
					Rule:     "missing-idempotency",
					Severity: LintWarn,
					Scope:    scope,
					Message:  "Payment/order write route should enable required idempotency protection.",
				})
			}
			if r.Cache != nil && r.Cache.Enabled && (r.Method != "GET" || r.Authentication != "none") {
				findings = append(findings, LintFinding{
					Rule:     "ineffective-cache",
					Severity: LintInfo,
					Scope:    scope,
					Message:  "Response cache only activates for unauthenticated GET routes.",
				})
			}
			if r.Retry != nil && r.Retry.Enabled && r.Method != "GET" && r.Method != "HEAD" {
				findings = append(findings, LintFinding{
					Rule:     "ineffective-retry",
					Severity: LintInfo,
					Scope:    scope,
					Message:  "Upstream retries only activate for idempotent GET/HEAD routes.",
				})
			}
		}
		if hasSigned && p.Limits.MaxHeaderBytes < 16000 {
			findings = append(findings, LintFinding{
				Rule:     "tight-header-limit",
				Severity: LintWarn,
				Scope:    "proxy " + p.Name,
				Message:  fmt.Sprintf("max_header_bytes (%d) is tight for signed routes; recommend at least 16KB.", p.Limits.MaxHeaderBytes),
			})
		}
	}
	return findings
}

func matchesSensitiveWrite(s string) bool {
	lower := strings.ToLower(s)
	for _, kw := range sensitiveWriteKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
