package blueprint

import (
	"testing"
	"time"
)

func TestLintManifestRules(t *testing.T) {
	m := &Manifest{
		SchemaVersion: ManifestSchemaVersion,
		Module:        "lint_demo",
		Backends: []BackendSpec{
			{Name: "B", Origin: "http://upstream.internal", InsecureAllowHTTP: true, RequestTimeoutNs: int64(90 * time.Second)},
		},
		Proxies: []ProxySpec{
			{
				Name: "P",
				Limits: LimitsSpec{
					MaxHeaderBytes:   8192,
					RequestTimeoutNs: int64(120 * time.Second),
				},
				CORS: &CORSPolicySpec{AllowOrigins: []string{"*"}},
				Requests: []RequestSpec{
					{
						Name:           "CreatePayment",
						ID:             "pay_1",
						Method:         "POST",
						Path:           "/v1/payments",
						Authentication: "none",
						Signature:      "required",
					},
				},
			},
		},
	}

	findings := LintManifest(m)
	rules := make(map[string]bool)
	for _, f := range findings {
		rules[f.Rule] = true
	}
	for _, want := range []string{
		"plaintext-backend",
		"oversized-timeout",
		"missing-security-headers",
		"wildcard-cors",
		"unauthenticated-mutation",
		"missing-idempotency",
		"tight-header-limit",
	} {
		if !rules[want] {
			t.Fatalf("expected lint rule %q in %+v", want, findings)
		}
	}
}
