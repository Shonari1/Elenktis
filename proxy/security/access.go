package security

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
)

// AccessPosture describes verified client device and short-lived session cert metadata.
type AccessPosture struct {
	Subject       string
	Groups        []string
	ManagedDevice bool
	OSVersion     string
	CertIssuedAt  time.Time
}

// ExtractPosture reads verified TLS peer cert metadata from an incoming request.
// Untrusted client posture headers are ignored unless ExtractPostureWithTrust is
// called with trustHeaders=true (for requests arriving from a verified trusted proxy).
func ExtractPosture(r *http.Request) AccessPosture {
	return ExtractPostureWithTrust(r, false, "", nil)
}

// ExtractPostureWithTrust builds AccessPosture using verified TLS client chains,
// verified identity role/group claims, and optionally posture headers when the
// immediate peer IP is in trustedProxies.
func ExtractPostureWithTrust(r *http.Request, trustHeaders bool, role string, claims map[string]any) AccessPosture {
	var p AccessPosture
	if role != "" {
		p.Groups = append(p.Groups, role)
	}
	if claims != nil {
		switch gs := claims["groups"].(type) {
		case []string:
			p.Groups = append(p.Groups, gs...)
		case []any:
			for _, item := range gs {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					p.Groups = append(p.Groups, strings.TrimSpace(s))
				}
			}
		case string:
			for _, g := range strings.Split(gs, ",") {
				if t := strings.TrimSpace(g); t != "" {
					p.Groups = append(p.Groups, t)
				}
			}
		}
	}
	if r == nil {
		return p
	}
	if trustHeaders {
		if vals := r.Header.Values("X-Device-Managed"); len(vals) == 1 {
			p.ManagedDevice = strings.EqualFold(strings.TrimSpace(vals[0]), "true")
		}
		if vals := r.Header.Values("X-Device-OS-Version"); len(vals) == 1 {
			p.OSVersion = strings.TrimSpace(vals[0])
		}
		if vals := r.Header.Values("X-Identity-Groups"); len(vals) == 1 {
			if rawGroups := strings.TrimSpace(vals[0]); rawGroups != "" {
				for _, g := range strings.Split(rawGroups, ",") {
					if t := strings.TrimSpace(g); t != "" {
						p.Groups = append(p.Groups, t)
					}
				}
			}
		}
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		leaf := r.TLS.VerifiedChains[0][0]
		p.CertIssuedAt = leaf.NotBefore
		if p.Subject == "" {
			p.Subject = leaf.Subject.CommonName
		}
	}
	return p
}

// EvaluateAccessGate enforces BeyondCorp-style zero-trust posture, cert freshness, and group membership.
func EvaluateAccessGate(spec *blueprint.AccessGatewaySpec, posture AccessPosture, now time.Time) error {
	if spec == nil || !spec.Required {
		return nil
	}
	if spec.RequireManagedDevice && !posture.ManagedDevice {
		return errors.New(errors.CodeForbidden, http.StatusForbidden, "managed device posture required")
	}
	if spec.MinOSVersion != "" {
		cmp, ok := compareVersions(posture.OSVersion, spec.MinOSVersion)
		if !ok || cmp < 0 {
			return errors.New(errors.CodeForbidden, http.StatusForbidden, "device OS version below policy minimum")
		}
	}
	if spec.MaxCertAgeNs > 0 {
		if posture.CertIssuedAt.IsZero() {
			return errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "short-lived client certificate required")
		}
		if now.Sub(posture.CertIssuedAt) > time.Duration(spec.MaxCertAgeNs) {
			return errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "client certificate exceeds maximum session age")
		}
	}
	if len(spec.AllowedGroups) > 0 {
		if !hasAnyGroup(posture.Groups, spec.AllowedGroups) {
			return errors.New(errors.CodeForbidden, http.StatusForbidden, "identity group not authorized for route")
		}
	}
	return nil
}

func hasAnyGroup(have, want []string) bool {
	if len(have) == 0 {
		return false
	}
	set := make(map[string]bool, len(have))
	for _, g := range have {
		set[strings.ToLower(strings.TrimSpace(g))] = true
	}
	for _, g := range want {
		if set[strings.ToLower(strings.TrimSpace(g))] {
			return true
		}
	}
	return false
}

func compareVersions(a, b string) (int, bool) {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return 0, false
	}
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var ai, bi int
		var err error
		if i < len(pa) {
			ai, err = strconv.Atoi(pa[i])
			if err != nil || ai < 0 {
				return 0, false
			}
		}
		if i < len(pb) {
			bi, err = strconv.Atoi(pb[i])
			if err != nil || bi < 0 {
				return 0, false
			}
		}
		if ai < bi {
			return -1, true
		}
		if ai > bi {
			return 1, true
		}
	}
	return 0, true
}
