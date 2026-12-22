package listener

import (
	"net/http"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/backend"
	"elenktis/proxy/normalize"
	"elenktis/proxy/router"
	"elenktis/proxy/security"
	"elenktis/proxy/validation"
)

func (s *Server) evalShadow(r *http.Request, norm *normalize.NormalizedRequest, id *authentication.Identity) {
	shadow := s.manager.Shadow()
	if shadow == nil || norm == nil {
		return
	}
	match, err := router.Match(shadow.Bundle.Registry, shadow.Proxy.Name, norm.Method, norm.CanonicalPath)
	if err != nil {
		s.manager.RecordShadowOutcome(false, true)
		return
	}
	route := match.Route
	if _, err := validation.ValidateRequest(norm, route.Request, shadow.Proxy.Limits); err != nil {
		s.manager.RecordShadowOutcome(false, true)
		return
	}
	if route.Request.Access != nil && route.Request.Access.Required && r != nil {
		var role string
		var claims map[string]any
		if id != nil {
			role = id.Role
			claims = id.Claims
		}
		trustHdrs := normalize.IsTrustedPeer(r.RemoteAddr, s.trustedProxies)
		posture := security.ExtractPostureWithTrust(r, trustHdrs, role, claims)
		if id != nil {
			posture.Subject = id.Subject
		}
		if err := security.EvaluateAccessGate(route.Request.Access, posture, time.Now()); err != nil {
			s.manager.RecordShadowOutcome(false, true)
			return
		}
	}
	s.manager.RecordShadowOutcome(true, false)
}

// InspectSnapshot returns live runtime diagnostics for the isolated /admin/inspect endpoint.
func (s *Server) InspectSnapshot() map[string]any {
	s.extMu.RLock()
	poolViews := make(map[string][]backend.PoolStatus, len(s.pools))
	for k, p := range s.pools {
		poolViews[k] = p.Snapshot()
	}
	s.extMu.RUnlock()
	out := map[string]any{
		"shadow":        s.manager.ShadowStatus(),
		"backend_pools": poolViews,
		"recent_spans":  s.spans.Recent(64),
	}
	if s.cfg.EdgeHub != nil {
		out["tunnels"] = s.cfg.EdgeHub.Snapshot()
	}
	if s.cfg.CA != nil {
		out["ca_revoked_count"] = s.cfg.CA.RevokedCount()
	}
	return out
}
