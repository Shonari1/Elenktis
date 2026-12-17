package router

import (
	"fmt"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
)

// MatchResult binds the matched route blueprint with extracted path parameters.
type MatchResult struct {
	Route  *blueprint.CompiledRoute
	Params map[string]string
}

// Match resolves method + canonicalPath against a validated proxy blueprint Registry.
// Unmatched routes fail closed with 404 ELEN_PROXY_ROUTE_NOT_FOUND without leaking route existence.
func Match(reg *blueprint.Registry, proxyName, method, canonicalPath string) (*MatchResult, error) {
	if reg == nil {
		return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "proxy blueprint registry unavailable")
	}
	if proxyName == "" {
		proxyName = DefaultProxyName(reg)
	}
	cr, params, ok := reg.MatchRoute(proxyName, method, canonicalPath)
	if !ok || cr == nil {
		return nil, errors.New(errors.CodeRouteNotFound, errors.StatusNotFound, "route not found")
	}
	return &MatchResult{
		Route:  cr,
		Params: params,
	}, nil
}

// DefaultProxyName returns the deterministic single proxy name from reg if unambiguous.
func DefaultProxyName(reg *blueprint.Registry) string {
	if reg == nil || reg.Manifest == nil || len(reg.Manifest.Proxies) == 0 {
		return ""
	}
	return reg.Manifest.Proxies[0].Name
}

// SelectProxy chooses a named proxy from reg or defaults to the single configured proxy.
func SelectProxy(reg *blueprint.Registry, proxyName string) (blueprint.ProxySpec, error) {
	if reg == nil {
		return blueprint.ProxySpec{}, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "proxy registry uninitialized")
	}
	if proxyName == "" {
		proxyName = DefaultProxyName(reg)
	}
	p, ok := reg.Proxies[proxyName]
	if !ok {
		return blueprint.ProxySpec{}, fmt.Errorf("unknown proxy declaration %q", proxyName)
	}
	return p, nil
}
