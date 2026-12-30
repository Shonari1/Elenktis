package listener

import (
	"context"
	"strconv"

	"elenktis/proxy/authentication"
	"elenktis/proxy/authorization"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/normalize"
	"elenktis/proxy/signatures"
	"elenktis/runtime/errors"
)

func (s *Server) enforceSignatureAndReplay(ctx context.Context, norm *normalize.NormalizedRequest, route *blueprint.CompiledRoute, id *authentication.Identity) error {
	if route.Request.Signature != "required" {
		return nil
	}
	targetURI := norm.CanonicalPath
	if norm.RawQuery != "" {
		targetURI += "?" + norm.RawQuery
	}
	res, err := s.sigs.Verify(signatures.VerifyInput{
		Method:      norm.Method,
		Authority:   norm.Host,
		TargetURI:   targetURI,
		Headers:     norm.Headers,
		Body:        norm.Body,
		ContentType: norm.ContentType,
		RouteID:     route.Request.ID,
		Replay:      route.Request.ReplayProtection,
		Identity:    id,
	})
	if err != nil {
		return err
	}
	if route.Request.ReplayProtection != nil && route.Request.ReplayProtection.Enabled {
		if route.Request.ReplayProtection.Store == "distributed" && s.cfg.ReplayStore == nil {
			return errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "distributed replay protection store unconfigured")
		}
	}
	if res.Nonce == "" && route.Request.ReplayProtection != nil && !route.Request.ReplayProtection.NonceRequired {
		return nil
	}
	subj := ""
	if id != nil {
		subj = id.Subject
	}
	scope := strconv.Itoa(len(route.Request.ID)) + ":" + route.Request.ID + "|" + strconv.Itoa(len(subj)) + ":" + subj
	return s.replay.Consume(ctx, scope, res.Nonce, res.TTL)
}

func (s *Server) enforceAuthorization(ctx context.Context, norm *normalize.NormalizedRequest, route *blueprint.CompiledRoute, id *authentication.Identity, pathParams map[string]string) error {
	if route.Request.Authorize == nil || !route.Request.Authorize.Required {
		return nil
	}
	resAttrs := map[string]any{}
	if idVal, ok := pathParams["id"]; ok {
		resAttrs["id"] = idVal
	}
	if s.cfg.ResourceLoader != nil {
		loaded, err := s.cfg.ResourceLoader.LoadResource(ctx, route, id, pathParams)
		if err != nil {
			return errors.New(errors.CodeForbidden, errors.StatusUnauthorized, "failed loading resource authorization context").WithCause(err)
		}
		for k, v := range loaded {
			resAttrs[k] = v
		}
	}
	reqAttrs := map[string]any{
		"id":           route.Request.ID,
		"method":       norm.Method,
		"path":         norm.CanonicalPath,
		"content_type": norm.ContentType,
		"ip":           norm.ClientIP,
	}
	tenant := ""
	if id != nil {
		tenant = id.Tenant
	}
	return authorization.Evaluate(route.Request.Authorize, authorization.Context{
		Subject:  id,
		Resource: resAttrs,
		Request:  reqAttrs,
		Tenant:   tenant,
	})
}
