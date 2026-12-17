package authorization

import (
	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/validation"
	"elenktis/runtime/errors"
)

// Context holds immutable identity, resource, and request attributes passed to authorize predicates.
type Context struct {
	Subject  *authentication.Identity
	Resource map[string]any
	Request  map[string]any
	Tenant   string
}

// Evaluate enforces a pure typed authorize policy expression, failing closed with 403 Forbidden
// when missing data, type mismatches, or false conditions occur.
func Evaluate(spec *blueprint.AuthorizeSpec, actx Context) error {
	if spec == nil || !spec.Required {
		return nil
	}
	if spec.AST == nil {
		return errors.New(errors.CodeForbidden, errors.StatusUnauthorized, "authorization policy missing compiled AST")
	}

	sub := map[string]any{
		"id":            "",
		"subject":       "",
		"role":          "",
		"tenant":        "",
		"authenticated": false,
	}
	if actx.Subject != nil {
		sub["id"] = actx.Subject.ID
		sub["subject"] = actx.Subject.Subject
		sub["role"] = actx.Subject.Role
		sub["tenant"] = actx.Subject.Tenant
		sub["authenticated"] = actx.Subject.Authenticated
	}

	res := actx.Resource
	if res == nil {
		res = map[string]any{}
	}
	req := actx.Request
	if req == nil {
		req = map[string]any{}
	}
	tenant := actx.Tenant
	if tenant == "" && actx.Subject != nil {
		tenant = actx.Subject.Tenant
	}

	env := map[string]any{
		"subject":  sub,
		"resource": res,
		"request":  req,
		"tenant":   tenant,
	}

	out, err := validation.EvalPredicate(spec.AST, env)
	if err != nil {
		return errors.New(errors.CodeForbidden, errors.StatusUnauthorized, "authorization policy failed").WithCause(err)
	}
	allowed, ok := out.(bool)
	if !ok || !allowed {
		return errors.New(errors.CodeForbidden, errors.StatusUnauthorized, "request denied by authorization policy")
	}
	return nil
}
