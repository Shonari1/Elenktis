package listener

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"elenktis/proxy/backend"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/normalize"
	"elenktis/proxy/validation"
	"elenktis/runtime/errors"
)

func (s *Server) runHookIfPresent(ctx context.Context, snap *lifecycle.Snapshot, stage string, in HookInput) error {
	hk, ok := snap.HooksByStage[stage]
	if !ok {
		return nil
	}
	if s.cfg.HookRunner != nil {
		return s.cfg.HookRunner.RunHook(ctx, stage, hk, in)
	}
	if snap.HookRunner != nil {
		return (&hookRunnerAdapter{r: snap.HookRunner}).RunHook(ctx, stage, hk, in)
	}
	return errors.New(errors.CodeForbidden, http.StatusForbidden, "proxy hook runner unavailable")
}

func lookupDestination(snap *lifecycle.Snapshot, b blueprint.BackendSpec) (*backend.Destination, bool) {
	if snap == nil {
		return nil, false
	}
	if d, ok := snap.Destinations[b.Module+"."+b.Name]; ok {
		return d, true
	}
	d, ok := snap.Destinations[b.Name]
	return d, ok
}

func buildForwardHeaders(spec blueprint.RequestSpec, norm *normalize.NormalizedRequest, validated *validation.ValidatedPayload, hasBody bool) http.Header {
	fwd := make(http.Header)
	if validated != nil {
		for _, hf := range spec.Headers {
			if val, ok := validated.Headers[hf.Name]; ok && val != nil {
				if s, ok := val.(string); ok {
					fwd.Set(hf.Name, s)
				}
			}
		}
	}
	if norm != nil && strings.Contains(strings.ToLower(norm.Headers.Get("Accept")), "text/event-stream") && fwd.Get("Accept") == "" {
		fwd.Set("Accept", "text/event-stream")
	}
	if hasBody {
		ct := strings.ToLower(strings.TrimSpace(spec.ContentType))
		if idx := strings.IndexByte(ct, ';'); idx >= 0 {
			ct = strings.TrimSpace(ct[:idx])
		}
		if ct == "" && norm != nil {
			ct = norm.ContentType
		}
		if ct == "" && validated != nil && len(validated.NormalizedJSON) > 0 {
			ct = "application/json"
		}
		if ct != "" {
			fwd.Set("Content-Type", ct)
		}
	}
	return fwd
}

func buildForwardQuery(spec blueprint.RequestSpec, norm *normalize.NormalizedRequest) string {
	if norm == nil || len(norm.QueryParams) == 0 {
		return ""
	}
	if spec.UnknownFields == "ignore" {
		canon := make(url.Values, len(norm.QueryParams))
		for k, vals := range norm.QueryParams {
			if len(vals) == 0 {
				continue
			}
			if spec.DuplicateFields == "last" {
				canon.Set(k, vals[len(vals)-1])
			} else {
				canon.Set(k, vals[0])
			}
		}
		return canon.Encode()
	}
	if len(spec.Query) == 0 {
		return ""
	}
	canon := make(url.Values, len(spec.Query))
	for _, qf := range spec.Query {
		if vals, ok := norm.QueryParams[qf.Name]; ok && len(vals) > 0 {
			if spec.DuplicateFields == "last" {
				canon.Set(qf.Name, vals[len(vals)-1])
			} else {
				canon.Set(qf.Name, vals[0])
			}
		}
	}
	return canon.Encode()
}
