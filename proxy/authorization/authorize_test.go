package authorization

import (
	"strings"
	"testing"

	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
)

func TestAuthorizationFailClosedOwnershipCheck(t *testing.T) {
	spec := &blueprint.AuthorizeSpec{
		Required: true,
		Expr:     "subject.authenticated && subject.id == resource.owner_id",
		AST: &blueprint.PredicateNode{
			Op: "binary", Str: "&&",
			Left: &blueprint.PredicateNode{
				Op: "member", Str: "authenticated",
				Arg: &blueprint.PredicateNode{Op: "ident", Str: "subject"},
			},
			Right: &blueprint.PredicateNode{
				Op: "binary", Str: "==",
				Left:  &blueprint.PredicateNode{Op: "member", Str: "id", Arg: &blueprint.PredicateNode{Op: "ident", Str: "subject"}},
				Right: &blueprint.PredicateNode{Op: "member", Str: "owner_id", Arg: &blueprint.PredicateNode{Op: "ident", Str: "resource"}},
			},
		},
	}

	// Matching owner succeeds.
	err := Evaluate(spec, Context{
		Subject:  &authentication.Identity{ID: "u1", Authenticated: true},
		Resource: map[string]any{"owner_id": "u1"},
	})
	if err != nil {
		t.Fatalf("expected authorization to allow owner, got %v", err)
	}

	// Different owner denied with 403.
	if err := Evaluate(spec, Context{
		Subject:  &authentication.Identity{ID: "u2", Authenticated: true},
		Resource: map[string]any{"owner_id": "u1"},
	}); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_FORBIDDEN") {
		t.Fatalf("expected ELEN_PROXY_FORBIDDEN for non-owner, got %v", err)
	}

	// Missing resource.owner_id fails closed with 403.
	if err := Evaluate(spec, Context{
		Subject:  &authentication.Identity{ID: "u1", Authenticated: true},
		Resource: map[string]any{},
	}); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_FORBIDDEN") {
		t.Fatalf("expected fail-closed 403 when resource attribute missing, got %v", err)
	}
}
