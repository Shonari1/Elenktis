package lifecycle

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"elenktis/proxy/observability"
	"elenktis/runtime/errors"
)

// AdminIdentity represents a verified administrative principal and granted permissions.
type AdminIdentity struct {
	ID          string
	Role        string
	Permissions map[string]bool
}

// HasPermission returns true when the principal is explicitly granted perm.
func (id *AdminIdentity) HasPermission(perm string) bool {
	if id == nil {
		return false
	}
	if id.Permissions["*"] {
		return true
	}
	return id.Permissions[perm]
}

// AdminAuthenticator authenticates an admin HTTP request. Returning error or nil denies access fail-closed.
type AdminAuthenticator interface {
	AuthenticateAdmin(r *http.Request) (*AdminIdentity, error)
}

// TokenAdminConfig maps static admin bearer tokens to identities for constant-time comparison.
type TokenAdminConfig struct {
	Principals map[string]AdminIdentity
}

// AuthenticateAdmin validates a Bearer token in Authorization header using constant-time digest comparison.
func (c TokenAdminConfig) AuthenticateAdmin(r *http.Request) (*AdminIdentity, error) {
	if r == nil || len(c.Principals) == 0 {
		return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "admin authentication not configured")
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "admin bearer token required")
	}
	rawTok := strings.TrimSpace(authz[7:])
	if rawTok == "" {
		return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "empty admin bearer token")
	}
	gotHash := sha512.Sum512([]byte(rawTok))
	for tok, id := range c.Principals {
		expHash := sha512.Sum512([]byte(tok))
		if subtle.ConstantTimeCompare(gotHash[:], expHash[:]) == 1 {
			cp := id
			return &cp, nil
		}
	}
	return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "invalid admin credentials")
}

// SingleTokenAdmin returns a constant-time authenticator granting admin permissions to one token.
func SingleTokenAdmin(token, adminID string) AdminAuthenticator {
	if strings.TrimSpace(token) == "" {
		return TokenAdminConfig{}
	}
	if adminID == "" {
		adminID = "admin"
	}
	return TokenAdminConfig{
		Principals: map[string]AdminIdentity{
			token: {
				ID:   adminID,
				Role: "admin",
				Permissions: map[string]bool{
					"policy:read":     true,
					"policy:activate": true,
					"policy:rollback": true,
				},
			},
		},
	}
}

// AdminHandlerConfig wires an isolated operations/admin HTTP handler (Section 13.3).
type AdminHandlerConfig struct {
	Manager       *Manager
	Observability *observability.Recorder
	Authenticator AdminAuthenticator
	MaxArtifact   int64
}

// NewAdminHandler creates an isolated HTTP handler for health, metrics, and authenticated policy controls.
// This handler must NOT be mounted on the public client listener by default.
func NewAdminHandler(cfg AdminHandlerConfig) http.Handler {
	mux := http.NewServeMux()
	obs := cfg.Observability
	if obs == nil {
		obs = observability.NewRecorder(nil, "")
	}
	maxArt := cfg.MaxArtifact
	if maxArt <= 0 {
		maxArt = 64 << 20
	}

	mux.Handle("/livez", obs.LivezHandler())
	mux.Handle("/healthz", obs.LivezHandler())
	mux.Handle("/readyz", obs.ReadyzHandler())
	mux.Handle("/metrics", obs.MetricsHandler())

	mux.HandleFunc("/admin/policy/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, ok := authorizeAdmin(w, r, cfg.Authenticator, "policy:read"); !ok {
			return
		}
		snap := cfg.Manager.Active()
		resp := map[string]any{
			"can_rollback": cfg.Manager.CanRollback(),
		}
		if snap != nil {
			resp["proxy_id"] = snap.Proxy.Name
			resp["generation"] = snap.Generation
			resp["version"] = snap.Version
			resp["loaded_at"] = snap.LoadedAt
		}
		writeAdminJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("/admin/policy/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id, ok := authorizeAdmin(w, r, cfg.Authenticator, "policy:activate")
		if !ok {
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxArt+1))
		if err != nil || int64(len(raw)) > maxArt || len(raw) == 0 {
			writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid candidate .elrp payload size"})
			return
		}
		snap, err := cfg.Manager.ActivateBytes(r.Context(), raw, id.ID)
		if err != nil {
			writeAdminJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "candidate policy rejected"})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"status":     "activated",
			"proxy_id":   snap.Proxy.Name,
			"generation": snap.Generation,
			"version":    snap.Version,
		})
	})

	mux.HandleFunc("/admin/policy/rollback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id, ok := authorizeAdmin(w, r, cfg.Authenticator, "policy:rollback")
		if !ok {
			return
		}
		snap, err := cfg.Manager.Rollback(id.ID)
		if err != nil {
			writeAdminJSON(w, http.StatusConflict, map[string]string{"error": "rollback unavailable"})
			return
		}
		writeAdminJSON(w, http.StatusOK, map[string]any{
			"status":     "rolled_back",
			"proxy_id":   snap.Proxy.Name,
			"generation": snap.Generation,
			"version":    snap.Version,
		})
	})

	return mux
}

func authorizeAdmin(w http.ResponseWriter, r *http.Request, auth AdminAuthenticator, perm string) (*AdminIdentity, bool) {
	if auth == nil {
		writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin authentication required"})
		return nil, false
	}
	id, err := auth.AuthenticateAdmin(r)
	if err != nil || id == nil {
		writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	if id.Role != "admin" || !id.HasPermission(perm) {
		writeAdminJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, false
	}
	return id, true
}

func writeAdminJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
