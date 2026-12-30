package lifecycle

import (
	"io"
	"net/http"
)

func registerExtendedAdminRoutes(mux *http.ServeMux, cfg AdminHandlerConfig, limiter *authFailureLimiter, maxArt int64) {
	mux.HandleFunc("/admin/policy/shadow", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if _, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:read"); !ok {
				return
			}
			writeAdminJSON(w, http.StatusOK, cfg.Manager.ShadowStatus())
		case http.MethodPost:
			id, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:activate")
			if !ok {
				return
			}
			if r.ContentLength > maxArt {
				writeAdminJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "shadow .elrp payload exceeds limit"})
				return
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxArt+1))
			if err != nil || int64(len(raw)) > maxArt || len(raw) == 0 {
				writeAdminJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid shadow .elrp payload size"})
				return
			}
			snap, err := cfg.Manager.SetShadow(r.Context(), raw, id.ID)
			if err != nil {
				writeAdminJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "shadow policy rejected"})
				return
			}
			writeAdminJSON(w, http.StatusOK, map[string]any{
				"status":     "shadow_active",
				"proxy_id":   snap.Proxy.Name,
				"generation": snap.Generation,
				"version":    snap.Version,
			})
		case http.MethodDelete:
			id, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:activate")
			if !ok {
				return
			}
			cfg.Manager.ClearShadow(id.ID)
			writeAdminJSON(w, http.StatusOK, map[string]string{"status": "shadow_cleared"})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/admin/inspect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:read"); !ok {
			return
		}
		data := map[string]any{
			"shadow":       cfg.Manager.ShadowStatus(),
			"can_rollback": cfg.Manager.CanRollback(),
		}
		if cfg.Inspector != nil {
			for k, v := range cfg.Inspector() {
				data[k] = v
			}
		}
		writeAdminJSON(w, http.StatusOK, data)
	})
}
