package lifecycle

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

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
	authVals := r.Header.Values("Authorization")
	if len(authVals) != 1 {
		return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "admin bearer token required")
	}
	authz := strings.TrimSpace(authVals[0])
	if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "admin bearer token required")
	}
	rawTok := strings.TrimSpace(authz[7:])
	if rawTok == "" {
		return nil, errors.New(errors.CodeAuthFailed, http.StatusUnauthorized, "empty admin bearer token")
	}
	gotHash := sha512.Sum512([]byte(rawTok))
	var matched AdminIdentity
	found := false
	for tok, id := range c.Principals {
		expHash := sha512.Sum512([]byte(tok))
		if subtle.ConstantTimeCompare(gotHash[:], expHash[:]) == 1 {
			matched = id
			found = true
		}
	}
	if found {
		cp := matched
		return &cp, nil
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
	Manager           *Manager
	Observability     *observability.Recorder
	Authenticator     AdminAuthenticator
	RequireClientCert bool
	MaxAuthFailures   int
	FailureWindow     time.Duration
	FailureBackend    AdminFailureBackend
	MaxArtifact       int64
	Inspector         func() map[string]any
}

type authFailureLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	entries     map[string][]time.Time
	backend     AdminFailureBackend
}

func newAuthFailureLimiter(maxFailures int, window time.Duration, backend AdminFailureBackend) *authFailureLimiter {
	if maxFailures <= 0 {
		maxFailures = 10
	}
	if window <= 0 {
		window = time.Minute
	}
	return &authFailureLimiter{
		maxFailures: maxFailures,
		window:      window,
		entries:     make(map[string][]time.Time),
		backend:     backend,
	}
}

func (l *authFailureLimiter) isBlocked(ctx context.Context, ip string, now time.Time) bool {
	if l == nil || ip == "" {
		return false
	}
	if l.backend != nil {
		if blocked, err := l.backend.IsBlocked(ctx, ip, l.maxFailures, l.window, now); err == nil {
			return blocked
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := pruneOlderThan(l.entries[ip], now.Add(-l.window))
	if len(ts) == 0 {
		delete(l.entries, ip)
		return false
	}
	l.entries[ip] = ts
	return len(ts) >= l.maxFailures
}

func (l *authFailureLimiter) recordFailure(ctx context.Context, ip string, now time.Time) {
	if l == nil || ip == "" {
		return
	}
	if l.backend != nil {
		if err := l.backend.RecordFailure(ctx, ip, l.window, now); err == nil {
			return
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= 4096 {
		cutoff := now.Add(-l.window)
		for k, v := range l.entries {
			pv := pruneOlderThan(v, cutoff)
			if len(pv) == 0 {
				delete(l.entries, k)
			} else {
				l.entries[k] = pv
			}
		}
		if len(l.entries) >= 4096 {
			var evictKey string
			var evictCount int
			var evictOldest time.Time
			first := true
			for k, v := range l.entries {
				var latest time.Time
				if len(v) > 0 {
					latest = v[len(v)-1]
				}
				if first || len(v) < evictCount || (len(v) == evictCount && latest.Before(evictOldest)) {
					evictKey = k
					evictCount = len(v)
					evictOldest = latest
					first = false
				}
			}
			if evictKey != "" {
				delete(l.entries, evictKey)
			}
		}
	}
	ts := pruneOlderThan(l.entries[ip], now.Add(-l.window))
	l.entries[ip] = append(ts, now)
}

func (l *authFailureLimiter) reset(ctx context.Context, ip string) {
	if l == nil || ip == "" {
		return
	}
	if l.backend != nil {
		_ = l.backend.Reset(ctx, ip)
	}
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func pruneOlderThan(ts []time.Time, cutoff time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			out = append(out, t)
		}
	}
	return out
}

func clientIPFromAddr(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr)); err == nil && h != "" {
		return h
	}
	return strings.TrimSpace(remoteAddr)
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
	limiter := newAuthFailureLimiter(cfg.MaxAuthFailures, cfg.FailureWindow, cfg.FailureBackend)

	mux.Handle("/livez", obs.LivezHandler())
	mux.Handle("/healthz", obs.LivezHandler())
	mux.Handle("/readyz", obs.ReadyzHandler())
	mux.Handle("/metrics", obs.MetricsHandler())

	mux.HandleFunc("/admin/policy/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:read"); !ok {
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
		id, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:activate")
		if !ok {
			return
		}
		if r.ContentLength > maxArt {
			writeAdminJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "candidate .elrp payload exceeds limit"})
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
		id, ok := authorizeAdmin(w, r, cfg.Authenticator, limiter, cfg.RequireClientCert, "policy:rollback")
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

	registerExtendedAdminRoutes(mux, cfg, limiter, maxArt)
	return mux
}

func authorizeAdmin(w http.ResponseWriter, r *http.Request, auth AdminAuthenticator, limiter *authFailureLimiter, requireCert bool, perm string) (*AdminIdentity, bool) {
	ip := clientIPFromAddr(r.RemoteAddr)
	now := time.Now()
	ctx := r.Context()
	if limiter.isBlocked(ctx, ip, now) {
		w.Header().Set("Retry-After", "60")
		writeAdminJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed admin authentication attempts"})
		return nil, false
	}
	if requireCert {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			limiter.recordFailure(ctx, ip, now)
			writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "verified admin client certificate required"})
			return nil, false
		}
	}
	if auth == nil {
		writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin authentication required"})
		return nil, false
	}
	id, err := auth.AuthenticateAdmin(r)
	if err != nil || id == nil {
		limiter.recordFailure(ctx, ip, now)
		writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return nil, false
	}
	if id.Role != "admin" || !id.HasPermission(perm) {
		limiter.recordFailure(ctx, ip, now)
		writeAdminJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return nil, false
	}
	limiter.reset(ctx, ip)
	return id, true
}

func writeAdminJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
