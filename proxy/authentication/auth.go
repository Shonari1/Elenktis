package authentication

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"elenktis/runtime/errors"
	elcrypto "elenktis/stdlib/crypto"
)

// KeyMaterial holds a verified post-quantum session or PoP public/symmetric key bound to an Identity.
type KeyMaterial struct {
	KeyID      string
	Alg        string
	MLDSA65Pub []byte
	MLDSA87Pub []byte
	HMACSecret []byte
}

// Identity captures an authenticated caller's immutable claims and bound signing key.
type Identity struct {
	ID            string
	Subject       string
	Role          string
	Tenant        string
	Authenticated bool
	Method        string
	Scopes        []string
	Claims        map[string]any
	KeyID         string
	SigningKey    KeyMaterial
}

// SessionRecord maps an active session token to its authenticated Identity and PoP key.
type SessionRecord struct {
	Identity  Identity
	ExpiresAt time.Time
}

// SessionStore stores bounded active PoP sessions in memory with expiry cleanup.
type SessionStore struct {
	mu         sync.RWMutex
	maxEntries int
	sessions   map[string]SessionRecord
}

// NewSessionStore creates a thread-safe bounded session registry.
func NewSessionStore() *SessionStore {
	return NewBoundedSessionStore(100000)
}

// NewBoundedSessionStore creates a thread-safe session registry bounded to maxEntries.
func NewBoundedSessionStore(maxEntries int) *SessionStore {
	if maxEntries <= 0 {
		maxEntries = 100000
	}
	return &SessionStore{
		maxEntries: maxEntries,
		sessions:   make(map[string]SessionRecord),
	}
}

// Put registers or updates a session token with expiration and identity binding.
func (s *SessionStore) Put(token string, rec SessionRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.maxEntries <= 0 {
		s.maxEntries = 100000
	}
	if _, exists := s.sessions[token]; !exists && len(s.sessions) >= s.maxEntries {
		now := time.Now()
		for k, v := range s.sessions {
			if !v.ExpiresAt.IsZero() && now.After(v.ExpiresAt) {
				delete(s.sessions, k)
			}
		}
		if len(s.sessions) >= s.maxEntries {
			var oldestKey string
			var oldestExp time.Time
			first := true
			checked := 0
			for k, v := range s.sessions {
				if first || (!v.ExpiresAt.IsZero() && (oldestExp.IsZero() || v.ExpiresAt.Before(oldestExp))) {
					oldestKey = k
					oldestExp = v.ExpiresAt
					first = false
				}
				checked++
				if checked >= 64 {
					break
				}
			}
			if oldestKey != "" {
				delete(s.sessions, oldestKey)
			}
		}
	}
	s.sessions[token] = rec
}

// Lookup returns a valid non-expired session record.
func (s *SessionStore) Lookup(token string, now time.Time) (SessionRecord, bool) {
	s.mu.RLock()
	rec, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok {
		return SessionRecord{}, false
	}
	if !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt) {
		return SessionRecord{}, false
	}
	return rec, true
}

// Delete removes a session token (e.g. logout/revocation).
func (s *SessionStore) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}

// JWTConfig configures post-quantum asymmetric/HMAC JWT validation with an explicit algorithm allowlist.
type JWTConfig struct {
	AllowedAlgs map[string]bool
	Issuer      string
	Audience    string
	ClockSkew   time.Duration
	MLDSA65Keys map[string][]byte
	MLDSA87Keys map[string][]byte
	HMACSecrets map[string][]byte
}

// IntrospectorFunc verifies opaque bearer tokens against an authority.
type IntrospectorFunc func(ctx context.Context, token string) (*Identity, error)

// Config configures proxy authentication adapters.
type Config struct {
	JWT          *JWTConfig
	Sessions     *SessionStore
	Introspector IntrospectorFunc
	NowFunc      func() time.Time
}

// Authenticator enforces mode-specific authentication and produces immutable Identity values.
type Authenticator struct {
	cfg Config
}

// New creates an Authenticator with safe defaults.
func New(cfg Config) *Authenticator {
	if cfg.Sessions == nil {
		cfg.Sessions = NewSessionStore()
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	return &Authenticator{cfg: cfg}
}

// Authenticate validates credentials per the route's authentication mode.
func (a *Authenticator) Authenticate(ctx context.Context, mode string, r *http.Request) (*Identity, error) {
	now := a.cfg.NowFunc()
	switch mode {
	case "none":
		return &Identity{Authenticated: false, Method: "none"}, nil
	case "jwt", "oidc":
		tok, ok := extractBearerToken(r)
		if !ok {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "missing bearer token")
		}
		return a.verifyJWT(tok, now)
	case "session":
		tok, ok := extractSessionToken(r)
		if !ok {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "missing session token")
		}
		rec, found := a.cfg.Sessions.Lookup(tok, now)
		if !found {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid or expired session")
		}
		id := rec.Identity
		id.Authenticated = true
		id.Method = "session"
		if id.ID == "" {
			id.ID = id.Subject
		}
		return &id, nil
	case "mtls":
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "verified client mTLS certificate required")
		}
		leaf := r.TLS.VerifiedChains[0][0]
		sub := strings.TrimSpace(leaf.Subject.CommonName)
		if sub == "" && len(leaf.DNSNames) > 0 {
			sub = leaf.DNSNames[0]
		}
		if sub == "" {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "client certificate missing subject identity")
		}
		tenant := ""
		if len(leaf.Subject.Organization) > 0 {
			tenant = leaf.Subject.Organization[0]
		}
		return &Identity{
			ID:            sub,
			Subject:       sub,
			Tenant:        tenant,
			Authenticated: true,
			Method:        "mtls",
		}, nil
	case "introspection":
		if a.cfg.Introspector == nil {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "token introspection backend unconfigured")
		}
		tok, ok := extractBearerToken(r)
		if !ok {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "missing bearer token")
		}
		id, err := a.cfg.Introspector(ctx, tok)
		if err != nil {
			return nil, err
		}
		if id == nil || !id.Authenticated {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "inactive or invalid token")
		}
		id.Method = "introspection"
		return id, nil
	default:
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, fmt.Sprintf("unsupported authentication mode %q", mode))
	}
}

func (a *Authenticator) verifyJWT(token string, now time.Time) (*Identity, error) {
	if a.cfg.JWT == nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT verification keys unconfigured")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "malformed JWT structure")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT header encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT header JSON")
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "unsecured JWT alg=none rejected")
	}
	if len(a.cfg.JWT.AllowedAlgs) > 0 && !a.cfg.JWT.AllowedAlgs[hdr.Alg] {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "disallowed JWT signing algorithm")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT signature encoding")
	}
	if err := verifyJWTSig(a.cfg.JWT, hdr.Alg, hdr.Kid, signingInput, sigBytes); err != nil {
		return nil, err
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT claims encoding")
	}
	var claims map[string]any
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT claims JSON")
	}
	skew := a.cfg.JWT.ClockSkew
	if skew <= 0 {
		skew = 5 * time.Second
	}
	exp, ok := numClaim(claims["exp"])
	if !ok || now.Unix()-int64(skew.Seconds()) >= exp {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT expired or missing exp claim")
	}
	if nbf, ok := numClaim(claims["nbf"]); ok && now.Unix()+int64(skew.Seconds()) < nbf {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT not yet valid")
	}
	if a.cfg.JWT.Issuer != "" && strClaim(claims["iss"]) != a.cfg.JWT.Issuer {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT issuer mismatch")
	}
	if a.cfg.JWT.Audience != "" && !audMatches(claims["aud"], a.cfg.JWT.Audience) {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT audience mismatch")
	}
	sub := strClaim(claims["sub"])
	if sub == "" {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT missing sub claim")
	}
	return &Identity{
		ID:            sub,
		Subject:       sub,
		Role:          strClaim(claims["role"]),
		Tenant:        strClaim(claims["tenant"]),
		Authenticated: true,
		Method:        "jwt",
		Claims:        claims,
		KeyID:         hdr.Kid,
	}, nil
}

func verifyJWTSig(cfg *JWTConfig, alg, kid string, input, sig []byte) error {
	switch alg {
	case "MLDSA65", "ml-dsa-65":
		pub, ok := cfg.MLDSA65Keys[kid]
		if !ok || !elcrypto.MLDSA65Verify(pub, input, sig) {
			return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT ML-DSA-65 signature")
		}
		return nil
	case "MLDSA87", "ml-dsa-87":
		pub, ok := cfg.MLDSA87Keys[kid]
		if !ok || !elcrypto.MLDSA87Verify(pub, input, sig) {
			return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT ML-DSA-87 signature")
		}
		return nil
	case "HS512":
		sec, ok := cfg.HMACSecrets[kid]
		if !ok || len(sec) == 0 {
			return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "unknown JWT HMAC key")
		}
		mac := hmac.New(sha512.New, sec)
		_, _ = mac.Write(input)
		if !hmac.Equal(sig, mac.Sum(nil)) {
			return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT HMAC-SHA512 signature")
		}
		return nil
	default:
		return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "unsupported or non-post-quantum JWT algorithm")
	}
}

func extractBearerToken(r *http.Request) (string, bool) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	return tok, tok != ""
}

func extractSessionToken(r *http.Request) (string, bool) {
	if tok, ok := extractBearerToken(r); ok {
		return tok, true
	}
	if h := strings.TrimSpace(r.Header.Get("X-Elenktis-Session")); h != "" {
		return h, true
	}
	if c, err := r.Cookie("elenktis_session"); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value), true
	}
	return "", false
}

func numClaim(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func strClaim(v any) string {
	s, _ := v.(string)
	return s
}

func audMatches(v any, target string) bool {
	switch a := v.(type) {
	case string:
		return a == target
	case []any:
		for _, item := range a {
			if s, ok := item.(string); ok && s == target {
				return true
			}
		}
	}
	return false
}
