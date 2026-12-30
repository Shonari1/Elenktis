package authentication

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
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

// JWTConfig configures post-quantum asymmetric/HMAC JWT validation with an explicit algorithm allowlist.
type JWTConfig struct {
	AllowedAlgs  map[string]bool
	Issuer       string
	Audience     string
	ClockSkew    time.Duration
	HasClockSkew bool
	MLDSA65Keys  map[string][]byte
	MLDSA87Keys  map[string][]byte
	HMACSecrets  map[string][]byte
}

// IntrospectorFunc verifies opaque bearer tokens against an authority.
type IntrospectorFunc func(ctx context.Context, token string) (*Identity, error)

// Config configures proxy authentication adapters.
type Config struct {
	JWT            *JWTConfig
	JWKS           *JWKSCache
	Sessions       *SessionStore
	Introspector   IntrospectorFunc
	AllowedOrigins []string
	RevokedChecker func(ctx context.Context, serialHex string) bool
	NowFunc        func() time.Time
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
		tok, fromCookie, ok := extractSessionTokenWithSource(r)
		if !ok {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "missing session token")
		}
		if fromCookie && isStateChangingMethod(r.Method) {
			if err := verifyCookieOrigin(r, a.cfg.AllowedOrigins); err != nil {
				return nil, err
			}
		}
		rec, found, err := a.cfg.Sessions.LookupContext(ctx, tok, now)
		if err != nil {
			return nil, err
		}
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
		if a.cfg.RevokedChecker != nil && leaf.SerialNumber != nil {
			serialHex := strings.ToLower(hex.EncodeToString(leaf.SerialNumber.Bytes()))
			if a.cfg.RevokedChecker(ctx, serialHex) {
				return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "client mTLS certificate revoked")
			}
		}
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
	if a.cfg.JWT == nil && a.cfg.JWKS == nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT verification keys unconfigured")
	}
	jwtCfg := a.cfg.JWT
	if jwtCfg == nil {
		jwtCfg = &JWTConfig{}
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "malformed JWT structure")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT header encoding")
	}
	hdrMap, err := decodeStrictJSONObject(hdrBytes)
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT header JSON")
	}
	var hdr struct {
		Alg string
		Kid string
	}
	if s, ok := hdrMap["alg"].(string); ok {
		hdr.Alg = s
	}
	if s, ok := hdrMap["kid"].(string); ok {
		hdr.Kid = s
	}
	if hdr.Alg == "" || hdr.Alg != strings.TrimSpace(hdr.Alg) || strings.EqualFold(hdr.Alg, "none") {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "unsecured or malformed JWT alg rejected")
	}
	if len(jwtCfg.AllowedAlgs) == 0 || !jwtCfg.AllowedAlgs[hdr.Alg] {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "disallowed JWT signing algorithm")
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT signature encoding")
	}
	effective := jwtCfg
	if a.cfg.JWKS != nil {
		effective = mergeJWTKeys(jwtCfg, a.cfg.JWKS)
	}
	if err := verifyJWTSig(effective, hdr.Alg, hdr.Kid, signingInput, sigBytes); err != nil {
		return nil, err
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT claims encoding")
	}
	claims, err := decodeStrictJSONObject(claimBytes)
	if err != nil {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT claims JSON")
	}
	skew := jwtCfg.ClockSkew
	if !jwtCfg.HasClockSkew && skew <= 0 {
		skew = 5 * time.Second
	} else if skew < 0 {
		skew = 0
	}
	exp, ok := numClaim(claims["exp"])
	if !ok || now.Unix()-int64(skew.Seconds()) >= exp {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT expired or missing exp claim")
	}
	if nbf, ok := numClaim(claims["nbf"]); ok && now.Unix()+int64(skew.Seconds()) < nbf {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT not yet valid")
	}
	if jwtCfg.Issuer != "" && strClaim(claims["iss"]) != jwtCfg.Issuer {
		return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "JWT issuer mismatch")
	}
	if jwtCfg.Audience != "" && !audMatches(claims["aud"], jwtCfg.Audience) {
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

func mergeJWTKeys(base *JWTConfig, jwks *JWKSCache) *JWTConfig {
	ml65, ml87, hm := jwks.Snapshot()
	cp := *base
	cp.MLDSA65Keys = mergeKeyMap(base.MLDSA65Keys, ml65)
	cp.MLDSA87Keys = mergeKeyMap(base.MLDSA87Keys, ml87)
	cp.HMACSecrets = mergeKeyMap(base.HMACSecrets, hm)
	return &cp
}

func mergeKeyMap(static, dynamic map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(static)+len(dynamic))
	for k, v := range dynamic {
		out[k] = v
	}
	for k, v := range static {
		out[k] = v
	}
	return out
}

func verifyJWTSig(cfg *JWTConfig, alg, kid string, input, sig []byte) error {
	switch strings.ToUpper(strings.TrimSpace(alg)) {
	case "MLDSA65", "ML-DSA-65":
		pub, ok := cfg.MLDSA65Keys[kid]
		if !ok || !elcrypto.MLDSA65Verify(pub, input, sig) {
			return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "invalid JWT ML-DSA-65 signature")
		}
		return nil
	case "MLDSA87", "ML-DSA-87":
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
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 {
		return "", false
	}
	auth := strings.TrimSpace(vals[0])
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	return tok, tok != ""
}

func extractSessionTokenWithSource(r *http.Request) (string, bool, bool) {
	if len(r.Header.Values("Authorization")) > 1 || len(r.Header.Values("X-Elenktis-Session")) > 1 {
		return "", false, false
	}
	if tok, ok := extractBearerToken(r); ok {
		return tok, false, true
	}
	if h := strings.TrimSpace(r.Header.Get("X-Elenktis-Session")); h != "" {
		return h, false, true
	}
	var sessionVal string
	sessionCount := 0
	for _, c := range r.Cookies() {
		if c.Name == "elenktis_session" {
			sessionCount++
			sessionVal = strings.TrimSpace(c.Value)
		}
	}
	if sessionCount == 1 && sessionVal != "" {
		return sessionVal, true, true
	}
	return "", false, false
}

func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	v, err := decodeStrictJSONVal(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON content")
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func decodeStrictJSONVal(dec *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, fmt.Errorf("JSON nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected string key")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			val, err := decodeStrictJSONVal(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			val, err := decodeStrictJSONVal(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func isStateChangingMethod(m string) bool {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

func verifyCookieOrigin(r *http.Request, allowedOrigins []string) error {
	rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
	if rawOrigin == "" {
		rawOrigin = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if rawOrigin == "" || strings.EqualFold(rawOrigin, "null") {
		return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "cookie-authenticated mutation requires matching Origin")
	}
	u, err := url.Parse(rawOrigin)
	if err != nil || u.Host == "" {
		return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "malformed Origin for cookie session")
	}
	reqScheme := "http"
	if r.TLS != nil {
		reqScheme = "https"
	}
	if strings.EqualFold(u.Scheme, reqScheme) && strings.EqualFold(u.Host, r.Host) {
		return nil
	}
	for _, allowed := range allowedOrigins {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(allowed), "/"), u.Scheme+"://"+u.Host) {
			return nil
		}
	}
	return errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "cross-origin cookie mutation rejected")
}

func numClaim(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	// 2^63 is exact in float64; reject values outside signed int64 range.
	if f < -9223372036854775808.0 || f >= 9223372036854775808.0 {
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
