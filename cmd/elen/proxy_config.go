package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/lifecycle"
	"elenktis/proxy/signatures"
	elcrypto "elenktis/stdlib/crypto"
)

type popKeyJSON struct {
	Alg        string `json:"alg"`
	MLDSA65Pub string `json:"mldsa65_pub,omitempty"`
	MLDSA87Pub string `json:"mldsa87_pub,omitempty"`
	HMACSecret string `json:"hmac_secret,omitempty"`
}

type jwtConfigJSON struct {
	AllowedAlgs []string          `json:"allowed_algs"`
	Issuer      string            `json:"issuer"`
	Audience    string            `json:"audience"`
	ClockSkew   string            `json:"clock_skew,omitempty"`
	MLDSA65Keys map[string]string `json:"mldsa65_keys,omitempty"`
	MLDSA87Keys map[string]string `json:"mldsa87_keys,omitempty"`
	HMACSecrets map[string]string `json:"hmac_secrets,omitempty"`
}

type remoteAdapterJSON struct {
	Endpoint string `json:"endpoint"`
	Token    string `json:"token,omitempty"`
}

type adminPrincipalJSON struct {
	ID          string   `json:"id"`
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
}

type proxyRuntimeConfig struct {
	TrustedProxies         []string                      `json:"trusted_proxies,omitempty"`
	AllowedOrigins         []string                      `json:"allowed_origins,omitempty"`
	AdminTLSCert           string                        `json:"admin_tls_cert,omitempty"`
	AdminTLSKey            string                        `json:"admin_tls_key,omitempty"`
	AdminClientCA          string                        `json:"admin_client_ca,omitempty"`
	AdminPrincipals        map[string]adminPrincipalJSON `json:"admin_principals,omitempty"`
	RedisURL               string                        `json:"redis_url,omitempty"`
	ReplayURL              string                        `json:"replay_url,omitempty"`
	ReplayToken            string                        `json:"replay_token,omitempty"`
	RateLimitURL           string                        `json:"ratelimit_url,omitempty"`
	RateLimitToken         string                        `json:"ratelimit_token,omitempty"`
	RateLimitFailOpen      bool                          `json:"ratelimit_fail_open,omitempty"`
	SessionURL             string                        `json:"session_url,omitempty"`
	SessionToken           string                        `json:"session_token,omitempty"`
	OTLPEndpoint           string                        `json:"otlp_endpoint,omitempty"`
	PublisherPublicKeyB64  string                        `json:"publisher_public_key_b64,omitempty"`
	SubjectSalt            string                        `json:"subject_salt,omitempty"`
	DrainTimeout           string                        `json:"drain_timeout,omitempty"`
	CircuitBreakerFailures int                           `json:"circuit_breaker_failures,omitempty"`
	CircuitBreakerCooldown string                        `json:"circuit_breaker_cooldown,omitempty"`
	JWT                    *jwtConfigJSON                `json:"jwt,omitempty"`
	JWKSURL                string                        `json:"jwks_url,omitempty"`
	JWKSRefresh            string                        `json:"jwks_refresh,omitempty"`
	PoPKeys                map[string]popKeyJSON         `json:"pop_keys,omitempty"`
	Introspection          *remoteAdapterJSON            `json:"introspection,omitempty"`
	ResourceLoader         *remoteAdapterJSON            `json:"resource_loader,omitempty"`
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("path is not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds limit %d", info.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds limit %d bytes", maxBytes)
	}
	return data, nil
}

func loadProxyRuntimeConfig(path string) (*proxyRuntimeConfig, error) {
	if strings.TrimSpace(path) == "" {
		return &proxyRuntimeConfig{}, nil
	}
	raw, err := readBoundedRegularFile(path, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read proxy runtime config: %w", err)
	}
	var cfg proxyRuntimeConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse proxy runtime config: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("parse proxy runtime config: trailing content")
	}
	return &cfg, nil
}

func buildTLSServerConfig(certPath, keyPath, label string) (*tls.Config, error) {
	return buildTLSServerConfigWithClientCA(certPath, keyPath, "", label)
}

func buildTLSServerConfigWithClientCA(certPath, keyPath, clientCAPath, label string) (*tls.Config, error) {
	if certPath == "" && keyPath == "" {
		if clientCAPath != "" {
			return nil, fmt.Errorf("%s cert and key are required when client CA is configured", label)
		}
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("%s cert and key must be provided together", label)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed loading %s TLS certificate: %w", label, err)
	}
	tlsCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
	}
	if strings.TrimSpace(clientCAPath) != "" {
		pemBytes, err := readBoundedRegularFile(clientCAPath, 2<<20)
		if err != nil {
			return nil, fmt.Errorf("failed reading %s client CA bundle: %w", label, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM certificates in %s client CA bundle", label)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

func buildAdminAuthFromConfig(cfg *proxyRuntimeConfig, cliToken string) lifecycle.AdminAuthenticator {
	principals := make(map[string]lifecycle.AdminIdentity)
	if cfg != nil {
		for tok, p := range cfg.AdminPrincipals {
			if strings.TrimSpace(tok) == "" {
				continue
			}
			perms := make(map[string]bool, len(p.Permissions))
			for _, perm := range p.Permissions {
				perms[perm] = true
			}
			role := p.Role
			if role == "" {
				role = "admin"
			}
			id := p.ID
			if id == "" {
				id = "admin"
			}
			principals[tok] = lifecycle.AdminIdentity{ID: id, Role: role, Permissions: perms}
		}
	}
	if strings.TrimSpace(cliToken) != "" {
		principals[cliToken] = lifecycle.AdminIdentity{
			ID:   "cli-admin",
			Role: "admin",
			Permissions: map[string]bool{
				"policy:read":     true,
				"policy:activate": true,
				"policy:rollback": true,
			},
		}
	}
	if len(principals) == 0 {
		return nil
	}
	return lifecycle.TokenAdminConfig{Principals: principals}
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateEndpointURL(rawURL string, devHTTP bool, label string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid %s URL %q", label, rawURL)
	}
	if u.Scheme != "https" && (!devHTTP || u.Scheme != "http") {
		return fmt.Errorf("%s URL %q must use https:// (or --dev-http for http://)", label, rawURL)
	}
	return nil
}

func buildAuthenticatorFromConfig(cfg *proxyRuntimeConfig, sessions *authentication.SessionStore, devHTTP, allowPriv bool) (*authentication.Authenticator, error) {
	return buildAuthenticatorFromConfigWithJWKS(cfg, sessions, nil, devHTTP, allowPriv)
}

func buildAuthenticatorFromConfigWithJWKS(cfg *proxyRuntimeConfig, sessions *authentication.SessionStore, jwks *authentication.JWKSCache, devHTTP, allowPriv bool) (*authentication.Authenticator, error) {
	authCfg := authentication.Config{Sessions: sessions, JWKS: jwks}
	if cfg != nil {
		authCfg.AllowedOrigins = cfg.AllowedOrigins
	}
	if cfg != nil && cfg.JWT != nil {
		j := cfg.JWT
		jwtCfg := &authentication.JWTConfig{
			AllowedAlgs: make(map[string]bool, len(j.AllowedAlgs)),
			Issuer:      j.Issuer,
			Audience:    j.Audience,
			MLDSA65Keys: make(map[string][]byte, len(j.MLDSA65Keys)),
			MLDSA87Keys: make(map[string][]byte, len(j.MLDSA87Keys)),
			HMACSecrets: make(map[string][]byte, len(j.HMACSecrets)),
		}
		for _, a := range j.AllowedAlgs {
			jwtCfg.AllowedAlgs[a] = true
		}
		if j.ClockSkew != "" {
			d, err := time.ParseDuration(j.ClockSkew)
			if err != nil || d < 0 {
				return nil, fmt.Errorf("invalid jwt.clock_skew %q", j.ClockSkew)
			}
			jwtCfg.ClockSkew = d
			jwtCfg.HasClockSkew = true
		}
		for kid, b64 := range j.MLDSA65Keys {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil || len(b) != elcrypto.MLDSA65PublicKeySize {
				return nil, fmt.Errorf("invalid jwt mldsa65 key for %q", kid)
			}
			jwtCfg.MLDSA65Keys[kid] = b
		}
		for kid, b64 := range j.MLDSA87Keys {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil || len(b) != elcrypto.MLDSA87PublicKeySize {
				return nil, fmt.Errorf("invalid jwt mldsa87 key for %q", kid)
			}
			jwtCfg.MLDSA87Keys[kid] = b
		}
		for kid, b64 := range j.HMACSecrets {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil || len(b) < 32 {
				return nil, fmt.Errorf("invalid jwt hmac secret for %q (minimum 32 bytes)", kid)
			}
			jwtCfg.HMACSecrets[kid] = b
		}
		authCfg.JWT = jwtCfg
	}
	if cfg != nil && cfg.Introspection != nil && strings.TrimSpace(cfg.Introspection.Endpoint) != "" {
		if err := validateEndpointURL(cfg.Introspection.Endpoint, devHTTP, "introspection"); err != nil {
			return nil, err
		}
		var cbCooldown time.Duration
		if cfg.CircuitBreakerCooldown != "" {
			var err error
			cbCooldown, err = time.ParseDuration(cfg.CircuitBreakerCooldown)
			if err != nil || cbCooldown < 0 {
				return nil, fmt.Errorf("invalid circuit_breaker_cooldown %q", cfg.CircuitBreakerCooldown)
			}
		}
		authCfg.Introspector = newRemoteIntrospectorWithOptions(
			cfg.Introspection.Endpoint,
			cfg.Introspection.Token,
			allowPriv,
			cfg.CircuitBreakerFailures,
			cbCooldown,
			5*time.Second,
		)
	}
	return authentication.New(authCfg), nil
}

func buildSignatureVerifierFromConfig(cfg *proxyRuntimeConfig) (*signatures.Verifier, error) {
	if cfg == nil || len(cfg.PoPKeys) == 0 {
		return signatures.NewVerifier(nil, nil), nil
	}
	keys := make(map[string]authentication.KeyMaterial, len(cfg.PoPKeys))
	for kid, k := range cfg.PoPKeys {
		km := authentication.KeyMaterial{KeyID: kid, Alg: k.Alg}
		if k.MLDSA65Pub != "" {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.MLDSA65Pub))
			if err != nil || len(b) != elcrypto.MLDSA65PublicKeySize {
				return nil, fmt.Errorf("invalid pop mldsa65 key %q", kid)
			}
			km.MLDSA65Pub = b
		}
		if k.MLDSA87Pub != "" {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.MLDSA87Pub))
			if err != nil || len(b) != elcrypto.MLDSA87PublicKeySize {
				return nil, fmt.Errorf("invalid pop mldsa87 key %q", kid)
			}
			km.MLDSA87Pub = b
		}
		if k.HMACSecret != "" {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k.HMACSecret))
			if err != nil || len(b) < 32 {
				return nil, fmt.Errorf("invalid pop hmac secret %q (minimum 32 bytes)", kid)
			}
			km.HMACSecret = b
		}
		keys[kid] = km
	}
	return signatures.NewVerifier(func(keyID string, id *authentication.Identity) (*authentication.KeyMaterial, error) {
		if id != nil && (len(id.SigningKey.MLDSA65Pub) > 0 || len(id.SigningKey.MLDSA87Pub) > 0 || len(id.SigningKey.HMACSecret) > 0) {
			if id.SigningKey.KeyID != "" && id.SigningKey.KeyID == keyID {
				km := id.SigningKey
				return &km, nil
			}
		}
		km, ok := keys[keyID]
		if !ok {
			return nil, stderrors.New("unknown PoP signing key")
		}
		return &km, nil
	}, nil), nil
}
