package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"elenktis/proxy/authentication"
	"elenktis/proxy/blueprint"
	"elenktis/proxy/signatures"
	"elenktis/runtime/errors"
	elcrypto "elenktis/stdlib/crypto"
	"elenktis/stdlib/network"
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

type proxyRuntimeConfig struct {
	TrustedProxies         []string              `json:"trusted_proxies,omitempty"`
	AdminTLSCert           string                `json:"admin_tls_cert,omitempty"`
	AdminTLSKey            string                `json:"admin_tls_key,omitempty"`
	ReplayURL              string                `json:"replay_url,omitempty"`
	ReplayToken            string                `json:"replay_token,omitempty"`
	PublisherPublicKeyB64  string                `json:"publisher_public_key_b64,omitempty"`
	SubjectSalt            string                `json:"subject_salt,omitempty"`
	DrainTimeout           string                `json:"drain_timeout,omitempty"`
	CircuitBreakerFailures int                   `json:"circuit_breaker_failures,omitempty"`
	CircuitBreakerCooldown string                `json:"circuit_breaker_cooldown,omitempty"`
	JWT                    *jwtConfigJSON        `json:"jwt,omitempty"`
	PoPKeys                map[string]popKeyJSON `json:"pop_keys,omitempty"`
	Introspection          *remoteAdapterJSON    `json:"introspection,omitempty"`
	ResourceLoader         *remoteAdapterJSON    `json:"resource_loader,omitempty"`
}

func loadProxyRuntimeConfig(path string) (*proxyRuntimeConfig, error) {
	if strings.TrimSpace(path) == "" {
		return &proxyRuntimeConfig{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read proxy runtime config: %w", err)
	}
	var cfg proxyRuntimeConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse proxy runtime config: %w", err)
	}
	return &cfg, nil
}

func buildTLSServerConfig(certPath, keyPath, label string) (*tls.Config, error) {
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, fmt.Errorf("%s cert and key must be provided together", label)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed loading %s TLS certificate: %w", label, err)
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		Certificates:     []tls.Certificate{cert},
	}, nil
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

func buildAuthenticatorFromConfig(cfg *proxyRuntimeConfig, devHTTP, allowPriv bool) (*authentication.Authenticator, error) {
	var authCfg authentication.Config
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
			if err != nil {
				return nil, fmt.Errorf("invalid jwt.clock_skew %q: %w", j.ClockSkew, err)
			}
			jwtCfg.ClockSkew = d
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
		authCfg.Introspector = newRemoteIntrospector(cfg.Introspection.Endpoint, cfg.Introspection.Token, allowPriv)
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
			if id.SigningKey.KeyID == "" || id.SigningKey.KeyID == keyID {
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

func buildSafeHTTPClient(allowPriv bool) *http.Client {
	netCfg := network.DefaultConfig()
	netCfg.AllowPrivateIPs = allowPriv
	netCfg.DialTimeout = 2 * time.Second
	netCfg.RequestTimeout = 3 * time.Second
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				return network.SafeDialContext(ctx, netw, addr, netCfg)
			},
			TLSClientConfig:     network.NewTLSConfig().GoTLSConfig(),
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     60 * time.Second,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newRemoteIntrospector(endpoint, token string, allowPriv bool) authentication.IntrospectorFunc {
	cli := buildSafeHTTPClient(allowPriv)
	ep := strings.TrimRight(endpoint, "/")
	return func(ctx context.Context, tok string) (*authentication.Identity, error) {
		payload, _ := json.Marshal(map[string]string{"token": tok})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(payload))
		if err != nil {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection request error")
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cli.Do(req)
		if err != nil {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection backend unavailable").WithCause(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "token introspection denied")
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
		if err != nil {
			return nil, errors.New(errors.CodeServiceUnavail, errors.StatusUnavailable, "introspection response read error")
		}
		var out struct {
			Active  bool           `json:"active"`
			Subject string         `json:"sub"`
			Role    string         `json:"role"`
			Tenant  string         `json:"tenant"`
			Scopes  []string       `json:"scopes"`
			Claims  map[string]any `json:"claims"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || !out.Active || out.Subject == "" {
			return nil, errors.New(errors.CodeAuthFailed, errors.StatusAuthOrSigFailure, "inactive or malformed introspection response")
		}
		return &authentication.Identity{
			ID:            out.Subject,
			Subject:       out.Subject,
			Role:          out.Role,
			Tenant:        out.Tenant,
			Authenticated: true,
			Scopes:        out.Scopes,
			Claims:        out.Claims,
		}, nil
	}
}

type httpResourceLoader struct {
	endpoint string
	token    string
	client   *http.Client
}

func (l *httpResourceLoader) LoadResource(ctx context.Context, route *blueprint.CompiledRoute, id *authentication.Identity, params map[string]string) (map[string]any, error) {
	bodyMap := map[string]any{
		"route_id": route.Request.ID,
		"params":   params,
	}
	if id != nil {
		bodyMap["subject"] = id.Subject
		bodyMap["tenant"] = id.Tenant
	}
	rawReq, _ := json.Marshal(bodyMap)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(l.endpoint, "/"), bytes.NewReader(rawReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if l.token != "" {
		req.Header.Set("Authorization", "Bearer "+l.token)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resource loader returned %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
	if err != nil {
		return nil, err
	}
	var attrs map[string]any
	if err := json.Unmarshal(raw, &attrs); err != nil {
		return nil, err
	}
	return attrs, nil
}
