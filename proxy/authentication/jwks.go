package authentication

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	elcrypto "elenktis/stdlib/crypto"
	"elenktis/stdlib/network"
)

const (
	defaultJWKSRefreshInterval = 5 * time.Minute
	defaultJWKSGracePeriod     = 15 * time.Minute
	maxJWKSBodyBytes           = 256 << 10
)

// JWKSConfig configures automatic JWKS fetching and overlap-window key rotation.
type JWKSConfig struct {
	URL             string
	RefreshInterval time.Duration
	GracePeriod     time.Duration
	AllowPrivateIPs bool
	Client          *http.Client
	NowFunc         func() time.Time
}

type jwksDoc struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	X   string `json:"x"`
	K   string `json:"k"`
}

type cachedKey struct {
	alg       string
	material  []byte
	retiredAt time.Time // zero while active in the latest fetched keyset
}

// JWKSCache fetches, caches, and rotates JWKS verification keys with an overlap grace period
// so in-flight tokens signed with a previous key continue verifying during zero-downtime rotation.
type JWKSCache struct {
	cfg    JWKSConfig
	mu     sync.RWMutex
	keys   map[string]cachedKey
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewJWKSCache constructs a JWKSCache using a hardened TLS 1.3 HTTP client when cfg.Client is nil.
func NewJWKSCache(cfg JWKSConfig) *JWKSCache {
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = defaultJWKSRefreshInterval
	}
	if cfg.GracePeriod <= 0 {
		cfg.GracePeriod = defaultJWKSGracePeriod
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	if cfg.Client == nil {
		netCfg := network.DefaultConfig()
		netCfg.AllowPrivateIPs = cfg.AllowPrivateIPs
		netCfg.DialTimeout = 3 * time.Second
		netCfg.RequestTimeout = 5 * time.Second
		cfg.Client = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
					return network.SafeDialContext(ctx, netw, addr, netCfg)
				},
				TLSClientConfig: network.NewTLSConfig().GoTLSConfig(),
			},
		}
	}
	return &JWKSCache{
		cfg:  cfg,
		keys: make(map[string]cachedKey),
	}
}

// Start runs an immediate initial refresh (best effort) and starts the periodic background loop.
func (c *JWKSCache) Start(ctx context.Context) {
	if c == nil || c.cfg.URL == "" {
		return
	}
	rctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	c.cancel = cancel
	c.mu.Unlock()
	_ = c.Refresh(rctx)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		t := time.NewTicker(c.cfg.RefreshInterval)
		defer t.Stop()
		for {
			select {
			case <-rctx.Done():
				return
			case <-t.C:
				if err := c.Refresh(rctx); err != nil {
					c.evictExpired(c.cfg.NowFunc())
				}
			}
		}
	}()
}

// Close stops background refreshes and waits for the refresh goroutine to exit.
func (c *JWKSCache) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	cancel := c.cancel
	c.cancel = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.wg.Wait()
}

// Refresh fetches the remote JWKS document and merges new keys while retaining retired keys
// during the configured GracePeriod.
func (c *JWKSCache) Refresh(ctx context.Context) error {
	if c == nil || strings.TrimSpace(c.cfg.URL) == "" {
		return fmt.Errorf("JWKS URL is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.cfg.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxJWKSBodyBytes {
		return fmt.Errorf("JWKS response exceeded %d bytes", maxJWKSBodyBytes)
	}
	return c.LoadJSON(body)
}

// LoadJSON parses a JWKS JSON payload and performs overlap-window key rotation.
func (c *JWKSCache) LoadJSON(raw []byte) error {
	if _, err := decodeStrictJSONObject(raw); err != nil {
		return fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	var doc jwksDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	now := c.cfg.NowFunc()
	seen := make(map[string]bool, len(doc.Keys))
	incoming := make(map[string]cachedKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.Kid == "" {
			continue
		}
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		alg, mat, ok := decodeJWKMaterial(entry)
		if !ok {
			continue
		}
		seen[entry.Kid] = true
		incoming[entry.Kid] = cachedKey{alg: alg, material: mat}
	}
	if len(incoming) == 0 {
		return fmt.Errorf("JWKS contained no usable signing keys")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	for kid, prev := range c.keys {
		if seen[kid] {
			continue
		}
		if prev.retiredAt.IsZero() {
			prev.retiredAt = now
			c.keys[kid] = prev
		} else if now.Sub(prev.retiredAt) > c.cfg.GracePeriod {
			delete(c.keys, kid)
		}
	}
	for kid, next := range incoming {
		c.keys[kid] = next
	}
	return nil
}

// Snapshot returns fresh copies of active and grace-period ML-DSA-65, ML-DSA-87, and HMAC key maps.
func (c *JWKSCache) Snapshot() (ml65, ml87, hmacKeys map[string][]byte) {
	ml65 = make(map[string][]byte)
	ml87 = make(map[string][]byte)
	hmacKeys = make(map[string][]byte)
	if c == nil {
		return
	}
	now := c.cfg.NowFunc()
	c.mu.RLock()
	defer c.mu.RUnlock()
	for kid, entry := range c.keys {
		if !entry.retiredAt.IsZero() && now.Sub(entry.retiredAt) > c.cfg.GracePeriod {
			continue
		}
		cp := append([]byte(nil), entry.material...)
		switch entry.alg {
		case "ML-DSA-65":
			ml65[kid] = cp
		case "ML-DSA-87":
			ml87[kid] = cp
		case "HS512":
			hmacKeys[kid] = cp
		}
	}
	return
}

func (c *JWKSCache) evictExpired(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for kid, prev := range c.keys {
		if !prev.retiredAt.IsZero() && now.Sub(prev.retiredAt) > c.cfg.GracePeriod {
			delete(c.keys, kid)
		}
	}
}

func decodeJWKMaterial(e jwkEntry) (string, []byte, bool) {
	kty := strings.ToUpper(strings.TrimSpace(e.Kty))
	switch strings.ToUpper(strings.TrimSpace(e.Alg)) {
	case "ML-DSA-65", "MLDSA65":
		if kty != "" && kty != "AKP" && kty != "OKP" && kty != "ML-DSA" {
			return "", nil, false
		}
		raw, err := decodeBase64URL(e.X)
		if err != nil || len(raw) != elcrypto.MLDSA65PublicKeySize {
			return "", nil, false
		}
		return "ML-DSA-65", raw, true
	case "ML-DSA-87", "MLDSA87":
		if kty != "" && kty != "AKP" && kty != "OKP" && kty != "ML-DSA" {
			return "", nil, false
		}
		raw, err := decodeBase64URL(e.X)
		if err != nil || len(raw) != elcrypto.MLDSA87PublicKeySize {
			return "", nil, false
		}
		return "ML-DSA-87", raw, true
	case "HS512":
		if kty != "" && kty != "OCT" {
			return "", nil, false
		}
		raw, err := decodeBase64URL(e.K)
		if err != nil || len(raw) < 32 {
			return "", nil, false
		}
		return "HS512", raw, true
	default:
		return "", nil, false
	}
}

func decodeBase64URL(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty key material")
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}
