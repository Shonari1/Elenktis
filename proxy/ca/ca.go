// Package ca provides a zero-dependency ephemeral mTLS Certificate Authority
// with short-lived leaf certificates, rotation helpers, and CRL revocation.
package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"elenktis/internal/redisclient"
)

// IssuedCert holds a newly minted short-lived leaf certificate and private key in PEM format.
type IssuedCert struct {
	SerialHex string    `json:"serial_hex"`
	Subject   string    `json:"subject"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	CertPEM   []byte    `json:"cert_pem"`
	KeyPEM    []byte    `json:"key_pem"`
}

// Authority manages an ephemeral root CA keypair and thread-safe serial revocation list.
type Authority struct {
	mu      sync.RWMutex
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	rootPEM []byte
	revoked map[string]time.Time
	redis   *redisclient.Client
	prefix  string
}

// New creates a fresh self-signed P-384 ephemeral root CA valid for ttl.
func New(commonName string, ttl time.Duration) (*Authority, error) {
	if commonName == "" {
		commonName = "elenktis-ephemeral-ca"
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{
		root:    cert,
		rootKey: key,
		rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		revoked: make(map[string]time.Time),
		prefix:  "elenktis:ca:revoked:",
	}, nil
}

// AttachRedis replicates certificate revocations across cluster nodes.
func (a *Authority) AttachRedis(client *redisclient.Client, keyPrefix string) {
	a.mu.Lock()
	a.redis = client
	if keyPrefix != "" {
		a.prefix = keyPrefix
	}
	a.mu.Unlock()
}

// RootPEM returns the PEM-encoded CA trust anchor certificate.
func (a *Authority) RootPEM() []byte {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]byte(nil), a.rootPEM...)
}

// RootKeyPEM returns the PEM-encoded CA private key for persisted `elen ca init` / `elen ca issue`.
func (a *Authority) RootKeyPEM() ([]byte, error) {
	a.mu.RLock()
	key := a.rootKey
	a.mu.RUnlock()
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

// Load reconstructs an Authority from PEM-encoded root certificate and EC private key bytes.
func Load(certPEM, keyPEM []byte) (*Authority, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid CA certificate PEM")
	}
	root, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, fmt.Errorf("invalid CA private key PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	if !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("loaded certificate is not a signing CA")
	}
	now := time.Now().UTC()
	if now.Before(root.NotBefore) || now.After(root.NotAfter) {
		return nil, fmt.Errorf("CA certificate is expired or not yet valid")
	}
	pub, ok := root.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("CA private key does not match certificate public key")
	}
	return &Authority{
		root:    root,
		rootKey: key,
		rootPEM: append([]byte(nil), certPEM...),
		revoked: make(map[string]time.Time),
		prefix:  "elenktis:ca:revoked:",
	}, nil
}

// IssueLeaf mints a short-lived mTLS client/server certificate (clamped between 1m and 24h).
func (a *Authority) IssueLeaf(subject string, dnsNames []string, ttl time.Duration) (*IssuedCert, error) {
	if strings.TrimSpace(subject) == "" {
		return nil, fmt.Errorf("certificate subject required")
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: subject},
		DNSNames:     dnsNames,
		NotBefore:    now.Add(-30 * time.Second),
		NotAfter:     now.Add(ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	a.mu.RLock()
	root, rKey := a.root, a.rootKey
	a.mu.RUnlock()
	der, err := x509.CreateCertificate(rand.Reader, tpl, root, &key.PublicKey, rKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &IssuedCert{
		SerialHex: strings.ToLower(hex.EncodeToString(serial.Bytes())),
		Subject:   subject,
		NotBefore: tpl.NotBefore,
		NotAfter:  tpl.NotAfter,
		CertPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:    pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// NeedsRotation returns true when a certificate has consumed >= 75% of its lifetime.
func NeedsRotation(notBefore, notAfter, now time.Time) bool {
	total := notAfter.Sub(notBefore)
	if total <= 0 {
		return true
	}
	return now.Sub(notBefore) >= (total*3)/4
}

// Revoke adds a certificate serial (hex) to the revocation list and optional Redis cluster store.
func (a *Authority) Revoke(ctx context.Context, serialHex string) error {
	return a.RevokeWithTTL(ctx, serialHex, 24*time.Hour)
}

// RevokeWithTTL revokes serialHex with an explicit Redis expiration TTL.
func (a *Authority) RevokeWithTTL(ctx context.Context, serialHex string, ttl time.Duration) error {
	s := strings.ToLower(strings.TrimSpace(serialHex))
	if s == "" {
		return fmt.Errorf("serial required")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return fmt.Errorf("serial must be valid hex")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	a.mu.Lock()
	if len(a.revoked) > 1024 {
		for k, v := range a.revoked {
			if !v.After(now) {
				delete(a.revoked, k)
			}
		}
	}
	a.revoked[s] = exp
	rc := a.redis
	pref := a.prefix
	a.mu.Unlock()
	if rc != nil {
		return rc.SetMillis(ctx, pref+s, now.Format(time.RFC3339), ttl)
	}
	return nil
}

// IsRevoked reports whether serialHex has been revoked locally or in Redis.
// Fails closed (returns true) when Redis is configured and returns a non-ErrNil error.
func (a *Authority) IsRevoked(ctx context.Context, serialHex string) bool {
	s := strings.ToLower(strings.TrimSpace(serialHex))
	now := time.Now().UTC()
	a.mu.RLock()
	exp, found := a.revoked[s]
	rc := a.redis
	pref := a.prefix
	a.mu.RUnlock()
	if found && exp.After(now) {
		return true
	}
	if rc != nil {
		_, err := rc.Get(ctx, pref+s)
		if err == nil {
			return true
		}
		if !errors.Is(err, redisclient.ErrNil) {
			return true
		}
	}
	return false
}

// RevokedCount returns the number of locally cached non-expired revoked serials.
func (a *Authority) RevokedCount() int {
	if a == nil {
		return 0
	}
	now := time.Now().UTC()
	a.mu.RLock()
	defer a.mu.RUnlock()
	n := 0
	for _, exp := range a.revoked {
		if exp.After(now) {
			n++
		}
	}
	return n
}

// RevokedSerials returns a sorted snapshot of non-expired revoked certificate serials.
func (a *Authority) RevokedSerials() []string {
	if a == nil {
		return nil
	}
	now := time.Now().UTC()
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]string, 0, len(a.revoked))
	for s, exp := range a.revoked {
		if exp.After(now) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// CRLHandler exposes a read-only bounded JSON revocation list at /ca/crl.
func (a *Authority) CRLHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit := 10000
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 && n < limit {
				limit = n
			}
		}
		serials := a.RevokedSerials()
		truncated := false
		if len(serials) > limit {
			serials = serials[:limit]
			truncated = true
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"revoked_serials": serials,
			"truncated":       truncated,
		})
	})
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
