package network

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"

	"elenktis/runtime/errors"
)

// TLSConfig encapsulates post-quantum TLS 1.3 (X25519MLKEM768) configuration with verification enabled.
type TLSConfig struct {
	ServerName       string
	MinVersion       uint16
	RootCAs          *x509.CertPool
	CurvePreferences []tls.CurveID
	ClientCerts      []tls.Certificate
	PinnedSPKISHA256 [][]byte
}

// NewTLSConfig creates a quantum-safe TLS configuration enforcing TLS 1.3 and X25519MLKEM768 key exchange.
func NewTLSConfig() *TLSConfig {
	return &TLSConfig{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// AddRootCAPEM appends trusted PEM-encoded CA certificates cleanly.
func (c *TLSConfig) AddRootCAPEM(pemBytes []byte) error {
	if c == nil {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "nil TLSConfig")
	}
	if c.RootCAs == nil {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		c.RootCAs = pool
	}
	if !c.RootCAs.AppendCertsFromPEM(pemBytes) {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "failed to parse PEM root CA certificate")
	}
	return nil
}

// AddRootCert appends a parsed X.509 certificate (useful for programmatic test roots).
func (c *TLSConfig) AddRootCert(cert *x509.Certificate) {
	if c == nil || cert == nil {
		return
	}
	if c.RootCAs == nil {
		c.RootCAs = x509.NewCertPool()
	}
	c.RootCAs.AddCert(cert)
}

// LoadClientCertPEM loads an mTLS client certificate and private key pair from PEM bytes.
func (c *TLSConfig) LoadClientCertPEM(certPEM, keyPEM []byte) error {
	if c == nil {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "nil TLSConfig")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "failed to parse client TLS certificate/key pair").WithCause(err)
	}
	c.ClientCerts = append(c.ClientCerts, pair)
	return nil
}

// AddPinnedSPKISHA256 registers a hex- or base64-encoded SHA-256 hash of a server certificate's
// DER-encoded SubjectPublicKeyInfo. Standard X.509 chain verification remains enforced.
func (c *TLSConfig) AddPinnedSPKISHA256(pin string) error {
	if c == nil {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "nil TLSConfig")
	}
	clean := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(pin, "sha256/"), "sha256:"))
	var sum []byte
	if len(clean) == 64 {
		if b, err := hex.DecodeString(clean); err == nil {
			sum = b
		}
	}
	if sum == nil {
		if b, err := base64.StdEncoding.DecodeString(clean); err == nil && len(b) == sha256.Size {
			sum = b
		}
	}
	if len(sum) != sha256.Size {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid SPKI SHA-256 pin (expected 32-byte hex or base64)")
	}
	c.PinnedSPKISHA256 = append(c.PinnedSPKISHA256, sum)
	return nil
}

// EnablePQCurvePreferences sets X25519MLKEM768 as the default post-quantum key exchange curve.
func (c *TLSConfig) EnablePQCurvePreferences() {
	if c != nil {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
}

// SetServerName configures SNI verification hostname cleanly.
func (c *TLSConfig) SetServerName(name string) {
	if c != nil {
		c.ServerName = name
	}
}

// SetMinTLS13 ensures minimum TLS 1.3 protocol version cleanly.
func (c *TLSConfig) SetMinTLS13() {
	if c != nil {
		c.MinVersion = tls.VersionTLS13
	}
}

// GoTLSConfig builds the hardened standard library *tls.Config enforcing TLS 1.3 + X25519MLKEM768.
func (c *TLSConfig) GoTLSConfig() *tls.Config {
	minV := uint16(tls.VersionTLS13)
	curves := []tls.CurveID{tls.X25519MLKEM768}
	var serverName string
	var roots *x509.CertPool
	var clientCerts []tls.Certificate
	var pins [][]byte
	if c != nil {
		if c.MinVersion > tls.VersionTLS13 {
			minV = c.MinVersion
		}
		if len(c.CurvePreferences) > 0 {
			curves = c.CurvePreferences
		}
		serverName = c.ServerName
		roots = c.RootCAs
		clientCerts = append([]tls.Certificate(nil), c.ClientCerts...)
		for _, p := range c.PinnedSPKISHA256 {
			cp := make([]byte, len(p))
			copy(cp, p)
			pins = append(pins, cp)
		}
	}
	cfg := &tls.Config{
		MinVersion:         minV,
		CurvePreferences:   curves,
		ServerName:         serverName,
		RootCAs:            roots,
		Certificates:       clientCerts,
		InsecureSkipVerify: false,
	}
	if len(pins) > 0 {
		cfg.VerifyPeerCertificate = func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
			for _, chain := range verifiedChains {
				for _, cert := range chain {
					sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					for _, pin := range pins {
						if subtle.ConstantTimeCompare(sum[:], pin) == 1 {
							return nil
						}
					}
				}
			}
			return errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "TLS certificate SPKI pin mismatch")
		}
	}
	return cfg
}
