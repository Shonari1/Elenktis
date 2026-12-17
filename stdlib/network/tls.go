package network

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"

	"elenktis/runtime/errors"
)

// TLSConfig encapsulates post-quantum TLS 1.3 (X25519MLKEM768) configuration with verification enabled.
type TLSConfig struct {
	ServerName       string
	MinVersion       uint16
	RootCAs          *x509.CertPool
	CurvePreferences []tls.CurveID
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
	if c != nil {
		if c.MinVersion > tls.VersionTLS13 {
			minV = c.MinVersion
		}
		if len(c.CurvePreferences) > 0 {
			curves = c.CurvePreferences
		}
		serverName = c.ServerName
		roots = c.RootCAs
	}
	return &tls.Config{
		MinVersion:         minV,
		CurvePreferences:   curves,
		ServerName:         serverName,
		RootCAs:            roots,
		InsecureSkipVerify: false,
	}
}
