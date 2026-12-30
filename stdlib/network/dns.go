package network

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"elenktis/runtime/errors"
)

// Config bounds networking dial timeouts, payload sizes, and SSRF policy.
type Config struct {
	AllowPrivateIPs bool
	AllowLoopback   bool
	DialTimeout     time.Duration
	RequestTimeout  time.Duration
	MaxBodyBytes    int64
	MaxHeaders      int
	MaxFrameBytes   int64
	MaxLookupAddrs  int
}

// DefaultConfig returns SSRF-safe, strictly bounded networking defaults.
func DefaultConfig() Config {
	return Config{
		AllowPrivateIPs: false,
		AllowLoopback:   false,
		DialTimeout:     5 * time.Second,
		RequestTimeout:  10 * time.Second,
		MaxBodyBytes:    4 << 20,
		MaxHeaders:      128,
		MaxFrameBytes:   1 << 20,
		MaxLookupAddrs:  16,
	}
}

func (c Config) normalized() Config {
	def := DefaultConfig()
	if c.DialTimeout <= 0 {
		c.DialTimeout = def.DialTimeout
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = def.RequestTimeout
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = def.MaxBodyBytes
	}
	if c.MaxHeaders <= 0 {
		c.MaxHeaders = def.MaxHeaders
	}
	if c.MaxFrameBytes <= 0 {
		c.MaxFrameBytes = def.MaxFrameBytes
	}
	if c.MaxLookupAddrs <= 0 {
		c.MaxLookupAddrs = def.MaxLookupAddrs
	}
	return c
}

var (
	_, cgnatNet, _    = net.ParseCIDR("100.64.0.0/10")
	metadataIP        = net.ParseIP("169.254.169.254")
	ipv4MappedMetaHex = "::ffff:169.254.169.254"
)

// IsRestrictedIP reports whether ip falls into loopback, private RFC1918/ULA,
// link-local, CGNAT, multicast, unspecified, or cloud metadata ranges.
func IsRestrictedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if cgnatNet != nil && cgnatNet.Contains(v4) {
			return true
		}
		if metadataIP != nil && v4.Equal(metadataIP) {
			return true
		}
	}
	if strings.EqualFold(ip.String(), ipv4MappedMetaHex) {
		return true
	}
	return false
}

// isIPPermitted checks whether ip is allowed under cfg without widening loopback to private/metadata ranges.
func isIPPermitted(ip net.IP, cfg Config) bool {
	if ip == nil {
		return false
	}
	if cfg.AllowPrivateIPs {
		return true
	}
	if cfg.AllowLoopback && ip.IsLoopback() {
		return true
	}
	return !IsRestrictedIP(ip)
}

// Lookup resolves host subject to context deadline, MaxLookupAddrs, and SSRF policy.
func Lookup(ctx context.Context, host string, cfg Config) ([]net.IP, error) {
	cfg = cfg.normalized()
	if ctx == nil {
		ctx = context.Background()
	}
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, "\r\n\x00") {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid DNS host")
	}

	if literal := net.ParseIP(host); literal != nil {
		if !isIPPermitted(literal, cfg) {
			return nil, errors.New(errors.CodeForbidden, http.StatusForbidden,
				fmt.Sprintf("SSRF policy blocked restricted IP address %s", literal))
		}
		return []net.IP{literal}, nil
	}

	lctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lctx, host)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway,
			fmt.Sprintf("DNS lookup failed for %q", host)).WithCause(err)
	}
	if len(addrs) == 0 {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway,
			fmt.Sprintf("DNS lookup returned no addresses for %q", host))
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if !isIPPermitted(a.IP, cfg) {
			return nil, errors.New(errors.CodeForbidden, http.StatusForbidden,
				fmt.Sprintf("SSRF policy blocked resolved private/restricted address %s for %q", a.IP, host))
		}
		out = append(out, a.IP)
		if len(out) >= cfg.MaxLookupAddrs {
			break
		}
	}
	return out, nil
}

// SafeDialContext resolves host:port, enforces SSRF checks before dialing, and dials with timeout.
func SafeDialContext(ctx context.Context, network, addr string, cfg Config) (net.Conn, error) {
	cfg = cfg.normalized()
	if ctx == nil {
		ctx = context.Background()
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid network address host:port").WithCause(err)
	}
	ips, err := Lookup(ctx, host, cfg)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{Timeout: cfg.DialTimeout}
	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.String(), port)
		dctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
		conn, dErr := dialer.DialContext(dctx, network, target)
		cancel()
		if dErr == nil {
			return conn, nil
		}
		lastErr = dErr
	}
	return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway,
		fmt.Sprintf("network dial failed for %s", addr)).WithCause(lastErr)
}
