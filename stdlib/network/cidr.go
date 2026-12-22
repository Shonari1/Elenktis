package network

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// CIDRMatcher checks IP addresses against a compiled set of IPv4/IPv6 CIDR prefixes.
type CIDRMatcher struct {
	nets []*net.IPNet
}

// NewCIDRMatcher parses and compiles a list of CIDR ranges or bare IP addresses.
func NewCIDRMatcher(cidrs []string) (*CIDRMatcher, error) {
	m := &CIDRMatcher{nets: make([]*net.IPNet, 0, len(cidrs))}
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP or CIDR %q", raw)
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			m.nets = append(m.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		m.nets = append(m.nets, ipNet)
	}
	return m, nil
}

// MatchIP reports whether ip falls inside any configured CIDR prefix.
func (m *CIDRMatcher) MatchIP(ip net.IP) bool {
	if m == nil || ip == nil {
		return false
	}
	for _, n := range m.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// MatchString parses ipStr and reports whether it matches any configured CIDR prefix.
func (m *CIDRMatcher) MatchString(ipStr string) bool {
	return m.MatchIP(net.ParseIP(strings.TrimSpace(ipStr)))
}

// MatchCIDR reports whether ipStr is contained in the given CIDR prefix (or equals a bare IP).
func MatchCIDR(cidr, ipStr string) (bool, error) {
	m, err := NewCIDRMatcher([]string{cidr})
	if err != nil {
		return false, err
	}
	return m.MatchString(ipStr), nil
}

// ResolvePinned resolves host using SecureResolver (DoH/DoT when configured) with full
// SSRF filtering and DNS-rebinding drift detection enabled.
func ResolvePinned(ctx context.Context, resolver *SecureResolver, host string, cfg Config) ([]net.IP, error) {
	if resolver == nil {
		return Lookup(ctx, host, cfg)
	}
	return resolver.LookupIPs(ctx, host, cfg)
}
