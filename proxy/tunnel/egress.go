// Package tunnel implements zero-trust split-tunnel egress enforcement,
// post-quantum ML-KEM-768 overlay mesh framing, and outbound-only reverse tunnels.
package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// EgressPolicy enforces default-deny split-tunnel egress rules by CIDR,
// domain (exact or wildcard suffix "*.example.internal"), and destination port.
type EgressPolicy struct {
	Prefixes []netip.Prefix
	Domains  []string
	Ports    map[int]bool
}

// ParseEgressPolicy builds an EgressPolicy from string CIDR, domain, and port lists.
func ParseEgressPolicy(cidrs, domains []string, ports []int) (*EgressPolicy, error) {
	p := &EgressPolicy{
		Ports: make(map[int]bool, len(ports)),
	}
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pref, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid egress CIDR %q: %w", raw, err)
		}
		p.Prefixes = append(p.Prefixes, pref.Masked())
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d != "" {
			p.Domains = append(p.Domains, d)
		}
	}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid egress port %d", port)
		}
		p.Ports[port] = true
	}
	return p, nil
}

// Allow checks whether host:port is explicitly permitted under default-deny egress rules.
func (p *EgressPolicy) Allow(addr string) error {
	if p == nil || (len(p.Prefixes) == 0 && len(p.Domains) == 0 && len(p.Ports) == 0) {
		return fmt.Errorf("egress denied: empty allowlist")
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("egress denied: invalid address %q", addr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("egress denied: invalid port %q", portStr)
	}
	if len(p.Ports) > 0 && !p.Ports[port] {
		return fmt.Errorf("egress denied: port %d not allowed", port)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		for _, pref := range p.Prefixes {
			if pref.Contains(ip) {
				return nil
			}
		}
		return fmt.Errorf("egress denied: IP %s not in allowlist", ip)
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pat := range p.Domains {
		if strings.HasPrefix(pat, "*.") {
			suffix := pat[1:]
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return nil
			}
			continue
		}
		if h == pat {
			return nil
		}
	}
	return fmt.Errorf("egress denied: host %q not in allowlist", host)
}
