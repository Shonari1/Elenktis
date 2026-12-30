package backend

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"elenktis/proxy/blueprint"
	"elenktis/runtime/errors"
	"elenktis/stdlib/network"
)

// Destination holds a validated, statically pinned backend endpoint configuration.
type Destination struct {
	Spec                 blueprint.BackendSpec
	Scheme               string
	Host                 string
	Port                 string
	HostPort             string
	AllowLoopback        bool
	AllowInsecureHTTP    bool
	AllowPrivateNetworks bool
	ConnectTimeout       time.Duration
	RequestTimeout       time.Duration
	MaxConnections       int
}

// ResolveDestination validates a compiled BackendSpec and derives its pinned egress endpoint.
// allowPrivateNetworks independently controls private/internal IP dialing and is never implied by InsecureAllowHTTP.
func ResolveDestination(b blueprint.BackendSpec, allowPrivateNetworks bool) (*Destination, error) {
	u, err := url.Parse(b.Origin)
	if err != nil {
		return nil, fmt.Errorf("backend %q invalid origin: %w", b.Name, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("backend %q unsupported scheme %q", b.Name, u.Scheme)
	}
	host := u.Hostname()
	if host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("backend %q origin %q violates URL pinning rules", b.Name, b.Origin)
	}
	if b.AllowRedirects {
		return nil, fmt.Errorf("backend %q allow_redirects must be false", b.Name)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	loopback := isLoopbackHost(host)
	if u.Scheme == "http" && !loopback && !b.InsecureAllowHTTP {
		return nil, fmt.Errorf("backend %q plaintext http forbidden for non-loopback host %q", b.Name, host)
	}
	connTO := time.Duration(b.ConnectTimeoutNs)
	if connTO <= 0 {
		connTO = 2 * time.Second
	}
	reqTO := time.Duration(b.RequestTimeoutNs)
	if reqTO <= 0 {
		reqTO = 10 * time.Second
	}
	maxConns := int(b.MaxConnections)
	if maxConns <= 0 {
		maxConns = 128
	}
	return &Destination{
		Spec:                 b,
		Scheme:               u.Scheme,
		Host:                 host,
		Port:                 port,
		HostPort:             net.JoinHostPort(host, port),
		AllowLoopback:        loopback,
		AllowInsecureHTTP:    b.InsecureAllowHTTP,
		AllowPrivateNetworks: allowPrivateNetworks,
		ConnectTimeout:       connTO,
		RequestTimeout:       reqTO,
		MaxConnections:       maxConns,
	}, nil
}

// BuildUpstreamURL builds the exact forwarded URL from the statically pinned destination.
func BuildUpstreamURL(dest *Destination, canonicalPath, rawQuery string) string {
	authority := dest.HostPort
	if (dest.Scheme == "https" && dest.Port == "443") || (dest.Scheme == "http" && dest.Port == "80") {
		if strings.Contains(dest.Host, ":") {
			authority = "[" + dest.Host + "]"
		} else {
			authority = dest.Host
		}
	}
	if canonicalPath == "" {
		canonicalPath = "/"
	}
	u := dest.Scheme + "://" + authority + canonicalPath
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	return u
}

// SafeDialPinned resolves the pinned backend host via SSRF-checked DNS lookup
// and dials an approved resolved IP without following client-controlled hosts.
func SafeDialPinned(ctx context.Context, netw, addr string, dest *Destination) (net.Conn, error) {
	if dest == nil {
		return nil, errors.New(errors.CodeBadUpstream, errors.StatusBadUpstream, "nil backend destination")
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil || !strings.EqualFold(h, dest.Host) || p != dest.Port {
		return nil, errors.New(errors.CodeForbidden, errors.StatusUnauthorized, "egress target mismatch against static backend policy")
	}
	// Plaintext HTTP permission (AllowInsecureHTTP) and AllowLoopback must never grant private-network SSRF access.
	netCfg := network.Config{
		AllowPrivateIPs: dest.AllowPrivateNetworks,
		AllowLoopback:   dest.AllowLoopback,
		DialTimeout:     dest.ConnectTimeout,
		RequestTimeout:  dest.RequestTimeout,
		MaxLookupAddrs:  16,
	}
	return network.SafeDialContext(ctx, netw, dest.HostPort, netCfg)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
