package network

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxDNSCacheEntries = 4096

type cachedDNS struct {
	ips       []net.IP
	expiresAt time.Time
}

// SecureResolver performs encrypted DNS-over-HTTPS (RFC 8484 JSON) or DNS-over-TLS
// (port 853) lookups with TTL caching, SSRF IP filtering, and rebinding-drift detection.
type SecureResolver struct {
	DoHEndpoint string
	DoTAddr     string
	DoTServer   string
	Client      *http.Client
	OnDrift     func(host string, oldIPs, newIPs []net.IP)
	NowFunc     func() time.Time

	mu    sync.RWMutex
	cache map[string]cachedDNS
}

// NewSecureResolver builds a SecureResolver using TLS 1.3 transport.
func NewSecureResolver(dohEndpoint, dotAddr, dotServer string) *SecureResolver {
	tlsCfg := NewTLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS13
	return &SecureResolver{
		DoHEndpoint: strings.TrimSpace(dohEndpoint),
		DoTAddr:     strings.TrimSpace(dotAddr),
		DoTServer:   strings.TrimSpace(dotServer),
		Client: &http.Client{
			Timeout: 4 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{TLSClientConfig: tlsCfg.GoTLSConfig()},
		},
		NowFunc: time.Now,
		cache:   make(map[string]cachedDNS),
	}
}

// LookupIPs resolves host via DoH or DoT, enforces SSRF IP rules, caches by TTL,
// and triggers OnDrift when resolved addresses change unexpectedly.
func (sr *SecureResolver) LookupIPs(ctx context.Context, host string, cfg Config) ([]net.IP, error) {
	cfg = cfg.normalized()
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return nil, fmt.Errorf("empty DNS host")
	}
	if lit := net.ParseIP(host); lit != nil {
		if !isIPPermitted(lit, cfg) {
			return nil, fmt.Errorf("restricted IP blocked: %s", lit)
		}
		return []net.IP{lit}, nil
	}

	now := sr.now()
	sr.mu.RLock()
	prev, hadPrev := sr.cache[host]
	sr.mu.RUnlock()
	if hadPrev && now.Before(prev.expiresAt) {
		return append([]net.IP(nil), prev.ips...), nil
	}

	var ips []net.IP
	var ttl time.Duration
	var err error
	if sr.DoHEndpoint != "" {
		ips, ttl, err = sr.queryDoH(ctx, host)
	} else if sr.DoTAddr != "" {
		ips, ttl, err = sr.queryDoT(ctx, host)
	} else {
		return Lookup(ctx, host, cfg)
	}
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no DNS answers for %q", host)
	}
	filtered := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if !isIPPermitted(ip, cfg) {
			return nil, fmt.Errorf("restricted address %s resolved for %q", ip, host)
		}
		filtered = append(filtered, ip)
		if len(filtered) >= cfg.MaxLookupAddrs {
			break
		}
	}
	if hadPrev && sr.OnDrift != nil && !sameIPSet(prev.ips, filtered) {
		sr.OnDrift(host, prev.ips, filtered)
	}
	if ttl < 5*time.Second {
		ttl = 5 * time.Second
	}
	if ttl > 5*time.Minute {
		ttl = 5 * time.Minute
	}
	sr.mu.Lock()
	if _, exists := sr.cache[host]; !exists && len(sr.cache) >= maxDNSCacheEntries {
		var earliestKey string
		var earliestExp time.Time
		for k, v := range sr.cache {
			if !now.Before(v.expiresAt) {
				delete(sr.cache, k)
				continue
			}
			if earliestKey == "" || v.expiresAt.Before(earliestExp) {
				earliestKey = k
				earliestExp = v.expiresAt
			}
		}
		if len(sr.cache) >= maxDNSCacheEntries && earliestKey != "" {
			delete(sr.cache, earliestKey)
		}
	}
	sr.cache[host] = cachedDNS{ips: filtered, expiresAt: now.Add(ttl)}
	sr.mu.Unlock()
	return append([]net.IP(nil), filtered...), nil
}

func (sr *SecureResolver) now() time.Time {
	if sr.NowFunc != nil {
		return sr.NowFunc()
	}
	return time.Now()
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func (sr *SecureResolver) queryDoH(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
	return queryDualStack(
		func() ([]net.IP, time.Duration, error) { return sr.queryDoHType(ctx, host, "A") },
		func() ([]net.IP, time.Duration, error) { return sr.queryDoHType(ctx, host, "AAAA") },
	)
}

func queryDualStack(queryA, queryAAAA func() ([]net.IP, time.Duration, error)) ([]net.IP, time.Duration, error) {
	type res struct {
		ips []net.IP
		ttl time.Duration
		err error
	}
	chA := make(chan res, 1)
	chAAAA := make(chan res, 1)
	go func() {
		ips, ttl, err := queryA()
		chA <- res{ips, ttl, err}
	}()
	go func() {
		ips, ttl, err := queryAAAA()
		chAAAA <- res{ips, ttl, err}
	}()
	rA := <-chA
	rAAAA := <-chAAAA
	var merged []net.IP
	ttl := 300 * time.Second
	if rA.err == nil && len(rA.ips) > 0 {
		merged = append(merged, rA.ips...)
		if rA.ttl > 0 && rA.ttl < ttl {
			ttl = rA.ttl
		}
	}
	if rAAAA.err == nil && len(rAAAA.ips) > 0 {
		merged = append(merged, rAAAA.ips...)
		if rAAAA.ttl > 0 && rAAAA.ttl < ttl {
			ttl = rAAAA.ttl
		}
	}
	if len(merged) > 0 {
		return merged, ttl, nil
	}
	if rA.err != nil {
		return nil, 0, rA.err
	}
	if rAAAA.err != nil {
		return nil, 0, rAAAA.err
	}
	return nil, ttl, nil
}

func (sr *SecureResolver) queryDoHType(ctx context.Context, host, qtype string) ([]net.IP, time.Duration, error) {
	u, err := url.Parse(sr.DoHEndpoint)
	if err != nil {
		return nil, 0, err
	}
	q := u.Query()
	q.Set("name", host)
	q.Set("type", qtype)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := sr.Client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, fmt.Errorf("DoH status %d", resp.StatusCode)
	}
	var out dohResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, 0, err
	}
	if out.Status != 0 {
		return nil, 0, fmt.Errorf("DoH DNS error status %d", out.Status)
	}
	var ips []net.IP
	minTTL := 300
	for _, a := range out.Answer {
		if a.Type == 1 || a.Type == 28 {
			if ip := net.ParseIP(a.Data); ip != nil {
				ips = append(ips, ip)
				if a.TTL > 0 && a.TTL < minTTL {
					minTTL = a.TTL
				}
			}
		}
	}
	return ips, time.Duration(minTTL) * time.Second, nil
}

// queryDoT sends length-prefixed RFC 7858 DNS queries (A and AAAA) over TLS 1.3 port 853.
func (sr *SecureResolver) queryDoT(ctx context.Context, host string) ([]net.IP, time.Duration, error) {
	return queryDualStack(
		func() ([]net.IP, time.Duration, error) { return sr.queryDoTType(ctx, host, 1) },
		func() ([]net.IP, time.Duration, error) { return sr.queryDoTType(ctx, host, 28) },
	)
}

func (sr *SecureResolver) queryDoTType(ctx context.Context, host string, qtype uint16) ([]net.IP, time.Duration, error) {
	tlsCfg := NewTLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS13
	if sr.DoTServer != "" {
		tlsCfg.SetServerName(sr.DoTServer)
	} else if h, _, err := net.SplitHostPort(sr.DoTAddr); err == nil {
		tlsCfg.SetServerName(h)
	}
	d := &tls.Dialer{Config: tlsCfg.GoTLSConfig()}
	conn, err := d.DialContext(ctx, "tcp", sr.DoTAddr)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	pkt, txID := buildDNSQueryPacket(host, qtype)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(pkt)))
	if _, err := conn.Write(append(lenBuf[:], pkt...)); err != nil {
		return nil, 0, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, 0, err
	}
	return parseDNSIPAnswers(resp, txID)
}

func buildDNSQueryPacket(host string, qtype uint16) ([]byte, [2]byte) {
	var txID [2]byte
	_, _ = rand.Read(txID[:])
	var pkt []byte
	pkt = append(pkt, txID[0], txID[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return pkt, txID
}

func parseDNSIPAnswers(msg []byte, expectedTxID [2]byte) ([]net.IP, time.Duration, error) {
	if len(msg) < 12 {
		return nil, 0, fmt.Errorf("short DNS response")
	}
	if msg[0] != expectedTxID[0] || msg[1] != expectedTxID[1] {
		return nil, 0, fmt.Errorf("DNS transaction ID mismatch")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		off = skipDNSName(msg, off) + 4
		if off > len(msg) {
			return nil, 0, fmt.Errorf("malformed DNS question")
		}
	}
	var ips []net.IP
	minTTL := uint32(300)
	for i := 0; i < an && off < len(msg); i++ {
		off = skipDNSName(msg, off)
		if off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if typ == 1 && rdlen == 4 {
			ips = append(ips, net.IPv4(msg[off], msg[off+1], msg[off+2], msg[off+3]))
			if ttl > 0 && ttl < minTTL {
				minTTL = ttl
			}
		} else if typ == 28 && rdlen == 16 {
			ip := make(net.IP, net.IPv6len)
			copy(ip, msg[off:off+16])
			ips = append(ips, ip)
			if ttl > 0 && ttl < minTTL {
				minTTL = ttl
			}
		}
		off += rdlen
	}
	return ips, time.Duration(minTTL) * time.Second, nil
}

func skipDNSName(msg []byte, off int) int {
	for off < len(msg) {
		n := int(msg[off])
		if n == 0 {
			return off + 1
		}
		if n&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return len(msg)
			}
			return off + 2
		}
		off += 1 + n
	}
	return len(msg)
}

func sameIPSet(a, b []net.IP) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[string]bool, len(a))
	for _, ip := range a {
		set[ip.String()] = true
	}
	for _, ip := range b {
		if !set[ip.String()] {
			return false
		}
	}
	return true
}
