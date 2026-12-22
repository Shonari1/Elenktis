package network

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

const maxUDPDatagramBytes = 65507

// UDPConn wraps an SSRF-checked, deadline-bounded UDP socket.
type UDPConn struct {
	mu     sync.Mutex
	conn   *net.UDPConn
	closed bool
}

// DialUDP resolves and opens a UDP socket to addr after enforcing cfg's SSRF rules.
func DialUDP(ctx context.Context, addr string, cfg Config) (*UDPConn, error) {
	cfg = cfg.normalized()
	if ctx == nil {
		ctx = context.Background()
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid UDP host:port").WithCause(err)
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid UDP port")
	}
	ips, err := Lookup(ctx, host, cfg)
	if err != nil || len(ips) == 0 {
		if err != nil {
			return nil, err
		}
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "no UDP addresses resolved")
	}
	raddr := &net.UDPAddr{IP: ips[0], Port: port}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "UDP dial failed").WithCause(err)
	}
	return &UDPConn{conn: conn}, nil
}

// Send writes a bounded UDP datagram honoring ctx deadlines.
func (u *UDPConn) Send(ctx context.Context, data []byte) (int, error) {
	if u == nil || u.conn == nil {
		return 0, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "UDP connection is closed")
	}
	if len(data) > maxUDPDatagramBytes {
		return 0, errors.New(errors.CodePayloadTooLarge, http.StatusBadRequest, "UDP datagram exceeds maximum safe size")
	}
	if err := applyDeadline(u.conn, ctx, 5*time.Second); err != nil {
		return 0, err
	}
	n, err := u.conn.Write(data)
	if err != nil {
		return n, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "UDP send failed").WithCause(err)
	}
	return n, nil
}

// Recv reads a single bounded UDP datagram honoring ctx deadlines.
func (u *UDPConn) Recv(ctx context.Context, maxBytes int) ([]byte, error) {
	if u == nil || u.conn == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "UDP connection is closed")
	}
	if maxBytes <= 0 || maxBytes > maxUDPDatagramBytes {
		maxBytes = 4096
	}
	if err := applyDeadline(u.conn, ctx, 5*time.Second); err != nil {
		return nil, err
	}
	buf := make([]byte, maxBytes)
	n, err := u.conn.Read(buf)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "UDP recv failed").WithCause(err)
	}
	return buf[:n], nil
}

// LocalAddr returns the local UDP socket address string.
func (u *UDPConn) LocalAddr() string {
	if u == nil || u.conn == nil || u.conn.LocalAddr() == nil {
		return ""
	}
	return u.conn.LocalAddr().String()
}

// RemoteAddr returns the remote UDP peer address string.
func (u *UDPConn) RemoteAddr() string {
	if u == nil || u.conn == nil || u.conn.RemoteAddr() == nil {
		return ""
	}
	return u.conn.RemoteAddr().String()
}

// Close closes the UDP socket idempotently.
func (u *UDPConn) Close() error {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	if u.closed || u.conn == nil {
		u.mu.Unlock()
		return nil
	}
	u.closed = true
	c := u.conn
	u.mu.Unlock()
	return c.Close()
}

type pooledConn struct {
	conn      net.Conn
	expiresAt time.Time
}

// ConnPool is a bounded reusable TCP/TLS connection pool backed by SafeDialContext.
type ConnPool struct {
	mu      sync.Mutex
	cfg     Config
	maxIdle int
	idleTTL time.Duration
	dialFn  func(ctx context.Context, addr string) (net.Conn, error)
	idle    map[string][]pooledConn
	closed  bool
}

// NewConnPool constructs a bounded SSRF-safe connection pool.
func NewConnPool(cfg Config, maxIdlePerHost int, idleTTL time.Duration, dialFn func(ctx context.Context, addr string) (net.Conn, error)) *ConnPool {
	cfg = cfg.normalized()
	if maxIdlePerHost <= 0 {
		maxIdlePerHost = 8
	}
	if idleTTL <= 0 {
		idleTTL = 30 * time.Second
	}
	if dialFn == nil {
		dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			return SafeDialContext(ctx, "tcp", addr, cfg)
		}
	}
	return &ConnPool{
		cfg:     cfg,
		maxIdle: maxIdlePerHost,
		idleTTL: idleTTL,
		dialFn:  dialFn,
		idle:    make(map[string][]pooledConn),
	}
}

// Get returns a healthy idle connection for addr or dials a new one.
func (p *ConnPool) Get(ctx context.Context, addr string) (net.Conn, error) {
	now := time.Now()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "connection pool closed")
	}
	list := p.idle[addr]
	for len(list) > 0 {
		last := list[len(list)-1]
		list = list[:len(list)-1]
		if now.Before(last.expiresAt) {
			p.idle[addr] = list
			p.mu.Unlock()
			return last.conn, nil
		}
		_ = last.conn.Close()
	}
	delete(p.idle, addr)
	p.mu.Unlock()
	return p.dialFn(ctx, addr)
}

// Put returns a reusable connection to the pool, closing it if the pool is full or closed.
func (p *ConnPool) Put(addr string, conn net.Conn) {
	if p == nil || conn == nil {
		return
	}
	now := time.Now()
	p.mu.Lock()
	if p.closed || len(p.idle[addr]) >= p.maxIdle {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	p.idle[addr] = append(p.idle[addr], pooledConn{conn: conn, expiresAt: now.Add(p.idleTTL)})
	p.mu.Unlock()
}

// Close closes all idle connections held in the pool.
func (p *ConnPool) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.closed = true
	all := p.idle
	p.idle = make(map[string][]pooledConn)
	p.mu.Unlock()
	for _, list := range all {
		for _, pc := range list {
			_ = pc.conn.Close()
		}
	}
}
