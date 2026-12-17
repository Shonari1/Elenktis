package network

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

// TCPListener wraps a bounded, explicitly closeable TCP socket listener.
type TCPListener struct {
	mu     sync.Mutex
	ln     net.Listener
	closed bool
}

// ListenTCP opens a TCP listener on addr (loopback/explicit bind).
func ListenTCP(addr string) (*TCPListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "tcp listen failed").WithCause(err)
	}
	return &TCPListener{ln: ln}, nil
}

// Addr returns the bound listener network address cleanly.
func (l *TCPListener) Addr() string {
	if l == nil || l.ln == nil {
		return ""
	}
	return l.ln.Addr().String()
}

// Accept waits for the next TCP connection while respecting ctx cancellation.
func (l *TCPListener) Accept(ctx context.Context) (*TCPConn, error) {
	if l == nil || l.ln == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "listener is closed")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "tcp accept cancelled").WithCause(ctx.Err())
	}

	type acceptRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan acceptRes, 1)
	go func() {
		c, err := l.ln.Accept()
		ch <- acceptRes{conn: c, err: err}
	}()

	select {
	case <-ctx.Done():
		_ = l.Close()
		return nil, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "tcp accept cancelled").WithCause(ctx.Err())
	case r := <-ch:
		if r.err != nil {
			return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "tcp accept failed").WithCause(r.err)
		}
		return &TCPConn{conn: r.conn}, nil
	}
}

// Close closes the TCP listener idempotently.
func (l *TCPListener) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	if l.closed || l.ln == nil {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	ln := l.ln
	l.mu.Unlock()
	return ln.Close()
}

// TCPConn wraps a bounded, cancellation-aware TCP connection.
type TCPConn struct {
	mu     sync.Mutex
	conn   net.Conn
	closed bool
}

// ConnectTCP dials addr cleanly through SafeDialContext honoring cfg's SSRF rules.
func ConnectTCP(ctx context.Context, addr string, cfg Config) (*TCPConn, error) {
	c, err := SafeDialContext(ctx, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	return &TCPConn{conn: c}, nil
}

// Read reads up to maxBytes (capped cleanly) while respecting ctx deadlines.
func (c *TCPConn) Read(ctx context.Context, maxBytes int) ([]byte, error) {
	if c == nil || c.conn == nil {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "tcp connection is closed")
	}
	if maxBytes <= 0 {
		maxBytes = 4096
	}
	if maxBytes > 4<<20 {
		maxBytes = 4 << 20
	}
	if err := applyDeadline(c.conn, ctx, 10*time.Second); err != nil {
		return nil, err
	}
	buf := make([]byte, maxBytes)
	n, err := c.conn.Read(buf)
	if err != nil && err != io.EOF {
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "tcp read failed").WithCause(err)
	}
	return buf[:n], nil
}

// Write writes data to the TCP stream while respecting ctx deadlines.
func (c *TCPConn) Write(ctx context.Context, data []byte) (int, error) {
	if c == nil || c.conn == nil {
		return 0, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "tcp connection is closed")
	}
	if err := applyDeadline(c.conn, ctx, 10*time.Second); err != nil {
		return 0, err
	}
	n, err := c.conn.Write(data)
	if err != nil {
		return n, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "tcp write failed").WithCause(err)
	}
	return n, nil
}

// RemoteAddr returns the peer address string.
func (c *TCPConn) RemoteAddr() string {
	if c == nil || c.conn == nil || c.conn.RemoteAddr() == nil {
		return ""
	}
	return c.conn.RemoteAddr().String()
}

// Close closes the connection idempotently.
func (c *TCPConn) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed || c.conn == nil {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	return conn.Close()
}

func applyDeadline(conn net.Conn, ctx context.Context, fallback time.Duration) error {
	if ctx != nil && ctx.Err() != nil {
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable, "network operation cancelled").WithCause(ctx.Err())
	}
	dl := time.Now().Add(fallback)
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
	}
	_ = conn.SetDeadline(dl)
	return nil
}
