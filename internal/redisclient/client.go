// Package redisclient implements a zero-dependency RESP2/RESP3-compatible TCP/TLS
// client for Redis and Valkey clusters supporting TLS 1.3, AUTH, SET NX PX, and EVAL.
package redisclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"elenktis/stdlib/network"
)

// ErrNil indicates a Redis null bulk/aggregate reply (e.g. key missing or NX not set).
var ErrNil = errors.New("redis: nil")

// Config configures a pooled Redis/Valkey client.
type Config struct {
	URL             string
	AllowPrivateIPs bool
	DialTimeout     time.Duration
	CommandTimeout  time.Duration
	MaxIdle         int
}

type parsedTarget struct {
	addr     string
	useTLS   bool
	username string
	password string
	db       int
}

// Client manages a bounded pool of authenticated TCP/TLS connections to Redis/Valkey.
type Client struct {
	cfg    Config
	target parsedTarget
	netCfg network.Config

	mu     sync.Mutex
	idle   []*conn
	closed bool
}

type conn struct {
	nc net.Conn
	br *bufio.Reader
	bw *bufio.Writer
}

// New creates a Redis/Valkey client from a redis:// or rediss:// URL.
func New(cfg Config) (*Client, error) {
	pt, err := parseRedisURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 2 * time.Second
	}
	if cfg.CommandTimeout <= 0 {
		cfg.CommandTimeout = 2 * time.Second
	}
	if cfg.MaxIdle <= 0 {
		cfg.MaxIdle = 32
	}
	netCfg := network.DefaultConfig()
	netCfg.AllowPrivateIPs = cfg.AllowPrivateIPs
	netCfg.DialTimeout = cfg.DialTimeout
	netCfg.RequestTimeout = cfg.CommandTimeout
	return &Client{
		cfg:    cfg,
		target: pt,
		netCfg: netCfg,
	}, nil
}

func parseRedisURL(raw string) (parsedTarget, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return parsedTarget{}, fmt.Errorf("invalid redis URL")
	}
	var useTLS bool
	switch strings.ToLower(u.Scheme) {
	case "redis":
		useTLS = false
	case "rediss":
		useTLS = true
	default:
		return parsedTarget{}, fmt.Errorf("unsupported redis URL scheme %q (expected redis or rediss)", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "6379"
	}
	var username, password string
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	db := 0
	if p := strings.TrimPrefix(u.Path, "/"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return parsedTarget{}, fmt.Errorf("invalid redis database index %q", p)
		}
		db = n
	}
	return parsedTarget{
		addr:     net.JoinHostPort(host, port),
		useTLS:   useTLS,
		username: username,
		password: password,
		db:       db,
	}, nil
}

// Close closes all idle pooled connections and rejects future commands.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.closed = true
	conns := c.idle
	c.idle = nil
	c.mu.Unlock()
	for _, cn := range conns {
		_ = cn.nc.Close()
	}
	return nil
}

// Ping verifies connectivity and authentication against the server.
func (c *Client) Ping(ctx context.Context) error {
	val, err := c.Do(ctx, "PING")
	if err != nil {
		return err
	}
	s, _ := val.(string)
	if s == "" || !strings.EqualFold(s, "PONG") {
		return fmt.Errorf("unexpected PING response %q", s)
	}
	return nil
}

// SetNXMillis atomically executes SET key value PX ttlMs NX. Returns true if the key was set.
func (c *Client) SetNXMillis(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	ms := ttl.Milliseconds()
	if ms <= 0 {
		ms = 1000
	}
	val, err := c.Do(ctx, "SET", key, value, "PX", strconv.FormatInt(ms, 10), "NX")
	if errors.Is(err, ErrNil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s, ok := val.(string)
	return ok && strings.EqualFold(s, "OK"), nil
}

// SetMillis sets key to value with a millisecond PX expiration.
func (c *Client) SetMillis(ctx context.Context, key, value string, ttl time.Duration) error {
	if ttl > 0 {
		ms := ttl.Milliseconds()
		if ms <= 0 {
			ms = 1000
		}
		_, err := c.Do(ctx, "SET", key, value, "PX", strconv.FormatInt(ms, 10))
		return err
	}
	_, err := c.Do(ctx, "SET", key, value)
	return err
}

// Get returns the string value for key or ErrNil when absent.
func (c *Client) Get(ctx context.Context, key string) (string, error) {
	val, err := c.Do(ctx, "GET", key)
	if err != nil {
		return "", err
	}
	s, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("unexpected GET response type %T", val)
	}
	return s, nil
}

// Del deletes one or more keys.
func (c *Client) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	args := make([]string, 0, len(keys)+1)
	args = append(args, "DEL")
	args = append(args, keys...)
	_, err := c.Do(ctx, args...)
	return err
}

// Eval executes an atomic server-side Lua script with keys and arguments.
func (c *Client) Eval(ctx context.Context, script string, keys []string, argv ...string) (any, error) {
	args := make([]string, 0, 3+len(keys)+len(argv))
	args = append(args, "EVAL", script, strconv.Itoa(len(keys)))
	args = append(args, keys...)
	args = append(args, argv...)
	return c.Do(ctx, args...)
}

// Do executes a single RESP command with pooled connection reuse and one stale-conn retry.
func (c *Client) Do(ctx context.Context, args ...string) (any, error) {
	if c == nil {
		return nil, fmt.Errorf("redis client uninitialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	cn, fromPool, err := c.acquire(ctx)
	if err != nil {
		return nil, err
	}
	val, err := c.execOnConn(ctx, cn, args...)
	if err != nil && fromPool && ctx.Err() == nil && isTransientConnErr(err) && isIdempotentRedisCmd(args) {
		_ = cn.nc.Close()
		cn, _, err = c.acquireFresh(ctx)
		if err != nil {
			return nil, err
		}
		val, err = c.execOnConn(ctx, cn, args...)
	}
	if err != nil && !errors.Is(err, ErrNil) {
		if isProtocolOrConnErr(err) {
			_ = cn.nc.Close()
			return nil, err
		}
		c.release(cn)
		return nil, err
	}
	c.release(cn)
	return val, err
}

func (c *Client) acquire(ctx context.Context) (*conn, bool, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, false, fmt.Errorf("redis client closed")
	}
	n := len(c.idle)
	if n > 0 {
		cn := c.idle[n-1]
		c.idle = c.idle[:n-1]
		c.mu.Unlock()
		return cn, true, nil
	}
	c.mu.Unlock()
	return c.acquireFresh(ctx)
}

func (c *Client) acquireFresh(ctx context.Context) (*conn, bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
	defer cancel()

	rawConn, err := network.SafeDialContext(dialCtx, "tcp", c.target.addr, c.netCfg)
	if err != nil {
		return nil, false, err
	}
	if c.target.useTLS {
		host, _, _ := net.SplitHostPort(c.target.addr)
		tlsCfg := network.NewTLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.SetServerName(host)
		tConn := tls.Client(rawConn, tlsCfg.GoTLSConfig())
		if err := tConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, false, err
		}
		rawConn = tConn
	}

	cn := &conn{
		nc: rawConn,
		br: bufio.NewReaderSize(rawConn, 16384),
		bw: bufio.NewWriterSize(rawConn, 16384),
	}
	if c.target.password != "" {
		var authArgs []string
		if c.target.username != "" {
			authArgs = []string{"AUTH", c.target.username, c.target.password}
		} else {
			authArgs = []string{"AUTH", c.target.password}
		}
		if _, err := c.execOnConn(dialCtx, cn, authArgs...); err != nil {
			_ = rawConn.Close()
			return nil, false, err
		}
	}
	if c.target.db > 0 {
		if _, err := c.execOnConn(dialCtx, cn, "SELECT", strconv.Itoa(c.target.db)); err != nil {
			_ = rawConn.Close()
			return nil, false, err
		}
	}
	return cn, false, nil
}

func (c *Client) release(cn *conn) {
	if cn == nil {
		return
	}
	c.mu.Lock()
	if c.closed || len(c.idle) >= c.cfg.MaxIdle {
		c.mu.Unlock()
		_ = cn.nc.Close()
		return
	}
	c.idle = append(c.idle, cn)
	c.mu.Unlock()
}

func (c *Client) execOnConn(ctx context.Context, cn *conn, args ...string) (any, error) {
	deadline := time.Now().Add(c.cfg.CommandTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = cn.nc.SetDeadline(deadline)

	if err := writeRESPArray(cn.bw, args); err != nil {
		return nil, err
	}
	if err := cn.bw.Flush(); err != nil {
		return nil, err
	}
	return readRESPReply(cn.br)
}
