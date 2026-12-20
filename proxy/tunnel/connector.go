package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	elcrypto "elenktis/stdlib/crypto"
	"elenktis/stdlib/network"
)

const maxTunnelFrameBytes = 1 << 20

// RegistrationHello is sent by an outbound-only connector to prove identity
// using an ML-DSA-65 signature over the hub's challenge bound to connector_id and backend.
type RegistrationHello struct {
	ConnectorID string `json:"connector_id"`
	Backend     string `json:"backend"`
	Signature   []byte `json:"signature"`
}

func connectorAuthTranscript(challenge [32]byte, connectorID, backend string) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte("elenktis-connector-v1:"))
	_, _ = h.Write(challenge[:])
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(connectorID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(backend))
	return h.Sum(nil)
}

// WriteFrame sends a length-prefixed frame (max 1 MiB) over a tunnel connection.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxTunnelFrameBytes {
		return fmt.Errorf("tunnel frame exceeds %d bytes", maxTunnelFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads a length-prefixed frame (max 1 MiB) from a tunnel connection.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxTunnelFrameBytes {
		return nil, fmt.Errorf("tunnel frame %d exceeds %d bytes", n, maxTunnelFrameBytes)
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

// TunnelInfo describes one active reverse-tunnel connector for /admin/inspect.
type TunnelInfo struct {
	ConnectorID string    `json:"connector_id"`
	Backend     string    `json:"backend"`
	RemoteAddr  string    `json:"remote_addr"`
	ConnectedAt time.Time `json:"connected_at"`
}

type tunnelSession struct {
	info TunnelInfo
	conn net.Conn
	mu   sync.Mutex
}

// EdgeHub terminates outbound-only connector dials over TLS 1.3 + X25519MLKEM768
// so private backends never expose inbound listening ports.
type EdgeHub struct {
	mu        sync.RWMutex
	allowed   map[string][]byte // connectorID -> ML-DSA-65 public key
	sessions  map[string]*tunnelSession
	onFrame   func(connectorID string, payload []byte)
}

// NewEdgeHub creates an EdgeHub trusting the supplied connector ML-DSA-65 public keys.
func NewEdgeHub(allowed map[string][]byte) *EdgeHub {
	cp := make(map[string][]byte, len(allowed))
	for k, v := range allowed {
		cp[k] = append([]byte(nil), v...)
	}
	return &EdgeHub{
		allowed:  cp,
		sessions: make(map[string]*tunnelSession),
	}
}

// SetFrameHandler registers an optional callback for framed payloads received from connectors.
func (h *EdgeHub) SetFrameHandler(fn func(connectorID string, payload []byte)) {
	h.mu.Lock()
	h.onFrame = fn
	h.mu.Unlock()
}

// SendFrame dispatches a framed payload to a connected outbound-only connector.
func (h *EdgeHub) SendFrame(connectorID string, payload []byte) error {
	h.mu.RLock()
	sess := h.sessions[connectorID]
	h.mu.RUnlock()
	if sess == nil {
		return fmt.Errorf("connector %q not connected", connectorID)
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return WriteFrame(sess.conn, payload)
}

// ServeListener accepts outbound-only connector sessions on ln until ctx is canceled.
func (h *EdgeHub) ServeListener(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go h.handleConnector(conn)
	}
}

// handleConnector performs the ML-DSA-65 challenge-response registration handshake
// and monitors the session until disconnect so stale entries never leak.
func (h *EdgeHub) handleConnector(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		_ = conn.Close()
		return
	}
	if _, err := conn.Write(challenge[:]); err != nil {
		_ = conn.Close()
		return
	}
	var hello RegistrationHello
	if err := json.NewDecoder(io.LimitReader(conn, 16384)).Decode(&hello); err != nil {
		_ = conn.Close()
		return
	}
	h.mu.RLock()
	pub, ok := h.allowed[hello.ConnectorID]
	h.mu.RUnlock()
	transcript := connectorAuthTranscript(challenge, hello.ConnectorID, hello.Backend)
	if !ok || !elcrypto.MLDSA65Verify(pub, transcript, hello.Signature) {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	sess := &tunnelSession{
		info: TunnelInfo{
			ConnectorID: hello.ConnectorID,
			Backend:     hello.Backend,
			RemoteAddr:  conn.RemoteAddr().String(),
			ConnectedAt: time.Now().UTC(),
		},
		conn: conn,
	}
	h.mu.Lock()
	if prev := h.sessions[hello.ConnectorID]; prev != nil {
		_ = prev.conn.Close()
	}
	h.sessions[hello.ConnectorID] = sess
	h.mu.Unlock()

	go h.monitorSession(hello.ConnectorID, sess)
}

func (h *EdgeHub) monitorSession(id string, sess *tunnelSession) {
	defer func() {
		_ = sess.conn.Close()
		h.mu.Lock()
		if h.sessions[id] == sess {
			delete(h.sessions, id)
		}
		h.mu.Unlock()
	}()
	for {
		payload, err := ReadFrame(sess.conn)
		if err != nil {
			return
		}
		h.mu.RLock()
		fn := h.onFrame
		h.mu.RUnlock()
		if fn != nil {
			fn(id, payload)
		}
	}
}

// Snapshot lists all active outbound-only reverse tunnels for inspection views.
func (h *EdgeHub) Snapshot() []TunnelInfo {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]TunnelInfo, 0, len(h.sessions))
	for _, s := range h.sessions {
		out = append(out, s.info)
	}
	return out
}

// Close disconnects all registered connector sessions.
func (h *EdgeHub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, s := range h.sessions {
		_ = s.conn.Close()
		delete(h.sessions, id)
	}
}

// ConnectorConfig configures an outbound-only `elen connector` agent.
type ConnectorConfig struct {
	EdgeAddr     string
	ConnectorID  string
	BackendName  string
	LocalTarget  string
	MLDSAPrivKey []byte
	Egress       *EgressPolicy
	TLSConfig    *tls.Config
}

// ConnectOutbound dials an Elenktis EdgeHub outbound using TLS 1.3 + X25519MLKEM768
// and authenticates with its ML-DSA-65 identity key over the bound transcript.
func ConnectOutbound(ctx context.Context, cfg ConnectorConfig) (net.Conn, error) {
	if cfg.EdgeAddr == "" || cfg.ConnectorID == "" || len(cfg.MLDSAPrivKey) == 0 {
		return nil, fmt.Errorf("connector edge_addr, connector_id, and ML-DSA private key required")
	}
	if cfg.Egress != nil && cfg.LocalTarget != "" {
		if err := cfg.Egress.Allow(cfg.LocalTarget); err != nil {
			return nil, err
		}
	}
	tcfg := cfg.TLSConfig
	if tcfg == nil {
		elTLS := network.NewTLSConfig()
		elTLS.MinVersion = tls.VersionTLS13
		host, _, _ := net.SplitHostPort(cfg.EdgeAddr)
		elTLS.SetServerName(host)
		tcfg = elTLS.GoTLSConfig()
	} else {
		tcfg = tcfg.Clone()
		tcfg.MinVersion = tls.VersionTLS13
	}
	d := &tls.Dialer{Config: tcfg}
	conn, err := d.DialContext(ctx, "tcp", cfg.EdgeAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	var challenge [32]byte
	if _, err := io.ReadFull(conn, challenge[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read edge challenge: %w", err)
	}
	transcript := connectorAuthTranscript(challenge, cfg.ConnectorID, cfg.BackendName)
	sig, err := elcrypto.MLDSA65Sign(cfg.MLDSAPrivKey, transcript)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	hello := RegistrationHello{
		ConnectorID: cfg.ConnectorID,
		Backend:     cfg.BackendName,
		Signature:   sig,
	}
	if err := json.NewEncoder(conn).Encode(hello); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
