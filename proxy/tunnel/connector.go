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

const (
	maxTunnelFrameBytes      = 1 << 20
	defaultMaxHandshakes     = 64
	defaultMaxTunnelSessions = 1024
	defaultTunnelWriteTO     = 10 * time.Second
	defaultTunnelIdleTO      = 2 * time.Minute
)

// RegistrationHello is sent by an outbound-only connector to prove identity
// using an ML-DSA-65 signature over the hub's challenge bound to connector_id and backend.
type RegistrationHello struct {
	ConnectorID string `json:"connector_id"`
	Backend     string `json:"backend"`
	Signature   []byte `json:"signature"`
}

// RegistrationAck is sent by EdgeHub after verifying a connector handshake.
// When the hub has a server signing key, Signature covers connectorAckTranscript.
type RegistrationAck struct {
	Accepted    bool   `json:"accepted"`
	ConnectorID string `json:"connector_id"`
	Backend     string `json:"backend"`
	Signature   []byte `json:"signature,omitempty"`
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

func connectorAckTranscript(challenge [32]byte, connectorID, backend string) []byte {
	h := sha512.New()
	_, _ = h.Write([]byte("elenktis-connector-ack-v1:"))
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
	mu              sync.RWMutex
	allowed         map[string][]byte          // connectorID -> ML-DSA-65 public key
	allowedBackends map[string]map[string]bool // optional connectorID -> allowed backend names
	sessions        map[string]*tunnelSession
	onFrame         func(connectorID string, payload []byte)
	handshakeSem    chan struct{}
	maxSessions     int
	idleTimeout     time.Duration
	writeTimeout    time.Duration
	serverPrivKey   []byte
}

// NewEdgeHub creates an EdgeHub trusting the supplied connector ML-DSA-65 public keys.
func NewEdgeHub(allowed map[string][]byte) *EdgeHub {
	cp := make(map[string][]byte, len(allowed))
	for k, v := range allowed {
		cp[k] = append([]byte(nil), v...)
	}
	return &EdgeHub{
		allowed:      cp,
		sessions:     make(map[string]*tunnelSession),
		handshakeSem: make(chan struct{}, defaultMaxHandshakes),
		maxSessions:  defaultMaxTunnelSessions,
		idleTimeout:  defaultTunnelIdleTO,
		writeTimeout: defaultTunnelWriteTO,
	}
}

// SetAllowedBackends restricts each connector ID to an explicit set of backend names.
func (h *EdgeHub) SetAllowedBackends(policy map[string][]string) {
	cp := make(map[string]map[string]bool, len(policy))
	for cid, backends := range policy {
		m := make(map[string]bool, len(backends))
		for _, b := range backends {
			m[b] = true
		}
		cp[cid] = m
	}
	h.mu.Lock()
	h.allowedBackends = cp
	h.mu.Unlock()
}

// SetServerSigningKey configures the ML-DSA-65 private key used to sign RegistrationAck messages.
func (h *EdgeHub) SetServerSigningKey(privKey []byte) {
	h.mu.Lock()
	h.serverPrivKey = append([]byte(nil), privKey...)
	h.mu.Unlock()
}

// SetFrameHandler registers an optional callback for framed payloads received from connectors.
func (h *EdgeHub) SetFrameHandler(fn func(connectorID string, payload []byte)) {
	h.mu.Lock()
	h.onFrame = fn
	h.mu.Unlock()
}

// SendFrame dispatches a framed payload to a connected outbound-only connector with a write deadline.
func (h *EdgeHub) SendFrame(connectorID string, payload []byte) error {
	h.mu.RLock()
	sess := h.sessions[connectorID]
	wto := h.writeTimeout
	h.mu.RUnlock()
	if sess == nil {
		return fmt.Errorf("connector %q not connected", connectorID)
	}
	if wto <= 0 {
		wto = defaultTunnelWriteTO
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	_ = sess.conn.SetWriteDeadline(time.Now().Add(wto))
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
		select {
		case h.handshakeSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-h.handshakeSem }()
				h.handleConnector(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (h *EdgeHub) isBackendAuthorizedLocked(connectorID, backend string) bool {
	if len(h.allowedBackends) == 0 {
		return true
	}
	allowedSet, ok := h.allowedBackends[connectorID]
	if !ok {
		return false
	}
	return allowedSet[backend]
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
	if hello.ConnectorID == "" || hello.Backend == "" {
		_ = conn.Close()
		return
	}
	h.mu.RLock()
	pub, ok := h.allowed[hello.ConnectorID]
	backendOK := h.isBackendAuthorizedLocked(hello.ConnectorID, hello.Backend)
	serverPriv := h.serverPrivKey
	maxSess := h.maxSessions
	idleTO := h.idleTimeout
	wto := h.writeTimeout
	h.mu.RUnlock()
	if !ok || !backendOK {
		_ = conn.Close()
		return
	}
	transcript := connectorAuthTranscript(challenge, hello.ConnectorID, hello.Backend)
	if !elcrypto.MLDSA65Verify(pub, transcript, hello.Signature) {
		_ = conn.Close()
		return
	}

	ack := RegistrationAck{
		Accepted:    true,
		ConnectorID: hello.ConnectorID,
		Backend:     hello.Backend,
	}
	if len(serverPriv) > 0 {
		sig, err := elcrypto.MLDSA65Sign(serverPriv, connectorAckTranscript(challenge, hello.ConnectorID, hello.Backend))
		if err != nil {
			_ = conn.Close()
			return
		}
		ack.Signature = sig
	}
	if wto <= 0 {
		wto = defaultTunnelWriteTO
	}
	if idleTO <= 0 {
		idleTO = defaultTunnelIdleTO
	}
	_ = conn.SetWriteDeadline(time.Now().Add(wto))
	if err := json.NewEncoder(conn).Encode(ack); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(idleTO))
	_ = conn.SetWriteDeadline(time.Now().Add(wto))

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
	} else if maxSess > 0 && len(h.sessions) >= maxSess {
		h.mu.Unlock()
		_ = conn.Close()
		return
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
		h.mu.RLock()
		idleTO := h.idleTimeout
		h.mu.RUnlock()
		if idleTO <= 0 {
			idleTO = defaultTunnelIdleTO
		}
		_ = sess.conn.SetReadDeadline(time.Now().Add(idleTO))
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
	ServerPubKey []byte // optional ML-DSA-65 public key to verify EdgeHub's RegistrationAck
	Egress       *EgressPolicy
	TLSConfig    *tls.Config
}

// ConnectOutbound dials an Elenktis EdgeHub outbound using TLS 1.3 + X25519MLKEM768
// and authenticates with its ML-DSA-65 identity key over the bound transcript.
func ConnectOutbound(ctx context.Context, cfg ConnectorConfig) (net.Conn, error) {
	if cfg.EdgeAddr == "" || cfg.ConnectorID == "" || cfg.BackendName == "" || len(cfg.MLDSAPrivKey) == 0 {
		return nil, fmt.Errorf("connector edge_addr, connector_id, backend_name, and ML-DSA private key required")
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
	var ack RegistrationAck
	if err := json.NewDecoder(io.LimitReader(conn, 16384)).Decode(&ack); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read edge registration ack: %w", err)
	}
	if !ack.Accepted || ack.ConnectorID != cfg.ConnectorID || ack.Backend != cfg.BackendName {
		_ = conn.Close()
		return nil, fmt.Errorf("edge hub rejected registration ack")
	}
	if len(cfg.ServerPubKey) > 0 {
		ackTranscript := connectorAckTranscript(challenge, cfg.ConnectorID, cfg.BackendName)
		if !elcrypto.MLDSA65Verify(cfg.ServerPubKey, ackTranscript, ack.Signature) {
			_ = conn.Close()
			return nil, fmt.Errorf("invalid edge hub registration ack signature")
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
