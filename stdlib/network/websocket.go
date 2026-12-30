package network

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"elenktis/runtime/errors"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WebSocket opcodes defined in RFC 6455.
const (
	WSText   byte = 0x1
	WSBinary byte = 0x2
	WSClose  byte = 0x8
	WSPing   byte = 0x9
	WSPong   byte = 0xA
)

// WSMessage represents a received RFC 6455 WebSocket message.
type WSMessage struct {
	Opcode byte
	Data   []byte
}

// WSConn implements a bounded RFC 6455 client/server WebSocket connection.
type WSConn struct {
	mu          sync.Mutex
	writeMu     sync.Mutex
	conn        net.Conn
	br          *bufio.Reader
	isClient    bool
	maxFrame    int64
	readTimeout time.Duration
	writeTO     time.Duration
	closed      bool
}

// DialWS opens an RFC 6455 WebSocket connection over TCP or TLS 1.2+ with SSRF protection.
func DialWS(ctx context.Context, rawURL string, cfg Config, tlsCfg *TLSConfig) (*WSConn, error) {
	cfg = cfg.normalized()
	u, err := ParseURL(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "WebSocket dial requires ws:// or wss:// URL")
	}

	rawConn, err := SafeDialContext(ctx, "tcp", u.HostPort(), cfg)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "wss" {
		tcfg := tlsCfg.GoTLSConfig()
		if tcfg.ServerName == "" {
			tcfg.ServerName = u.Host
		}
		tlsConn := tls.Client(rawConn, tcfg)
		if err := applyDeadline(tlsConn, ctx, cfg.DialTimeout); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "WSS TLS handshake failed").WithCause(err)
		}
		rawConn = tlsConn
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.Path
	if u.Query != "" {
		path += "?" + u.Query
	}
	reqLines := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.HostPort(), secKey,
	)
	if err := applyDeadline(rawConn, ctx, cfg.DialTimeout); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if _, err := io.WriteString(rawConn, reqLines); err != nil {
		_ = rawConn.Close()
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "WebSocket handshake write failed").WithCause(err)
	}

	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = rawConn.Close()
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "WebSocket handshake read failed").WithCause(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = rawConn.Close()
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway,
			fmt.Sprintf("WebSocket upgrade rejected with status %d", resp.StatusCode))
	}
	expectedAccept := computeAcceptKey(secKey)
	gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept"))
	if subtle.ConstantTimeCompare([]byte(gotAccept), []byte(expectedAccept)) != 1 {
		_ = rawConn.Close()
		return nil, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "invalid Sec-WebSocket-Accept digest")
	}
	return &WSConn{
		conn:        rawConn,
		br:          br,
		isClient:    true,
		maxFrame:    cfg.MaxFrameBytes,
		readTimeout: cfg.RequestTimeout,
		writeTO:     cfg.DialTimeout,
	}, nil
}

// AcceptWS completes the server side of an RFC 6455 handshake on an HTTP hijacked connection.
func AcceptWS(w http.ResponseWriter, r *http.Request, cfg Config) (*WSConn, error) {
	cfg = cfg.normalized()
	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" || strings.ContainsAny(secKey, "\r\n") {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid Sec-WebSocket-Key")
	}
	if dec, err := base64.StdEncoding.DecodeString(secKey); err != nil || len(dec) != 16 {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "HTTP server does not support Hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	accept := computeAcceptKey(secKey)
	resp := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WSConn{
		conn:        conn,
		br:          rw.Reader,
		isClient:    false,
		maxFrame:    cfg.MaxFrameBytes,
		readTimeout: cfg.RequestTimeout,
		writeTO:     cfg.DialTimeout,
	}, nil
}

// SendText sends a bounded UTF-8 text frame cleanly.
func (ws *WSConn) SendText(ctx context.Context, text string) error {
	return ws.writeFrame(ctx, WSText, []byte(text))
}

// SendBinary sends a bounded binary frame cleanly.
func (ws *WSConn) SendBinary(ctx context.Context, data []byte) error {
	return ws.writeFrame(ctx, WSBinary, data)
}

// Ping sends a WebSocket ping control frame cleanly.
func (ws *WSConn) Ping(ctx context.Context, payload []byte) error {
	return ws.writeFrame(ctx, WSPing, payload)
}

// Recv reads the next data frame cleanly, automatically answering Ping control frames with Pong.
func (ws *WSConn) Recv(ctx context.Context) (WSMessage, error) {
	if ws == nil || ws.conn == nil {
		return WSMessage{}, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "WebSocket connection closed")
	}
	rto := ws.readTimeout
	if rto <= 0 {
		rto = 15 * time.Second
	}
	for {
		if err := applyDeadline(ws.conn, ctx, rto); err != nil {
			return WSMessage{}, err
		}
		var hdr [2]byte
		if _, err := io.ReadFull(ws.br, hdr[:]); err != nil {
			return WSMessage{}, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "WebSocket read failed").WithCause(err)
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		if !ws.isClient && !masked {
			_ = ws.Close()
			return WSMessage{}, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "client WebSocket frames must be masked")
		}
		if ws.isClient && masked {
			_ = ws.Close()
			return WSMessage{}, errors.New(errors.CodeBadUpstream, http.StatusBadGateway, "server WebSocket frames must not be masked")
		}
		plen := int64(hdr[1] & 0x7F)
		if opcode >= 0x8 && (!fin || plen > 125) {
			_ = ws.Close()
			return WSMessage{}, errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid WebSocket control frame")
		}
		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
				return WSMessage{}, err
			}
			plen = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
				return WSMessage{}, err
			}
			plen = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if plen < 0 || plen > ws.maxFrame {
			_ = ws.Close()
			return WSMessage{}, errors.New(errors.CodePayloadTooLarge, http.StatusBadGateway,
				fmt.Sprintf("WebSocket frame length %d exceeds limit %d", plen, ws.maxFrame))
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(ws.br, maskKey[:]); err != nil {
				return WSMessage{}, err
			}
		}
		payload := make([]byte, plen)
		if _, err := io.ReadFull(ws.br, payload); err != nil {
			return WSMessage{}, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		switch opcode {
		case WSPing:
			_ = ws.writeFrame(ctx, WSPong, payload)
			continue
		case WSPong:
			continue
		case WSClose:
			_ = ws.Close()
			return WSMessage{Opcode: WSClose, Data: payload}, nil
		default:
			return WSMessage{Opcode: opcode, Data: payload}, nil
		}
	}
}

func (ws *WSConn) writeFrame(ctx context.Context, opcode byte, payload []byte) error {
	if ws == nil || ws.conn == nil {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "WebSocket connection closed")
	}
	if int64(len(payload)) > ws.maxFrame {
		return errors.New(errors.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "WebSocket payload exceeds frame limit")
	}
	ws.writeMu.Lock()
	defer ws.writeMu.Unlock()
	wto := ws.writeTO
	if wto <= 0 {
		wto = 5 * time.Second
	}
	if err := applyDeadline(ws.conn, ctx, wto); err != nil {
		return err
	}

	var frame []byte
	frame = append(frame, 0x80|(opcode&0x0F))
	maskBit := byte(0)
	if ws.isClient {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		frame = append(frame, maskBit|byte(n))
	case n <= 65535:
		frame = append(frame, maskBit|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		frame = append(frame, maskBit|127)
		frame = append(frame, ext[:]...)
	}
	if ws.isClient {
		var maskKey [4]byte
		_, _ = rand.Read(maskKey[:])
		frame = append(frame, maskKey[:]...)
		masked := make([]byte, len(payload))
		for i, b := range payload {
			masked[i] = b ^ maskKey[i%4]
		}
		frame = append(frame, masked...)
	} else {
		frame = append(frame, payload...)
	}
	_, err := ws.conn.Write(frame)
	return err
}

// Close performs a WebSocket close handshake and closes the underlying connection idempotently.
func (ws *WSConn) Close() error {
	if ws == nil {
		return nil
	}
	ws.mu.Lock()
	if ws.closed {
		ws.mu.Unlock()
		return nil
	}
	ws.closed = true
	conn := ws.conn
	ws.mu.Unlock()

	if conn != nil {
		_ = ws.writeFrame(context.Background(), WSClose, nil)
		return conn.Close()
	}
	return nil
}

func computeAcceptKey(secKey string) string {
	h := sha1.Sum([]byte(secKey + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}
