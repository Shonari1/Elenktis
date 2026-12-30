// Package websocket provides authenticated, origin-checked, rate-limited
// bidirectional WebSocket proxying built on stdlib/network.WSConn.
package websocket

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"elenktis/proxy/blueprint"
	"elenktis/proxy/ratelimit"
	"elenktis/runtime/errors"
	"elenktis/stdlib/network"
)

// IsUpgradeRequest reports whether r requests an RFC 6455 WebSocket upgrade.
func IsUpgradeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

// ValidateUpgrade enforces origin allowlist checks before upgrading a client connection.
func ValidateUpgrade(r *http.Request, policy *blueprint.WebSocketPolicySpec) error {
	if policy == nil || !policy.Enabled {
		return errors.New(errors.CodeForbidden, http.StatusForbidden, "WebSocket upgrades not permitted on route")
	}
	if len(policy.AllowedOrigins) > 0 {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			return errors.New(errors.CodeForbidden, http.StatusForbidden, "WebSocket origin header required")
		}
		allowed := false
		for _, cand := range policy.AllowedOrigins {
			c := strings.TrimSpace(cand)
			if c != "" && strings.EqualFold(c, origin) {
				allowed = true
				break
			}
		}
		if !allowed {
			return errors.New(errors.CodeForbidden, http.StatusForbidden, "WebSocket origin not allowed")
		}
	}
	return nil
}

// CheckFrameFields enforces allowed top-level JSON keys on WebSocket text messages when declared,
// rejecting duplicate keys and trailing content.
func CheckFrameFields(data []byte, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "WebSocket frame must be valid JSON object")
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "WebSocket frame must be valid JSON object")
	}
	set := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		set[strings.TrimSpace(k)] = true
	}
	seen := make(map[string]bool)
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "WebSocket frame must be valid JSON object")
		}
		k, ok := kTok.(string)
		if !ok || seen[k] {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "duplicate or invalid WebSocket JSON field")
		}
		if !set[k] {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "unexpected WebSocket JSON field: "+k)
		}
		seen[k] = true
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "invalid WebSocket JSON value")
		}
	}
	if _, err := dec.Token(); err != nil {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "malformed WebSocket JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "trailing data in WebSocket JSON frame")
	}
	return nil
}

func hostWithoutPort(addr string) string {
	if h, _, err := net.SplitHostPort(strings.TrimSpace(addr)); err == nil && h != "" {
		return h
	}
	return strings.TrimSpace(addr)
}

// Proxy relays an upgraded client WebSocket to upstreamURL with per-frame limits.
func Proxy(ctx context.Context, w http.ResponseWriter, r *http.Request, upstreamURL string, allowPrivate bool, policy *blueprint.WebSocketPolicySpec, lim *ratelimit.Limiter, rateKey string) error {
	_, err := ProxyWithClient(ctx, w, r, upstreamURL, allowPrivate, policy, lim, rateKey, hostWithoutPort(r.RemoteAddr))
	return err
}

// ProxyWithClient relays an upgraded client WebSocket using a canonical clientIP
// for rate limiting and reports whether the HTTP connection was already hijacked.
func ProxyWithClient(ctx context.Context, w http.ResponseWriter, r *http.Request, upstreamURL string, allowPrivate bool, policy *blueprint.WebSocketPolicySpec, lim *ratelimit.Limiter, rateKey, clientIP string) (upgraded bool, err error) {
	if err := ValidateUpgrade(r, policy); err != nil {
		return false, err
	}
	if clientIP == "" {
		clientIP = hostWithoutPort(r.RemoteAddr)
	}
	netCfg := network.DefaultConfig()
	netCfg.AllowPrivateIPs = allowPrivate
	if policy.MaxFrameBytes > 0 {
		netCfg.MaxFrameBytes = policy.MaxFrameBytes
	}

	upstream, err := network.DialWS(ctx, upstreamURL, netCfg, network.NewTLSConfig())
	if err != nil {
		return false, err
	}
	defer upstream.Close()

	client, err := network.AcceptWS(w, r, netCfg)
	if err != nil {
		return false, err
	}
	defer client.Close()

	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wsRateKey := strconv.Itoa(len(rateKey)) + ":" + rateKey + ":ws"

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	// Client -> Upstream with canonical-IP rate-limit and JSON field checks.
	go func() {
		defer wg.Done()
		for {
			msg, rErr := client.Recv(pctx)
			if rErr != nil || msg.Opcode == network.WSClose {
				errCh <- rErr
				return
			}
			if lim != nil && policy.MessagesPerMinute > 0 {
				if lErr := lim.AllowIPContext(pctx, wsRateKey, clientIP, policy.MessagesPerMinute); lErr != nil {
					errCh <- lErr
					return
				}
			}
			if msg.Opcode == network.WSText && len(policy.AllowedJSONFields) > 0 {
				if fErr := CheckFrameFields(msg.Data, policy.AllowedJSONFields); fErr != nil {
					errCh <- fErr
					return
				}
			}
			var wErr error
			if msg.Opcode == network.WSText {
				wErr = upstream.SendText(pctx, string(msg.Data))
			} else {
				wErr = upstream.SendBinary(pctx, msg.Data)
			}
			if wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()

	// Upstream -> Client.
	go func() {
		defer wg.Done()
		for {
			msg, rErr := upstream.Recv(pctx)
			if rErr != nil || msg.Opcode == network.WSClose {
				errCh <- rErr
				return
			}
			var wErr error
			if msg.Opcode == network.WSText {
				wErr = client.SendText(pctx, string(msg.Data))
			} else {
				wErr = client.SendBinary(pctx, msg.Data)
			}
			if wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-errCh:
	}
	cancel()
	_ = client.Close()
	_ = upstream.Close()
	wg.Wait()
	return true, err
}
