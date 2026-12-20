// Package websocket provides authenticated, origin-checked, rate-limited
// bidirectional WebSocket proxying built on stdlib/network.WSConn.
package websocket

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"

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
		allowed := false
		for _, cand := range policy.AllowedOrigins {
			if strings.EqualFold(strings.TrimSpace(cand), origin) {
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

// CheckFrameFields enforces allowed top-level JSON keys on WebSocket text messages when declared.
func CheckFrameFields(data []byte, allowed []string) error {
	if len(allowed) == 0 {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "WebSocket frame must be valid JSON object")
	}
	set := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		set[strings.TrimSpace(k)] = true
	}
	for k := range obj {
		if !set[k] {
			return errors.New(errors.CodeMalformedRequest, http.StatusBadRequest, "unexpected WebSocket JSON field: "+k)
		}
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

	errCh := make(chan error, 2)
	// Client -> Upstream with canonical-IP rate-limit and JSON field checks.
	go func() {
		for {
			msg, rErr := client.Recv(ctx)
			if rErr != nil || msg.Opcode == network.WSClose {
				errCh <- rErr
				return
			}
			if lim != nil && policy.MessagesPerMinute > 0 {
				if lErr := lim.AllowIPContext(ctx, rateKey+":ws", clientIP, policy.MessagesPerMinute); lErr != nil {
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
				wErr = upstream.SendText(ctx, string(msg.Data))
			} else {
				wErr = upstream.SendBinary(ctx, msg.Data)
			}
			if wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()

	// Upstream -> Client.
	go func() {
		for {
			msg, rErr := upstream.Recv(ctx)
			if rErr != nil || msg.Opcode == network.WSClose {
				errCh <- rErr
				return
			}
			var wErr error
			if msg.Opcode == network.WSText {
				wErr = client.SendText(ctx, string(msg.Data))
			} else {
				wErr = client.SendBinary(ctx, msg.Data)
			}
			if wErr != nil {
				errCh <- wErr
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		return true, ctx.Err()
	case err := <-errCh:
		return true, err
	}
}
